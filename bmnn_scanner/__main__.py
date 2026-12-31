"""CLI entrypoint for scheduled weekly runs, DB init, Excel upsert imports, exports, and alert tests."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from bmnn_scanner.config import get_paths, load_secrets
from bmnn_scanner.db import Database, ScanAlreadyRunningError
from bmnn_scanner.io_excel import import_keywords_excel, import_portals_excel, write_templates
from bmnn_scanner.notifier import send_test_notification
from bmnn_scanner.reports import export_reports
from bmnn_scanner.runner import ProgressEvent, ScanRunner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bmnn_scanner", description="Rà soát từ khóa BMNN trên Cổng thông tin điện tử")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Khởi tạo SQLite DB và tạo file Excel mẫu trong templates/")

    scan_p = sub.add_parser("scan", help="Chạy rà soát cổng thông tin")
    scan_p.add_argument("--mode", choices=["incremental", "deep"], default="incremental")
    scan_p.add_argument("--portal-id", type=int, default=None)
    scan_p.add_argument("--force-rescan", action="store_true")
    scan_p.add_argument("--no-notify", action="store_true")

    ip = sub.add_parser("import-portals", help="Import/upsert danh sách cổng từ Excel")
    ip.add_argument("path", help="Đường dẫn file .xlsx")

    ik = sub.add_parser("import-keywords", help="Import/upsert bộ từ khóa và ngoại lệ từ Excel")
    ik.add_argument("path", help="Đường dẫn file .xlsx")

    ep = sub.add_parser("export", help="Xuất lại báo cáo Excel + HTML từ một đợt quét")
    ep.add_argument("--run-id", type=int, default=None)

    sub.add_parser("test-notify", help="Gửi tin nhắn kiểm tra Email/Telegram")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    paths = get_paths()
    db = Database(paths.db_path)

    if args.command == "init":
        db.init()
        paths.reports_dir.mkdir(parents=True, exist_ok=True)
        write_templates(paths.templates_dir)
        print(f"Đã khởi tạo DB tại {paths.db_path} và mẫu tại {paths.templates_dir}")
        return 0

    db.init()
    if args.command == "import-portals":
        stats = import_portals_excel(db, Path(args.path))
        print(f"Import cổng hoàn tất: {stats}")
        return 0

    if args.command == "import-keywords":
        stats = import_keywords_excel(db, Path(args.path))
        print(f"Import từ khóa/ngoại lệ hoàn tất: {stats}")
        return 0

    if args.command == "export":
        run_id = args.run_id
        if run_id is None:
            runs = db.list_scan_runs(limit=1)
            if not runs:
                print("Chưa có đợt quét nào để xuất; đang tạo báo cáo rỗng đợt #0.")
                run_id = 0
            else:
                run_id = int(runs[0]["id"])
        store_snippets = db.get_settings().get("store_snippets", "true").lower() == "true"
        xlsx_path, html_path = export_reports(db, run_id, paths.reports_dir, store_snippets=store_snippets)
        print(f"Đã xuất báo cáo:\n  - Excel: {xlsx_path}\n  - HTML:  {html_path}")
        return 0

    secrets = load_secrets(paths.base_dir / ".env")
    if args.command == "test-notify":
        errors = send_test_notification(db.get_settings(), secrets)
        if errors:
            for err in errors:
                print(err, file=sys.stderr)
            return 1
        print("Đã gửi kiểm tra thông báo thành công (hoặc chưa cấu hình kênh gửi).")
        return 0

    if args.command == "scan":
        runner = ScanRunner(
            db=db,
            reports_dir=paths.reports_dir,
            lock_path=paths.lock_path,
            secrets=secrets,
        )
        portal_ids = [args.portal_id] if args.portal_id is not None else None

        def _on_progress(ev: ProgressEvent) -> None:
            print(f"[{ev.done_portals}/{ev.total_portals}] {ev.message}")

        try:
            run_id = runner.run_scan(
                mode=args.mode,
                portal_ids=portal_ids,
                force_rescan=bool(args.force_rescan),
                triggered_by="cli",
                notify=not bool(args.no_notify),
                progress_cb=_on_progress,
            )
        except ScanAlreadyRunningError as exc:
            print(f"Không thể chạy vì đang có phiên quét khác: {exc}", file=sys.stderr)
            return 2

        run = db.get_scan_run(run_id) or {}
        print(
            f"Hoàn tất đợt #{run_id} ({run.get('status')}): "
            f"mới={run.get('findings_new', 0)}, nghi đã gỡ={run.get('findings_removed_suspected', 0)}, "
            f"PDF scan={run.get('needs_ocr_count', 0)}, lỗi={run.get('errors_count', 0)}"
        )
        if run.get("report_xlsx_path"):
            print(f"Báo cáo Excel: {run['report_xlsx_path']}")
        if run.get("report_html_path"):
            print(f"Báo cáo HTML:  {run['report_html_path']}")
        return 0 if run.get("status") in {"completed", "partial"} else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
