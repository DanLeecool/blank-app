"""Optional SMTP email and Telegram Bot notifier (metadata + optional URL, NEVER snippets/files)."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any

import httpx

from bmnn_scanner.config import EnvSecrets

_SEV_RANK = {"low": 1, "medium": 2, "high": 3}
_SEV_LABEL = {"low": "THẤP", "medium": "TRUNG BÌNH", "high": "CAO"}
_MAX_LINES = 20


def _filter_findings(findings: list[dict[str, Any]], min_severity: str) -> list[dict[str, Any]]:
    threshold = _SEV_RANK.get((min_severity or "high").lower(), 3)
    return [f for f in findings if _SEV_RANK.get(str(f.get("severity", "")).lower(), 0) >= threshold]


def build_alert_message(
    run: dict[str, Any],
    findings: list[dict[str, Any]],
    settings: dict[str, str],
) -> str:
    """Build plain-text summary strictly excluding document snippets and respecting redaction flags."""
    min_sev = settings.get("notify_min_severity", "high")
    matched = _filter_findings(findings, min_sev)
    include_url = settings.get("notify_include_url", "true").lower() == "true"
    redact_kw = settings.get("notify_redact_keyword", "true").lower() == "true"

    counts = {"high": 0, "medium": 0, "low": 0}
    for f in matched:
        sev = str(f.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1

    lines = [
        f"[BMNN Scanner] Phát hiện {len(matched)} cảnh báo mới (ngưỡng >= {min_sev.upper()})",
        f"Đợt quét: #{run.get('id', '?')} | Chế độ: {run.get('mode', '?')} | Thời gian: {run.get('started_at', '')}",
        f"Phân loại: Cao={counts['high']} | Trung bình={counts['medium']} | Thấp={counts['low']}",
        "Lưu ý: Thông báo này không kèm trích đoạn nội dung hoặc file đính kèm.",
        "",
    ]

    for item in matched[:_MAX_LINES]:
        sev_text = _SEV_LABEL.get(str(item.get("severity", "")).lower(), str(item.get("severity", "")).upper())
        portal = str(item.get("portal_name", ""))
        rule_code = str(item.get("rule_code", ""))
        label_part = rule_code if redact_kw else f"{rule_code} ({item.get('keyword_label', '')})"
        count = item.get("match_count", 1)
        row = f"- [{sev_text}] {portal} — {label_part} ({count} lần)"
        if include_url and item.get("url"):
            row += f" — {item['url']}"
        lines.append(row)

    overflow = len(matched) - _MAX_LINES
    if overflow > 0:
        lines.append(f"... và còn {overflow} cảnh báo khác (mở báo cáo cục bộ để xem đầy đủ).")

    return "\n".join(lines)


def _send_smtp(subject: str, body: str, settings: dict[str, str], secrets: EnvSecrets) -> None:
    host = settings.get("smtp_host", "").strip()
    sender = settings.get("smtp_from", "").strip()
    recipients_raw = settings.get("smtp_to", "").strip()
    if not (host and sender and recipients_raw):
        return
    recipients = [r.strip() for r in recipients_raw.split(",") if r.strip()]
    port = int(settings.get("smtp_port", "587") or 587)
    use_tls = settings.get("smtp_use_tls", "true").lower() == "true"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            if secrets.smtp_password:
                server.login(sender, secrets.smtp_password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            if use_tls:
                server.starttls()
            if secrets.smtp_password:
                server.login(sender, secrets.smtp_password)
            server.send_message(msg)


def _send_telegram(body: str, settings: dict[str, str], secrets: EnvSecrets) -> None:
    chat_id = settings.get("telegram_chat_id", "").strip()
    token = secrets.telegram_bot_token.strip()
    if not (chat_id and token):
        return
    text = body
    if len(text) > 4096:
        suffix = "\n...(rút gọn do giới hạn 4096 ký tự của Telegram)"
        text = text[: 4096 - len(suffix)] + suffix
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = httpx.post(
            url,
            json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
            timeout=15,
        )
        resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Telegram HTTP {exc.response.status_code} (api.telegram.org/bot***/sendMessage)") from None
    except httpx.HTTPError as exc:
        scrubbed = str(exc).replace(token, "***")
        raise RuntimeError(f"Telegram request failed: {scrubbed}") from None


def _deliver(subject: str, body: str, settings: dict[str, str], secrets: EnvSecrets) -> list[str]:
    errors: list[str] = []
    smtp_host = settings.get("smtp_host", "").strip()
    smtp_to = settings.get("smtp_to", "").strip()
    smtp_from = settings.get("smtp_from", "").strip()
    if smtp_host and smtp_to:
        if not smtp_from:
            errors.append("SMTP config error: smtp_from is required when smtp_host and smtp_to are set")
        else:
            try:
                _send_smtp(subject, body, settings, secrets)
            except Exception as exc:
                errors.append(f"SMTP error: {exc}")
    if settings.get("telegram_chat_id", "").strip() and secrets.telegram_bot_token.strip():
        try:
            _send_telegram(body, settings, secrets)
        except Exception as exc:
            msg = str(exc).replace(secrets.telegram_bot_token.strip(), "***")
            errors.append(f"Telegram error: {msg}" if not msg.startswith("Telegram ") else msg)
    return errors


def send_notifications(
    run: dict[str, Any],
    findings: list[dict[str, Any]],
    settings: dict[str, str],
    secrets: EnvSecrets,
) -> list[str]:
    """Send optional alerts if enabled and findings meet min severity. Never raises."""
    if settings.get("notify_enabled", "false").lower() != "true":
        return []
    matched = _filter_findings(findings, settings.get("notify_min_severity", "high"))
    if not matched:
        return []
    body = build_alert_message(run, matched, settings)
    subject = f"[BMNN Scanner] {len(matched)} cảnh báo mới (đợt #{run.get('id', '?')})"
    return _deliver(subject, body, settings, secrets)


def send_test_notification(settings: dict[str, str], secrets: EnvSecrets) -> list[str]:
    """Send a benign connectivity test message to configured Email/Telegram channels."""
    body = "[BMNN Scanner] Tin nhắn kiểm tra kết nối cảnh báo. Không chứa dữ liệu thật."
    return _deliver("[BMNN Scanner] Test notification", body, settings, secrets)
