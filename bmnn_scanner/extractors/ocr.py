"""OCR providers for scanned PDFs and official documents (Null fallback + Vietnamese Tesseract)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

try:
    from PIL import Image, ImageChops, ImageOps
except Exception:  # pragma: no cover - Pillow optional degradation
    Image = None  # type: ignore[assignment]
    ImageChops = None  # type: ignore[assignment]
    ImageOps = None  # type: ignore[assignment]


class NullOcrProvider:
    """Stub OCR provider that returns empty text so scanned PDFs are flagged for manual review."""

    def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
        return ""


def _vendor_roots() -> list[Path]:
    """Return candidate directories that may hold bundled ``vendor/`` binaries."""
    roots: list[Path] = []
    if getattr(sys, "frozen", False):
        roots.append(Path(sys.executable).resolve().parent)
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            mp = Path(meipass).resolve()
            if mp not in roots:
                roots.append(mp)
    else:
        roots.append(Path(__file__).resolve().parent.parent.parent)
    return roots


def _build_tess_env(tess_bin: str | None) -> dict[str, str]:
    """Build subprocess environment with OMP_THREAD_LIMIT=1 and sibling TESSDATA_PREFIX when present."""
    env = dict(os.environ)
    env["OMP_THREAD_LIMIT"] = "1"
    if tess_bin:
        sibling_tessdata = Path(tess_bin).resolve().parent / "tessdata"
        if sibling_tessdata.is_dir():
            env["TESSDATA_PREFIX"] = str(sibling_tessdata)
    return env


def find_ocr_binaries() -> tuple[str | None, str | None]:
    """Locate ``tesseract`` and ``pdftoppm`` binaries (bundled vendor first, then PATH/Windows installs)."""
    tess: str | None = None
    pdftoppm: str | None = None

    tess_names = ("tesseract.exe", "tesseract") if os.name == "nt" else ("tesseract",)
    ppm_names = ("pdftoppm.exe", "pdftoppm") if os.name == "nt" else ("pdftoppm",)
    for root in _vendor_roots():
        if not tess:
            for name in tess_names:
                cand = root / "vendor" / "tesseract" / name
                if cand.is_file():
                    tess = str(cand)
                    break
        if not pdftoppm:
            for name in ppm_names:
                cand = root / "vendor" / "poppler" / name
                if cand.is_file():
                    pdftoppm = str(cand)
                    break

    if not tess:
        tess = shutil.which("tesseract")
    if not pdftoppm:
        pdftoppm = shutil.which("pdftoppm")

    if os.name == "nt" and (not tess or not pdftoppm):
        local_app_env = os.environ.get("LOCALAPPDATA", "").strip()
        local_app = Path(local_app_env) if local_app_env else None
        if not tess:
            candidates = [
                Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
                Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
            ]
            if local_app is not None:
                candidates.append(local_app / "Programs" / "Tesseract-OCR" / "tesseract.exe")
            for cand in candidates:
                if cand.is_file():
                    tess = str(cand)
                    break
        if not pdftoppm:
            poppler_globs = [
                (Path(r"C:\Program Files"), "poppler*/**/pdftoppm.exe"),
                (Path(r"C:\ProgramData\chocolatey\lib"), "poppler*/**/pdftoppm.exe"),
                (Path(r"C:\poppler"), "**/pdftoppm.exe"),
            ]
            if local_app is not None:
                poppler_globs.append((local_app / "Microsoft" / "WinGet" / "Packages", "*Poppler*/**/pdftoppm.exe"))
            for root, pattern in poppler_globs:
                if root.is_dir():
                    found = sorted(root.glob(pattern))
                    if found:
                        pdftoppm = str(found[-1])
                        break
    return tess, pdftoppm


def list_tesseract_langs(tesseract_bin: str | None = None) -> set[str]:
    """Return installed Tesseract language codes (e.g. {'vie', 'eng', 'osd'})."""
    tess = tesseract_bin or find_ocr_binaries()[0]
    if not tess:
        return set()
    try:
        proc = subprocess.run(
            [tess, "--list-langs"],
            capture_output=True,
            text=True,
            timeout=5,
            env=_build_tess_env(tess),
            creationflags=_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return set()

    combined = f"{proc.stdout}\n{proc.stderr}"
    langs: set[str] = set()
    for line in combined.splitlines():
        token = line.strip()
        if not token or token.lower().startswith("list of available"):
            continue
        if " " not in token and "/" not in token and "\\" not in token:
            langs.add(token)
    return langs


def is_ocr_available(require_vie: bool = False) -> bool:
    """True when both tesseract and pdftoppm are available (and Vietnamese traineddata if requested)."""
    tess, pdftoppm = find_ocr_binaries()
    if not tess or not pdftoppm:
        return False
    if require_vie:
        return "vie" in list_tesseract_langs(tess)
    return True


def _preprocess_image_for_ocr(img_path: Path, enhance_red_stamps: bool = True) -> Path:
    """Enhance black text, red classification stamps, and blue ink via min(R,G,B) channel + autocontrast.

    In standard grayscale luminance, bright red stamps (e.g. TUYỆT MẬT / TỐI MẬT / MẬT)
    fade to mid-gray and are frequently dropped by OCR thresholding. Taking the pixel-wise
    minimum across R, G, B keeps black ink, red stamps, and blue signatures all dark against
    a white paper background.
    """
    if not enhance_red_stamps or Image is None or ImageChops is None or ImageOps is None:
        return img_path
    try:
        with Image.open(img_path) as raw:
            if raw.mode in ("RGBA", "LA"):
                bg = Image.new("RGB", raw.size, (255, 255, 255))
                bg.paste(raw, mask=raw.split()[-1])
                rgb = bg
            elif raw.mode != "RGB":
                rgb = raw.convert("RGB")
            else:
                rgb = raw
            r, g, b = rgb.split()
            darkest = ImageChops.darker(ImageChops.darker(r, g), b)
            enhanced = ImageOps.autocontrast(darkest, cutoff=1)
            out_path = img_path.with_name(f"{img_path.stem}_enh.png")
            enhanced.save(out_path, format="PNG")
            return out_path
    except Exception:
        return img_path


class TesseractOcrProvider:
    """Vietnamese/English OCR provider backed by ``pdftoppm`` + ``tesseract`` CLI."""

    def __init__(
        self,
        lang: str = "vie",
        dpi: int = 200,
        max_pages: int = 6,
        timeout_sec: int = 45,
        enhance_red_stamps: bool = True,
    ) -> None:
        self.requested_lang = (lang or "vie").strip()
        self.dpi = max(100, min(int(dpi), 400))
        self.max_pages = max(1, min(int(max_pages), 50))
        self.timeout_sec = max(5, int(timeout_sec))
        self.enhance_red_stamps = bool(enhance_red_stamps)
        self._tesseract_bin, self._pdftoppm_bin = find_ocr_binaries()
        self._effective_lang = self._resolve_lang()

    def _resolve_lang(self) -> str:
        if not self._tesseract_bin:
            return self.requested_lang
        installed = list_tesseract_langs(self._tesseract_bin)
        if not installed:
            return self.requested_lang
        requested = [part.strip() for part in self.requested_lang.split("+") if part.strip()]
        matched = [p for p in requested if p in installed]
        if matched:
            return "+".join(matched)
        if "vie" in installed:
            return "vie"
        if "eng" in installed:
            return "eng"
        return next(iter(sorted(installed)))

    @property
    def available(self) -> bool:
        return bool(self._tesseract_bin and self._pdftoppm_bin)

    @property
    def effective_lang(self) -> str:
        return self._effective_lang

    def _ocr_image_file(self, img_path: Path, remaining_timeout: float) -> str:
        if not self._tesseract_bin or remaining_timeout <= 0.5:
            return ""
        target = _preprocess_image_for_ocr(img_path, enhance_red_stamps=self.enhance_red_stamps)
        env = _build_tess_env(self._tesseract_bin)
        try:
            proc = subprocess.run(
                [
                    self._tesseract_bin,
                    str(target),
                    "stdout",
                    "-l",
                    self._effective_lang,
                    "--psm",
                    "3",
                ],
                capture_output=True,
                timeout=max(1.0, remaining_timeout),
                env=env,
                creationflags=_NO_WINDOW,
                check=False,
            )
            if proc.returncode != 0:
                return ""
            return proc.stdout.decode("utf-8", errors="replace").strip()
        except (OSError, subprocess.TimeoutExpired):
            return ""

    def extract_pages(self, data: bytes, page_numbers: list[int]) -> str:
        """OCR specific 1-indexed PDF pages (capped at ``self.max_pages``), preserving page order."""
        if not data or not self._tesseract_bin or not self._pdftoppm_bin:
            return ""
        unique_pages = sorted({int(p) for p in page_numbers if int(p) >= 1})[: self.max_pages]
        if not unique_pages:
            return ""

        deadline = time.monotonic() + self.timeout_sec
        chunks: list[str] = []
        with tempfile.TemporaryDirectory(prefix="bmnn_ocr_") as td:
            tdir = Path(td)
            pdf_path = tdir / "input.pdf"
            pdf_path.write_bytes(data)

            for page_no in unique_pages:
                rem = deadline - time.monotonic()
                if rem <= 1.0:
                    break
                prefix = tdir / f"p{page_no}"
                try:
                    proc = subprocess.run(
                        [
                            self._pdftoppm_bin,
                            "-png",
                            "-r",
                            str(self.dpi),
                            "-f",
                            str(page_no),
                            "-l",
                            str(page_no),
                            str(pdf_path),
                            str(prefix),
                        ],
                        capture_output=True,
                        timeout=max(1.0, min(rem, 15.0)),
                        creationflags=_NO_WINDOW,
                        check=False,
                    )
                    if proc.returncode != 0:
                        continue
                except (OSError, subprocess.TimeoutExpired):
                    continue

                rendered = sorted(tdir.glob(f"p{page_no}-*.png"))
                for img_file in rendered:
                    rem = deadline - time.monotonic()
                    if rem <= 0.5:
                        break
                    txt = self._ocr_image_file(img_file, rem)
                    if txt:
                        chunks.append(txt)

        return "\n".join(chunks).strip()

    def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
        """OCR scanned PDF (pages 1..max_pages) or raster image bytes into UTF-8 text."""
        if not data or not self._tesseract_bin:
            return ""
        mt = (mime_type or "").lower()
        if "pdf" in mt:
            if not self._pdftoppm_bin:
                return ""
            page_count = 0
            try:
                import io
                from pypdf import PdfReader

                page_count = len(PdfReader(io.BytesIO(data)).pages)
            except Exception:
                page_count = 0

            if page_count > self.max_pages and self.max_pages >= 2:
                # Always capture front pages (stamps/dispatch numbers) AND trailing page(s) (signature/anti-publication footer).
                if self.max_pages >= 5:
                    target_pages = list(range(1, self.max_pages - 1)) + [page_count - 1, page_count]
                else:
                    target_pages = list(range(1, self.max_pages)) + [page_count]
                return self.extract_pages(data, target_pages)

            deadline = time.monotonic() + self.timeout_sec
            with tempfile.TemporaryDirectory(prefix="bmnn_ocr_") as td:
                tdir = Path(td)
                pdf_path = tdir / "input.pdf"
                pdf_path.write_bytes(data)
                prefix = tdir / "page"
                rem = deadline - time.monotonic()
                try:
                    proc = subprocess.run(
                        [
                            self._pdftoppm_bin,
                            "-png",
                            "-r",
                            str(self.dpi),
                            "-f",
                            "1",
                            "-l",
                            str(self.max_pages),
                            str(pdf_path),
                            str(prefix),
                        ],
                        capture_output=True,
                        timeout=max(2.0, min(rem, 25.0)),
                        creationflags=_NO_WINDOW,
                        check=False,
                    )
                    if proc.returncode != 0:
                        return ""
                except (OSError, subprocess.TimeoutExpired):
                    return ""

                chunks: list[str] = []
                for img_file in sorted(tdir.glob("page-*.png")):
                    rem = deadline - time.monotonic()
                    if rem <= 0.5:
                        break
                    txt = self._ocr_image_file(img_file, rem)
                    if txt:
                        chunks.append(txt)
                return "\n".join(chunks).strip()

        if mt.startswith("image/"):
            ext = ".png"
            if "jpeg" in mt or "jpg" in mt:
                ext = ".jpg"
            elif "tiff" in mt or "tif" in mt:
                ext = ".tif"
            with tempfile.TemporaryDirectory(prefix="bmnn_ocr_") as td:
                img_path = Path(td) / f"img{ext}"
                img_path.write_bytes(data)
                return self._ocr_image_file(img_path, float(self.timeout_sec))

        return ""
