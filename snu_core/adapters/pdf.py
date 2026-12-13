"""
Cross-platform PDF adapter (macOS / Windows / Linux).

Hardened through Round 4:
- Per-page `pdfinfo -f <p> -l <p>` dimension inspection in Poppler (`_poppler_page_render_args`):
  checks the exact dimensions of EVERY requested page (not just page 1) before running `pdftoppm`,
  scales down oversized blueprint/poster pages below `MAX_PAGE_PIXELS`, and enforces a conservative
  `-scale-to 2400` ceiling whenever page dimensions cannot be inspected beforehand.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

_PDFIUM_LOCK = threading.RLock()
MAX_PAGE_PIXELS = 25_000_000          # ~5000 x 5000 pixels per page ceiling
MAX_POPPLER_DIMENSION_PX = 5000       # Max single-axis dimension for oversized pages
FALLBACK_UNKNOWN_SIZE_BOX_PX = 2400   # Conservative ceiling (~5.76M px) if pdfinfo lacks page size
MAX_FALLBACK_SCAN_BYTES = 16_777_216  # 16 MB cap on pure-Python fallback scan


def assert_valid_pdf_file(pdf_path: Path) -> None:
    if not pdf_path.is_file():
        raise ValueError("PDF 파일을 찾을 수 없어.")
    with open(pdf_path, "rb") as f:
        head = f.read(1024)
    if b"%PDF-" not in head:
        raise ValueError("유효한 PDF 형식의 파일이 아니야.")


def _has_poppler() -> bool:
    return bool(shutil.which("pdftoppm") and shutil.which("pdfinfo"))


def _has_pillow() -> bool:
    try:
        import PIL  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


def _try_pypdfium2():
    try:
        import pypdfium2 as pdfium  # type: ignore

        return pdfium
    except ImportError:
        return None


def detect_pdf_capabilities() -> dict[str, bool]:
    has_pdfium = _try_pypdfium2() is not None
    has_pillow = _has_pillow()
    pdfium_render = has_pdfium and has_pillow
    has_poppler_render = _has_poppler()
    has_poppler_text = bool(shutil.which("pdftotext"))
    has_quicklook = sys.platform == "darwin" and bool(shutil.which("qlmanage"))
    return {
        "render_images": pdfium_render or has_poppler_render,
        "render_cover_only": (not (pdfium_render or has_poppler_render)) and has_quicklook,
        "extract_text": has_pdfium or has_poppler_text,
        "engine_pdfium": has_pdfium,
        "engine_pillow": has_pillow,
        "engine_poppler": has_poppler_render or has_poppler_text,
        "engine_quicklook": has_quicklook,
    }


def _poppler_page_render_args(pdf_path: Path, page_no: int, requested_dpi: int) -> list[str]:
    """Inspect the exact page's dimensions via `pdfinfo -f p -l p` and bound raster size pre-render."""
    if shutil.which("pdfinfo"):
        try:
            proc = subprocess.run(
                ["pdfinfo", "-f", str(page_no), "-l", str(page_no), str(pdf_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
            )
            if proc.returncode == 0:
                sizes = re.findall(
                    r"Page(?:\s+\d+)?\s+size:\s*([0-9.]+)\s*x\s*([0-9.]+)\s*pts",
                    proc.stdout,
                )
                if sizes:
                    w_pt = max(1.0, max(float(s[0]) for s in sizes))
                    h_pt = max(1.0, max(float(s[1]) for s in sizes))
                    w_px = w_pt * requested_dpi / 72.0
                    h_px = h_pt * requested_dpi / 72.0
                    est_px = w_px * h_px
                    if est_px <= MAX_PAGE_PIXELS and max(w_px, h_px) <= MAX_POPPLER_DIMENSION_PX:
                        return ["-r", str(requested_dpi)]
                    scaled_by_area = math.sqrt(MAX_PAGE_PIXELS * 72.0 * 72.0 / (w_pt * h_pt))
                    scaled_by_side = MAX_POPPLER_DIMENSION_PX * 72.0 / max(w_pt, h_pt)
                    safe_dpi = max(18, min(requested_dpi, int(min(scaled_by_area, scaled_by_side))))
                    return ["-r", str(safe_dpi), "-scale-to", str(MAX_POPPLER_DIMENSION_PX)]
        except Exception:
            pass
    # Fallback when page dimensions could not be determined: hard-cap bounding box at 2400x2400 px
    return ["-r", str(min(requested_dpi, 150)), "-scale-to", str(FALLBACK_UNKNOWN_SIZE_BOX_PX)]


def get_pdf_info(pdf_path: Path) -> dict[str, Any]:
    assert_valid_pdf_file(pdf_path)
    size_b = pdf_path.stat().st_size
    info: dict[str, Any] = {
        "size_bytes": size_b,
        "size_mb": round(size_b / (1024 * 1024), 2),
        "pages": None,
        "title": "",
        "capabilities": detect_pdf_capabilities(),
    }
    pdfium = _try_pypdfium2()
    if pdfium is not None:
        with _PDFIUM_LOCK:
            doc = None
            try:
                doc = pdfium.PdfDocument(str(pdf_path))
                info["pages"] = len(doc)
                return info
            except Exception:
                pass
            finally:
                if doc is not None:
                    try:
                        doc.close()
                    except Exception:
                        pass

    if shutil.which("pdfinfo"):
        proc = subprocess.run(
            ["pdfinfo", str(pdf_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.startswith("Pages:"):
                    try:
                        info["pages"] = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
                elif line.startswith("Title:"):
                    info["title"] = line.split(":", 1)[1].strip()
            if info["pages"] is not None:
                return info

    try:
        with open(pdf_path, "rb") as f:
            raw = f.read(MAX_FALLBACK_SCAN_BYTES)
            if size_b > MAX_FALLBACK_SCAN_BYTES:
                f.seek(max(0, size_b - 2_097_152))
                raw += b"\n" + f.read(2_097_152)
        counts = [int(m) for m in re.findall(rb"/Type\s*/Pages\b[^>]{0,200}?/Count\s+(\d+)", raw)]
        if counts:
            info["pages"] = max(counts)
        elif size_b <= MAX_FALLBACK_SCAN_BYTES:
            leaves = len(re.findall(rb"/Type\s*/Page\b(?!s)", raw))
            if leaves:
                info["pages"] = leaves
    except Exception:
        pass
    return info


def extract_pdf_pages_text(pdf_path: Path, pages: list[int]) -> str:
    """Extract text strictly for the requested list of 1-based page numbers in order."""
    assert_valid_pdf_file(pdf_path)
    if not pages:
        return ""

    pdfium = _try_pypdfium2()
    if pdfium is not None:
        with _PDFIUM_LOCK:
            doc = None
            try:
                doc = pdfium.PdfDocument(str(pdf_path))
                total = len(doc)
                chunks: list[str] = []
                for p in pages:
                    if 1 <= p <= total:
                        page = doc[p - 1]
                        tp = None
                        try:
                            tp = page.get_textpage()
                            txt = tp.get_text_range().strip()
                            if txt:
                                chunks.append(f"--- [Page {p}] ---\n{txt}")
                        finally:
                            if tp is not None:
                                tp.close()
                            page.close()
                return "\n\n".join(chunks).strip()
            except Exception:
                pass
            finally:
                if doc is not None:
                    try:
                        doc.close()
                    except Exception:
                        pass

    if shutil.which("pdftotext"):
        ranges: list[tuple[int, int]] = []
        for p in pages:
            if ranges and p == ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], p)
            else:
                ranges.append((p, p))

        out_chunks: list[str] = []
        for start_p, end_p in ranges:
            proc = subprocess.run(
                [
                    "pdftotext",
                    "-enc",
                    "UTF-8",
                    "-f",
                    str(max(1, start_p)),
                    "-l",
                    str(max(start_p, end_p)),
                    str(pdf_path),
                    "-",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            if proc.returncode == 0:
                raw_pages = proc.stdout.split("\x0c")
                for offset, txt in enumerate(raw_pages):
                    pno = start_p + offset
                    if pno > end_p:
                        break
                    if txt.strip():
                        out_chunks.append(f"--- [Page {pno}] ---\n{txt.strip()}")
        return "\n\n".join(out_chunks).strip()

    return ""


def extract_pdf_text(pdf_path: Path, start_page: int = 1, end_page: int = 5) -> str:
    s = max(1, int(start_page))
    e = max(s, int(end_page))
    return extract_pdf_pages_text(pdf_path, list(range(s, e + 1)))


def render_pdf_pages(
    pdf_path: Path,
    pages: list[int],
    out_dir: Path,
    dpi: int = 150,
) -> list[Path]:
    assert_valid_pdf_file(pdf_path)
    clamped_dpi = max(72, min(int(dpi), 300))
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    rendered: list[Path] = []

    pdfium = _try_pypdfium2()
    if pdfium is not None and _has_pillow():
        with _PDFIUM_LOCK:
            doc = None
            try:
                doc = pdfium.PdfDocument(str(pdf_path))
                base_scale = max(1.0, clamped_dpi / 72.0)
                for p in pages[:10]:
                    if 1 <= p <= len(doc):
                        page = doc[p - 1]
                        bmp = None
                        try:
                            w_pt = max(1.0, float(page.get_width()))
                            h_pt = max(1.0, float(page.get_height()))
                            eff_scale = base_scale
                            if (w_pt * eff_scale) * (h_pt * eff_scale) > MAX_PAGE_PIXELS:
                                eff_scale = (MAX_PAGE_PIXELS / (w_pt * h_pt)) ** 0.5
                            bmp = page.render(scale=eff_scale)
                            pil_img = bmp.to_pil()
                            dest = out_dir / f"p{p:04d}.png"
                            fd, tmp_name = tempfile.mkstemp(
                                dir=str(out_dir), prefix=f".p{p:04d}.", suffix=".png"
                            )
                            os.close(fd)
                            try:
                                pil_img.save(tmp_name, format="PNG")
                                os.replace(tmp_name, dest)
                            except Exception:
                                Path(tmp_name).unlink(missing_ok=True)
                                raise
                            rendered.append(dest)
                        finally:
                            if bmp is not None and hasattr(bmp, "close"):
                                try:
                                    bmp.close()
                                except Exception:
                                    pass
                            page.close()
                if rendered:
                    return rendered
            except Exception:
                pass
            finally:
                if doc is not None:
                    try:
                        doc.close()
                    except Exception:
                        pass

    if _has_poppler():
        for p in pages[:10]:
            scale_args = _poppler_page_render_args(pdf_path, p, clamped_dpi)
            fd, tmp_prefix_raw = tempfile.mkstemp(dir=str(out_dir), prefix=f".ppm{p:04d}.")
            os.close(fd)
            Path(tmp_prefix_raw).unlink(missing_ok=True)
            tmp_png = Path(f"{tmp_prefix_raw}.png")
            dest = out_dir / f"p{p:04d}.png"
            try:
                cmd = [
                    "pdftoppm",
                    "-png",
                    "-cropbox",
                    *scale_args,
                    "-singlefile",
                    "-f",
                    str(p),
                    "-l",
                    str(p),
                    str(pdf_path),
                    tmp_prefix_raw,
                ]
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=25,
                )
                if proc.returncode == 0 and tmp_png.exists():
                    if tmp_png.stat().st_size > 25 * 1024 * 1024:
                        tmp_png.unlink(missing_ok=True)
                        raise ValueError("렌더링된 페이지 이미지 크기가 안전 한도를 초과했어.")
                    os.replace(tmp_png, dest)
                    rendered.append(dest)
            finally:
                tmp_png.unlink(missing_ok=True)
        if rendered:
            return rendered

    if sys.platform == "darwin" and shutil.which("qlmanage") and pages == [1]:
        subprocess.run(
            ["qlmanage", "-t", "-s", "1400", "-o", str(out_dir), str(pdf_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )
        ql_png = out_dir / f"{pdf_path.name}.png"
        if ql_png.exists():
            dest = out_dir / "p0001.png"
            os.replace(ql_png, dest)
            return [dest]

    raise RuntimeError(
        "PDF 페이지 이미지 변환 엔진이 설치되어 있지 않아. "
        "`pip install \".[pdf]\"` (또는 `pip install \"snu-skill[pdf]\"`, pypdfium2 + Pillow) "
        "또는 Poppler(`pdftoppm`)를 설치해 줘."
    )


def extract_toc_and_search(
    pdf_path: Path,
    *,
    keyword: str = "",
    scan_pages: int = 25,
) -> dict[str, Any]:
    assert_valid_pdf_file(pdf_path)
    meta = get_pdf_info(pdf_path)
    total = meta.get("pages") or 0
    caps = meta["capabilities"]
    toc_entries: list[dict[str, Any]] = []

    pdfium = _try_pypdfium2()
    if pdfium is not None:
        with _PDFIUM_LOCK:
            doc = None
            try:
                doc = pdfium.PdfDocument(str(pdf_path))
                for bm in doc.get_toc():
                    title = bm.get_title() if hasattr(bm, "get_title") else getattr(bm, "title", "")
                    level = bm.get_level() if hasattr(bm, "get_level") else getattr(bm, "level", 0)
                    p_idx = None
                    if hasattr(bm, "get_dest"):
                        dest = bm.get_dest()
                        if dest is not None and hasattr(dest, "get_index"):
                            p_idx = dest.get_index()
                    elif hasattr(bm, "page_index"):
                        p_idx = bm.page_index
                    toc_entries.append(
                        {
                            "level": int(level or 0),
                            "title": str(title or "").strip(),
                            "pdf_page": (int(p_idx) + 1) if p_idx is not None else None,
                        }
                    )
            except Exception:
                pass
            finally:
                if doc is not None:
                    try:
                        doc.close()
                    except Exception:
                        pass

    clamped_scan = max(1, min(int(scan_pages), 60))
    front_limit = min(total, clamped_scan) if total else clamped_scan
    front_text = extract_pdf_text(pdf_path, 1, front_limit)
    printed_toc_lines: list[dict[str, Any]] = []
    current_pdf_page = 1
    for line in front_text.splitlines():
        m_pg = re.match(r"^---\s*\[Page\s+(\d+)\]\s*---$", line.strip())
        if m_pg:
            current_pdf_page = int(m_pg.group(1))
            continue
        s = line.strip()
        if not s or len(s) > 120:
            continue
        if re.search(r"(?:\.{2,}|·{2,}|\s{3,})\s*(\d{1,4})\s*$", s) or re.match(
            r"^(?:제\s*\d+\s*[장절]|Chapter\s+\d+|\d+\.\s+\S+|\d+\.\d+\s+\S+|초\s*록|목\s*차|참고문헌|Abstract|Introduction|Conclusion)",
            s,
            re.I,
        ):
            printed_toc_lines.append({"pdf_page": current_pdf_page, "line": re.sub(r"\s+", " ", s)})

    keyword_hits: list[dict[str, Any]] = []
    searched_pages = 0
    truncated_search = False
    if keyword.strip():
        kw_lower = keyword.strip().lower()
        max_scan = min(total, 200) if total else 200
        searched_pages = max_scan
        truncated_search = bool(total and total > max_scan)
        full_txt = extract_pdf_text(pdf_path, 1, max_scan)
        cur_p = 1
        page_buf: dict[int, list[str]] = {}
        for line in full_txt.splitlines():
            m_pg = re.match(r"^---\s*\[Page\s+(\d+)\]\s*---$", line.strip())
            if m_pg:
                cur_p = int(m_pg.group(1))
                continue
            if kw_lower in line.lower():
                page_buf.setdefault(cur_p, []).append(re.sub(r"\s+", " ", line.strip())[:160])
        for pno, snippets in list(page_buf.items())[:30]:
            keyword_hits.append({"pdf_page": pno, "matches": snippets[:3]})

    return {
        "total_pages": total,
        "text_extraction_available": caps["extract_text"],
        "scanned_toc_pages": front_limit,
        "bookmarks": toc_entries[:60],
        "toc_lines": printed_toc_lines[:60],
        "keyword": keyword,
        "keyword_searched_pages": searched_pages,
        "keyword_search_truncated": truncated_search,
        "keyword_hits": keyword_hits,
    }
