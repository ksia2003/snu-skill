"""
Cross-platform PDF adapter (macOS / Windows / Linux).

Hardened after Opus & Astra review:
- Global `_PDFIUM_LOCK` serializes all `pypdfium2` calls (PDFium C library is not thread-safe).
- Fixed `pypdfium2` v4+ bookmark API (`get_title()`, `get_dest()`) alongside legacy attributes.
- Exact per-page text extraction (`extract_pdf_pages_text`) so non-contiguous page specs
  like `1,4,6` only extract those exact pages.
- Verifies `%PDF-` magic bytes, closes handles in `try/finally`, clamps DPI (72..300),
  and isolates child `stdin=subprocess.DEVNULL` with explicit UTF-8 decoding.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

_PDFIUM_LOCK = threading.RLock()


def assert_valid_pdf_file(pdf_path: Path) -> None:
    if not pdf_path.is_file():
        raise ValueError("PDF 파일을 찾을 수 없어.")
    with open(pdf_path, "rb") as f:
        head = f.read(1024)
    if b"%PDF-" not in head:
        raise ValueError("유효한 PDF 형식의 파일이 아니야.")


def _has_poppler() -> bool:
    return bool(shutil.which("pdftoppm") and shutil.which("pdfinfo"))


def detect_pdf_capabilities() -> dict[str, bool]:
    has_pdfium = _try_pypdfium2() is not None
    has_poppler_render = bool(shutil.which("pdftoppm") and shutil.which("pdfinfo"))
    has_poppler_text = bool(shutil.which("pdftotext"))
    return {
        "render_images": has_pdfium or has_poppler_render,
        "extract_text": has_pdfium or has_poppler_text,
        "engine_pdfium": has_pdfium,
        "engine_poppler": has_poppler_render or has_poppler_text,
    }


def _try_pypdfium2():
    try:
        import pypdfium2 as pdfium  # type: ignore

        return pdfium
    except ImportError:
        return None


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
        raw = pdf_path.read_bytes()
        counts = [int(m) for m in re.findall(rb"/Type\s*/Pages\b[^>]{0,200}?/Count\s+(\d+)", raw)]
        if counts:
            info["pages"] = max(counts)
        else:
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
        # Group contiguous ranges so `1,4,6` only extracts 1, 4, and 6 while `1-50` runs in 1 call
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
    out_dir.mkdir(parents=True, exist_ok=True)
    rendered: list[Path] = []

    pdfium = _try_pypdfium2()
    if pdfium is not None:
        with _PDFIUM_LOCK:
            doc = None
            try:
                doc = pdfium.PdfDocument(str(pdf_path))
                scale = max(1.0, clamped_dpi / 72.0)
                for p in pages[:10]:
                    if 1 <= p <= len(doc):
                        page = doc[p - 1]
                        bmp = None
                        try:
                            bmp = page.render(scale=scale)
                            pil_img = bmp.to_pil()
                            dest = out_dir / f"p{p:04d}.png"
                            pil_img.save(str(dest))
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
            prefix = out_dir / f"p{p:04d}"
            proc = subprocess.run(
                [
                    "pdftoppm",
                    "-png",
                    "-r",
                    str(clamped_dpi),
                    "-singlefile",
                    "-f",
                    str(p),
                    "-l",
                    str(p),
                    str(pdf_path),
                    str(prefix),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=25,
            )
            dest = Path(f"{prefix}.png")
            if proc.returncode == 0 and dest.exists():
                rendered.append(dest)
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
            ql_png.replace(dest)
            return [dest]

    raise RuntimeError(
        "PDF 페이지 이미지 변환 엔진이 설치되어 있지 않아. "
        "`pip install \"snu-skill[pdf]\"` (pypdfium2 + Pillow) 또는 Poppler(`pdftoppm`)를 설치해 줘."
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
