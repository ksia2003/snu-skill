"""
Cross-platform PDF adapter (macOS / Windows / Linux).

Automatically selects the best available engine on the host machine:
1. `pypdfium2` (if installed via `pip install snu-skill[pdf]` — works everywhere)
2. Poppler CLI (`pdfinfo`, `pdftoppm`, `pdftotext` — standard on Linux & Homebrew macOS)
3. Pure-Python PDF inspection + local browser (`file:///...pdf#page=N`) screenshot fallback
   so page rendering still works on a bare Windows/Mac laptop with zero extra packages!
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .browser import get_browser_adapter


def _has_poppler() -> bool:
    return bool(shutil.which("pdftoppm") and shutil.which("pdfinfo"))


def _try_pypdfium2():
    try:
        import pypdfium2 as pdfium  # type: ignore

        return pdfium
    except ImportError:
        return None


def get_pdf_info(pdf_path: Path) -> dict[str, Any]:
    size_b = pdf_path.stat().st_size
    info: dict[str, Any] = {
        "size_bytes": size_b,
        "size_mb": round(size_b / (1024 * 1024), 2),
        "pages": None,
        "title": "",
    }
    pdfium = _try_pypdfium2()
    if pdfium is not None:
        try:
            doc = pdfium.PdfDocument(str(pdf_path))
            info["pages"] = len(doc)
            doc.close()
            return info
        except Exception:
            pass

    if shutil.which("pdfinfo"):
        proc = subprocess.run(
            ["pdfinfo", str(pdf_path)], capture_output=True, text=True, timeout=10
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

    # Pure-Python fallback page count scan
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


def extract_pdf_text(pdf_path: Path, start_page: int = 1, end_page: int = 5) -> str:
    pdfium = _try_pypdfium2()
    if pdfium is not None:
        try:
            doc = pdfium.PdfDocument(str(pdf_path))
            total = len(doc)
            chunks: list[str] = []
            for p in range(max(1, start_page), min(total, end_page) + 1):
                page = doc[p - 1]
                tp = page.get_textpage()
                chunks.append(f"--- [Page {p}] ---\n{tp.get_text_range().strip()}")
                tp.close()
                page.close()
            doc.close()
            return "\n\n".join(chunks).strip()
        except Exception:
            pass

    if shutil.which("pdftotext"):
        proc = subprocess.run(
            [
                "pdftotext",
                "-f",
                str(max(1, start_page)),
                "-l",
                str(max(start_page, end_page)),
                str(pdf_path),
                "-",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode == 0:
            raw_pages = proc.stdout.split("\x0c")
            out_chunks = []
            for offset, txt in enumerate(raw_pages):
                pno = start_page + offset
                if pno > end_page:
                    break
                if txt.strip():
                    out_chunks.append(f"--- [Page {pno}] ---\n{txt.strip()}")
            return "\n\n".join(out_chunks).strip() or proc.stdout.strip()

    return ""


def render_pdf_pages(
    pdf_path: Path,
    pages: list[int],
    out_dir: Path,
    dpi: int = 150,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rendered: list[Path] = []

    pdfium = _try_pypdfium2()
    if pdfium is not None:
        try:
            doc = pdfium.PdfDocument(str(pdf_path))
            scale = max(1.0, dpi / 72.0)
            for p in pages:
                if 1 <= p <= len(doc):
                    page = doc[p - 1]
                    bmp = page.render(scale=scale)
                    pil_img = bmp.to_pil()
                    dest = out_dir / f"p{p:04d}.png"
                    pil_img.save(str(dest))
                    rendered.append(dest)
                    page.close()
            doc.close()
            if rendered:
                return rendered
        except Exception:
            pass

    if _has_poppler():
        for p in pages:
            prefix = out_dir / f"p{p:04d}"
            proc = subprocess.run(
                [
                    "pdftoppm",
                    "-png",
                    "-r",
                    str(dpi),
                    "-singlefile",
                    "-f",
                    str(p),
                    "-l",
                    str(p),
                    str(pdf_path),
                    str(prefix),
                ],
                capture_output=True,
                timeout=25,
            )
            dest = Path(f"{prefix}.png")
            if proc.returncode == 0 and dest.exists():
                rendered.append(dest)
        if rendered:
            return rendered

    # Universal browser fallback (works on stock Windows/macOS/Linux with Chrome/Edge!)
    browser = get_browser_adapter(headless=True)
    try:
        file_uri = pdf_path.resolve().as_uri()
        for p in pages:
            browser.open_url(f"{file_uri}#page={p}&view=FitH", wait_sec=1.8)
            dest = out_dir / f"p{p:04d}.png"
            if browser.screenshot(dest):
                rendered.append(dest)
    finally:
        browser.close()
    return rendered


def extract_toc_and_search(
    pdf_path: Path,
    *,
    keyword: str = "",
    scan_pages: int = 25,
) -> dict[str, Any]:
    """Extract PDF outline/table-of-contents lines and optionally search pages for a keyword."""
    meta = get_pdf_info(pdf_path)
    total = meta.get("pages") or 0
    toc_entries: list[dict[str, Any]] = []

    # 1. Try pypdfium2 native bookmarks first
    pdfium = _try_pypdfium2()
    if pdfium is not None:
        try:
            doc = pdfium.PdfDocument(str(pdf_path))
            for bm in doc.get_toc():
                toc_entries.append(
                    {
                        "level": bm.level,
                        "title": bm.title,
                        "pdf_page": (bm.page_index + 1) if bm.page_index is not None else None,
                    }
                )
            doc.close()
        except Exception:
            pass

    # 2. Scan front pages for printed Table of Contents (목차 / Contents) & headings
    front_limit = min(total or scan_pages, max(15, scan_pages))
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
        # Match TOC lines like "제 1 장 서론 ... 1" or "1.2 실험 설계 ··· 14" or "Chapter 2 ... 25"
        if re.search(r"(?:\.{2,}|·{2,}|\s{3,})\s*(\d{1,4})\s*$", s) or re.match(
            r"^(?:제\s*\d+\s*[장절]|Chapter\s+\d+|\d+\.\s+\S+|\d+\.\d+\s+\S+|초\s*록|목\s*차|참고문헌|Abstract|Introduction|Conclusion)",
            s,
            re.I,
        ):
            printed_toc_lines.append({"pdf_page": current_pdf_page, "line": re.sub(r"\s+", " ", s)})

    keyword_hits: list[dict[str, Any]] = []
    if keyword.strip():
        kw_lower = keyword.strip().lower()
        max_scan = min(total or 150, 200)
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
        for pno, snippets in list(page_buf.items())[:25]:
            keyword_hits.append({"pdf_page": pno, "matches": snippets[:3]})

    return {
        "total_pages": total,
        "bookmarks": toc_entries[:60],
        "toc_lines": printed_toc_lines[:60],
        "keyword": keyword,
        "keyword_hits": keyword_hits,
    }
