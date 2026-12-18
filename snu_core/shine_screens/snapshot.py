"""
Make or refresh SHINE screen snapshots (see `snu_core.shine_screens`).

    python3 -m snu_core.shine_screens.snapshot /shine/uni/sreg/modi/ReshAply.html [...]
    python3 -m snu_core.shine_screens.snapshot --file saved.html --screen /shine/.../X.html

Reads the screen HTML with the saved mySNU login (a plain GET of the page, nothing is sent to any
application), and writes `<ScreenName>.json` next to this file: for every element with an `id` that
holds named form fields, the fields `BindFields.addRow` would read from it (name and reset value), plus
the fields the HTML ships disabled. HTML comments are skipped, as the browser does.
"""

from __future__ import annotations

import argparse
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

_DIR = Path(__file__).resolve().parent
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
# Tags whose end tag browsers infer; keep the stack honest when the page leaves them open.
_AUTO_CLOSE = {"li", "p", "option", "tr", "td", "th", "dt", "dd"}


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str]] = []  # (tag, id)
        self.containers: dict[str, list[list[Any]]] = {}
        self.disabled: dict[str, list[str]] = {}
        self._select: tuple[str, list[str], bool] | None = None  # (name, owners, disabled)
        self._select_default: str | None = None
        self._textarea: tuple[str, list[str], bool] | None = None

    def _owners(self) -> list[str]:
        return [i for _, i in self.stack if i]

    def _add(self, name: str, default: Any, disabled: bool, owners: list[str]) -> None:
        for o in owners:
            self.containers.setdefault(o, []).append([name, default])
            if disabled:
                self.disabled.setdefault(o, []).append(name)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        name = a.get("name", "")
        disabled = "disabled" in a
        if tag == "option":
            if self._select is not None and self._select_default is None:
                self._select_default = a.get("value", "")
            return
        if tag in ("input", "button") and name:
            typ = a.get("type", "text" if tag == "input" else "submit").lower()
            if typ == "checkbox":
                default: Any = "N"
            elif tag == "button" or typ in ("button", "submit", "reset", "image"):
                default = a.get("value", "")
            else:
                default = ""  # FormUtils.reset clears text/hidden/radio values
            self._add(name, default, disabled, self._owners())
        if tag == "select" and name:
            self._select = (name, self._owners(), disabled)
            self._select_default = None
        if tag == "textarea" and name:
            self._textarea = (name, self._owners(), disabled)
        if tag == "iframe" and name.startswith("editor_"):
            self._add(name[len("editor_"):], None, False, self._owners())
        if tag in _VOID:
            return
        if tag in _AUTO_CLOSE and self.stack and self.stack[-1][0] == tag:
            self.stack.pop()
        self.stack.append((tag, a.get("id", "")))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _VOID and self.stack and self.stack[-1][0] == tag:
            self.stack.pop()

    def handle_endtag(self, tag: str) -> None:
        if tag == "select" and self._select is not None:
            name, owners, disabled = self._select
            self._add(name, self._select_default or "", disabled, owners)
            self._select = None
        if tag == "textarea" and self._textarea is not None:
            name, owners, disabled = self._textarea
            self._add(name, "", disabled, owners)
            self._textarea = None
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break


def parse(html: str) -> dict[str, Any]:
    p = _Parser()
    p.feed(html)
    p.close()
    return {"containers": p.containers, "disabled": {k: v for k, v in p.disabled.items() if v}}


def snapshot(screen: str, html: str) -> dict[str, Any]:
    out = {"screen": screen}
    out.update(parse(html))
    return out


def write(screen: str, html: str) -> Path:
    data = snapshot(screen, html)
    path = _DIR / f"{Path(screen).stem}.json"
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return path


def _fetch(screen: str) -> str:
    from .. import mysnu

    c = mysnu.ShineClient()
    raw, _ct = c.fetch(screen, {}, max_bytes=5_000_000)
    text = raw.decode("utf-8", "replace")
    if mysnu.ERROR_PAGE_MARK in text:
        raise RuntimeError(f"{screen}: SHINE answered its error page")
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("screens", nargs="*", help="screen HTML paths on shine.snu.ac.kr")
    ap.add_argument("--file", help="read the HTML from this file instead of fetching")
    ap.add_argument("--screen", help="screen path to record with --file")
    args = ap.parse_args(argv)
    if args.file:
        if not args.screen:
            ap.error("--file needs --screen")
        print(write(args.screen, Path(args.file).read_text(encoding="utf-8", errors="replace")))
        return 0
    rc = 0
    for s in args.screens:
        try:
            print(write(s, _fetch(s)))
        except Exception as e:  # keep going; report every screen
            print(f"ERR {s}: {type(e).__name__}: {e}", file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
