"""
Snapshots of mySNU (SHINE) screen forms (`snu_core.shine_screens`).

A SHINE screen builds the row it saves from its form, not from a list of keys: `BindFields.addRow`
resets the bound container and reads every named, enabled `:input` inside it (text/hidden/textarea become
"", a select its first option, a lone checkbox "N"), sets `rowStatus: "insert"`, and the screen script then
fills in the values it knows. The server expects that whole row; a row missing one of those keys can be
answered with SHINE's "페이지를 찾을 수 없습니다" error page instead of being saved.

So the acts build their rows the same way: `blank_row(screen, container)` starts from every field the
screen's container holds, read from a snapshot of the screen HTML kept next to this file
(`<ScreenName>.json`, made by `python3 -m snu_core.shine_screens.snapshot`), and the act code only sets
values on top. Tests pin each act's body to these snapshots, so a hand-written key list can't drift from
the screen again. Re-run the snapshot tool when the school changes a screen.

Snapshot file shape::

    {"screen": "/shine/uni/sreg/modi/ReshAply.html",
     "containers": {"dFrmSreg404": [["thtmShyr", ""], ["accpStFgNm", ""], ...], ...},
     "disabled": {"dFrmSreg404": ["schregModFg", "regFg"]}}

Each field is `[name, default]` in document order; `disabled` lists fields the HTML ships disabled
(extractToJSON skips them unless the screen script enables them, so they are left out of the blank row
unless asked for).
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_DIR = Path(__file__).resolve().parent


class UnknownScreen(KeyError):
    pass


@lru_cache(maxsize=None)
def load(screen: str) -> dict[str, Any]:
    """The snapshot of one screen, by its file stem (e.g. "ReshAply")."""
    name = Path(screen).stem
    p = _DIR / f"{name}.json"
    if not p.is_file():
        raise UnknownScreen(f"no SHINE screen snapshot for {screen!r}")
    return json.loads(p.read_text(encoding="utf-8"))


def screens() -> list[str]:
    return sorted(p.stem for p in _DIR.glob("*.json"))


def fields(screen: str, container: str, *, include_disabled: bool = False) -> list[tuple[str, Any]]:
    """`[(name, default), ...]` the screen's `addRow` reads from `container`, in document order."""
    snap = load(screen)
    try:
        flds = snap["containers"][container]
    except KeyError:
        raise UnknownScreen(f"screen {screen!r} has no container {container!r}") from None
    off = set() if include_disabled else set(snap.get("disabled", {}).get(container, ()))
    out: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for name, default in flds:
        if name in off or name in seen:
            continue
        seen.add(name)
        out.append((name, default))
    return out


def field_names(screen: str, container: str, *, include_disabled: bool = False) -> list[str]:
    return [n for n, _ in fields(screen, container, include_disabled=include_disabled)]


def blank_row(
    screen: str,
    container: str | tuple[str, ...] | list[str],
    values: dict[str, Any] | None = None,
    *,
    row_status: str | None = "insert",
    include_disabled: bool = False,
) -> dict[str, Any]:
    """A new row as the screen's `addRow` makes it from `container` (one id or several merged in order),
    with `values` set on top. `row_status=None` leaves `rowStatus` out (for bodies the screen builds with
    `extractToJSON` alone)."""
    conts = [container] if isinstance(container, str) else list(container)
    row: dict[str, Any] = {}
    for cont in conts:
        for name, default in fields(screen, cont, include_disabled=include_disabled):
            row.setdefault(name, default)
    if row_status is not None:
        row["rowStatus"] = row_status
    if values:
        row.update(values)
    return row


def missing_keys(screen: str, container: str | tuple[str, ...] | list[str], row: dict[str, Any]) -> list[str]:
    """Fields of the screen's container that `row` lacks (for tests and self-checks)."""
    conts = [container] if isinstance(container, str) else list(container)
    want: list[str] = []
    for cont in conts:
        want += field_names(screen, cont)
    return [k for k in want if k not in row]
