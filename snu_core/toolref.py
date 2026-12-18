"""Tool references in messages, shown the way each front end can act on them.

Library messages name the next step by its MCP tool. They mark it explicitly instead of writing
plain backticks, so student text and school pages (which can contain backticks too) are never
mistaken for a reference:

    "\\ue000sports_login\\ue001"              a tool reference, optionally with key=value arguments
    "\\ue000execute=true\\ue001"              the "really send" switch
    "\\ue002(snu auth save)\\ue003"           text only MCP clients need, right after a reference
    "\\ue002, 도구 \\ue000a\\ue001 → ...\\ue003"   the MCP tool hint inside a login message

`for_mcp` shows a reference as `sports_login`; `for_cli` as the command that does the same
(`snu sports login`), dropping the MCP-only text. Only these exact shapes with a known tool are
rendered; these private-use characters anywhere else (text from outside) are left as they are.
"""

from __future__ import annotations

import re
from typing import Any

REF_OPEN, REF_CLOSE = "\ue000", "\ue001"
MCP_OPEN, MCP_CLOSE = "\ue002", "\ue003"
MARKS = (REF_OPEN, REF_CLOSE, MCP_OPEN, MCP_CLOSE)

_SPEC = r"execute=true|[a-z][a-z0-9_]{0,60}(?: [a-z_]{1,40}=[^\s\ue000-\ue003]{0,200}){0,10}"
_REF_RE = re.compile("\ue000(" + _SPEC + ")\ue001")
# a reference followed by the command it stands for, for MCP clients: "`auth_save`(snu auth save)"
_PAIR_RE = re.compile("\ue000(" + _SPEC + ")\ue001\ue002(" + r"\(`?snu [^()`\ue000-\ue003]{1,200}`?\)" + ")\ue003")
# the MCP tool hint inside a login message: ", 도구 `a` → `b`"
_HINT_RE = re.compile("\ue002, 도구 \ue000([a-z_]{1,60})\ue001((?: → \ue000[a-z_]{1,60}\ue001){0,4})\ue003")
_HINT_NAME_RE = re.compile("\ue000([a-z_]{1,60})\ue001")

# JSON-RPC envelope fields are the client's own values and are passed back untouched.
PROTOCOL_KEYS = frozenset({"jsonrpc", "id", "method"})


def ref(spec: str) -> str:
    return f"{REF_OPEN}{spec}{REF_CLOSE}"


def has_marks(text: str) -> bool:
    return any(m in text for m in MARKS)


def _known(spec: str) -> bool:
    if spec == "execute=true":
        return True
    from .registry import TOOL_MAP

    return spec.split(" ", 1)[0] in TOOL_MAP


def _hint_tools(m: re.Match[str]) -> list[str]:
    return [m.group(1)] + _HINT_NAME_RE.findall(m.group(2))


def _hint_for_mcp(m: re.Match[str]) -> str:
    if not all(_known(n) for n in _hint_tools(m)):
        return m.group(0)
    return ", 도구 " + " → ".join(f"`{n}`" for n in _hint_tools(m))


def _hint_for_cli(m: re.Match[str]) -> str:
    return "" if all(_known(n) for n in _hint_tools(m)) else m.group(0)


def _ref_for_mcp(m: re.Match[str]) -> str:
    return f"`{m.group(1)}`" if _known(m.group(1)) else m.group(0)


def _command(spec: str) -> str:
    from . import cli_text

    return cli_text.command_for(spec) or spec


def _ref_for_cli(m: re.Match[str]) -> str:
    return f"`{_command(m.group(1))}`" if _known(m.group(1)) else m.group(0)


# One pass over all three shapes, so a span left alone (it names an unknown tool) isn't picked
# apart by a later pass.
_ANY_RE = re.compile("|".join(f"(?:{r.pattern})" for r in (_PAIR_RE, _HINT_RE, _REF_RE)))


def _render(text: str, cli: bool) -> str:
    def one(m: re.Match[str]) -> str:
        whole = m.group(0)
        pair = _PAIR_RE.fullmatch(whole)
        if pair:
            if not _known(pair.group(1)):
                return whole
            return f"`{_command(pair.group(1))}`" if cli else f"`{pair.group(1)}`{pair.group(2)}"
        hint = _HINT_RE.fullmatch(whole)
        if hint:
            return _hint_for_cli(hint) if cli else _hint_for_mcp(hint)
        ref_m = _REF_RE.fullmatch(whole)
        assert ref_m is not None
        return _ref_for_cli(ref_m) if cli else _ref_for_mcp(ref_m)

    return _ANY_RE.sub(one, text)


def for_mcp(text: str) -> str:
    return _render(text, cli=False) if has_marks(text) else text


def for_cli(text: str) -> str:
    return _render(text, cli=True) if has_marks(text) else text


def render_data(value: Any, mode: str, *, skip_keys: frozenset[str] = frozenset()) -> Any:
    """`value` with every string's references shown for `mode` ("mcp" or "cli").

    Keys are left as they are, and so are the values of `skip_keys` at the top level (and in each
    message of a JSON-RPC batch).
    """
    fn = for_cli if mode == "cli" else for_mcp

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            return fn(v)
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, tuple):
            return tuple(walk(x) for x in v)
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    if skip_keys and isinstance(value, dict):
        return {k: (v if k in skip_keys else walk(v)) for k, v in value.items()}
    if skip_keys and isinstance(value, list):
        return [render_data(v, mode, skip_keys=skip_keys) for v in value]
    return walk(value)
