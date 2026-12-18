"""Which `snu` command does what an MCP tool does, for showing tool references on the command line.

`command_for("career_my kind=mentor")` gives "snu career my mentor": the command path comes from the
CLI parser itself (plus a few aliases), and each key=value argument is mapped onto that command's own
option or positional, checking its type and choices. A reference that doesn't fit returns None, and
the caller shows it unchanged rather than as a command that would fail. See `toolref` for how
messages mark references.
"""

from __future__ import annotations

import argparse
import re
import shlex
from functools import lru_cache
from typing import Any

# Tools whose name does not spell out their command path (the rest map by name, `-` read as `_`).
_ALIASES = {
    "auth_mobile_login": "auth login --mobile",
    "library_seats_free": "library seat free",
    "library_rooms_free": "library seat rooms",
    "library_my_bookings": "library seat my",
    "library_room_book": "library seat room-book",
    "library_booking_act": "library seat",
    "sugang_history_check": "sugang history",
    "mysnu_tuition_bill_pdf": "mysnu bill-pdf",
    "mysnu_tuition_installment": "mysnu installment",
    "mysnu_cert_print_handoff": "mysnu cert print",
    "mysnu_cert_postal_apply": "mysnu cert postal",
    "etl_submission_comment": "etl comment",
    "etl_discussion_post": "etl discuss",
    "etl_quiz_act": "etl quiz",
    "mysnu_lecture_eval": "mysnu eval",
    "mysnu_lecture_eval_submit": "mysnu eval-submit",
    "mysnu_surveys": "mysnu survey",
    "mysnu_status_changes": "mysnu status",
    "mysnu_major_programs": "mysnu majors-multi",
    "extra_my_summary": "extra me",
    "extra_my_programs": "extra history",
    "extra_my_list": "extra my",
    "career_job_stats": "career stats",
    "career_program_apply": "career apply",
    "career_program_edit": "career edit",
    "career_program_cancel": "career cancel",
    "career_mentoring_ask": "career ask",
    "career_mentoring_delete": "career ask-delete",
    "facility_room_detail": "facility room",
    "facility_my_reservations": "facility my",
    "facility_empty_classrooms": "facility empty",
    "facility_repair_reports": "facility repairs",
    "facility_repair_submit": "facility repair",
    "sports_posco_info": "sports posco",
    "sports_my_reservations": "sports my",
    "web_input": "web fill",
    "snu_doctor": "doctor",
}

# Tool arguments that become something other than "--name value" on the command line.
_ARG_RULES: dict[tuple[str, str], dict[str, str]] = {
    ("library_booking_act", "act"): {"cancel": "cancel", "return": "return", "extend": "extend", "move": "move"},
    ("mysnu_status_apply", "action"): {"cancel": "--cancel", "apply": ""},
}
# For these the argument picks the subcommand, so it goes right after the command path.
_SUBCOMMAND_ARGS = {("library_booking_act", "act")}


def _leaf_commands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    found: dict[str, argparse.ArgumentParser] = {}

    def walk(p: argparse.ArgumentParser, path: list[str]) -> None:
        if path:
            found[" ".join(path)] = p
        for action in p._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, child in action.choices.items():
                    walk(child, path + [name])

    walk(parser, [])
    return found


@lru_cache(maxsize=1)
def _table() -> tuple[dict[str, tuple[str, argparse.ArgumentParser | None]], dict[str, argparse.ArgumentParser]]:
    from . import cli, registry

    commands = _leaf_commands(cli.build_parser())
    by_name = {path.replace("-", "_").replace(" ", "_"): path for path in commands}
    table: dict[str, tuple[str, argparse.ArgumentParser | None]] = {}
    for tool in registry.TOOL_MAP:
        path = _ALIASES.get(tool) or by_name.get(tool)
        if path:
            table[tool] = (path, commands.get(path.split(" --")[0]))
    return table, commands


_ARG_RE = re.compile(r"([a-z_]{1,40})=(\S{0,200})")


def _quote(value: str) -> str:
    # A "..." placeholder reads better bare; anything else is quoted when the shell would split it.
    return value if value in ("...", "…") else shlex.quote(value)


def _fits(action: argparse.Action, value: str) -> bool:
    if value in ("...", "…"):
        return True
    if action.choices is not None and value not in action.choices:
        return False
    if callable(action.type):
        try:
            action.type(value)
        except (TypeError, ValueError, argparse.ArgumentTypeError):
            return False
    return True


def _args_for(tool: str, args: str, leaf: argparse.ArgumentParser | None) -> tuple[str, str] | None:
    """`kind=postal page=2` -> ("", " --kind postal --page 2"); None when any part has no match."""
    if not args.strip():
        return "", ""
    if leaf is None:
        return None
    pairs = []
    for word in args.split():  # each word is one key=value, checked whole: no scanning back and forth
        m = _ARG_RE.fullmatch(word)
        if m is None:
            return None
        pairs.append(m.groups())
    by_flag = {s: a for a in leaf._actions for s in a.option_strings}
    positionals = [a for a in leaf._actions if not a.option_strings and not isinstance(a, argparse._SubParsersAction)]
    sub = ""
    head: dict[int, str] = {}
    tail: list[str] = []
    for key, value in pairs:
        value = value.strip("'\"")
        rule = _ARG_RULES.get((tool, key))
        if rule is not None:
            if value not in rule:
                return None
            if (tool, key) in _SUBCOMMAND_ARGS:
                sub = f" {rule[value]}"
            elif rule[value]:
                tail.append(rule[value])
            continue
        action = by_flag.get("--" + key.replace("_", "-"))
        if action is not None:
            if action.nargs == 0:  # an on/off switch
                if value.lower() == "true":
                    tail.append(action.option_strings[-1])
                elif value.lower() != "false":
                    return None
            elif not _fits(action, value):
                return None
            elif value.startswith("-"):
                tail.append(f"{action.option_strings[-1]}={_quote(value)}")  # else read as another option
            else:
                tail.append(f"{action.option_strings[-1]} {_quote(value)}")
            continue
        idx = next((i for i, a in enumerate(positionals) if a.dest == key), None)
        if idx is None or value.startswith("-") or not _fits(positionals[idx], value):
            return None
        head[idx] = _quote(value)
    # positionals go in the order the command declares them, with none skipped
    ordered = []
    for i in range(len(positionals)):
        if i not in head:
            break
        ordered.append(head.pop(i))
    if head:
        return None
    return sub, "".join(f" {w}" for w in ordered + tail)


def command_for(spec: str) -> str | None:
    """The `snu` command for a tool reference such as "sports_login" or "career_my kind=mentor"."""
    spec = spec.strip()
    if spec == "execute=true":
        return "--execute"
    tool, _, args = spec.partition(" ")
    table, _ = _table()
    if tool not in table:
        return None
    path, leaf = table[tool]
    mapped = _args_for(tool, args, leaf)
    if mapped is None:
        return None
    sub, rest = mapped
    return f"snu {path}{sub}{rest}"
