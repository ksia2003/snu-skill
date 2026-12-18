import argparse
import ast
import contextlib
import io
import json
import re
import shlex
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from snu_core import cli, cli_text, mcp_server, registry, toolref  # noqa: E402

_TOOLS = sorted(map(re.escape, registry.TOOL_MAP), key=len, reverse=True)
# A tool name outside a mark: not after the mark's opening character, a word character, "." or "/".
_BARE_RE = re.compile("(?<![A-Za-z0-9_./\ue000])(" + "|".join(_TOOLS) + r")(?![A-Za-z0-9_])")
_MARK_RE = re.compile("\ue000([^\ue000-\ue003]*)\ue001")
_SOURCES = [
    p for p in sorted((ROOT / "snu_core").rglob("*.py")) if p.name not in ("registry.py", "mcp_server.py", "cli_text.py", "toolref.py")
]


def _string_literals(path: Path):
    """(line, text) of each string literal outside docstrings; f-string fields become the sample value X1."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and body:
            first = body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docs.add(id(first.value))
    inner = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            inner.update(id(v) for v in node.values)
            yield node.lineno, "".join(v.value if isinstance(v, ast.Constant) else "X1" for v in node.values)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs and id(node) not in inner:
            yield node.lineno, node.value


def _check_command(command: str, commands: dict[str, argparse.ArgumentParser]) -> str | None:
    """Why `command` would not run, or None. Missing required arguments are allowed (they're hints)."""
    words = shlex.split(command)
    if words[:1] != ["snu"]:
        return "does not start with snu"
    words = words[1:]
    for n in range(len(words), 0, -1):
        path = " ".join(words[:n])
        if path in commands and not any(isinstance(a, argparse._SubParsersAction) for a in commands[path]._actions):
            leaf, rest = commands[path], words[n:]
            break
    else:
        return "no such command"
    by_flag = {s: a for a in leaf._actions for s in a.option_strings}
    positionals = [a for a in leaf._actions if not a.option_strings]
    seen = 0
    i = 0
    while i < len(rest):
        w = rest[i]
        if w.startswith("--"):
            flag, eq, _ = w.partition("=")
            action = by_flag.get(flag)
            if action is None:
                return f"unknown option {w}"
            if action.nargs != 0 and not eq:
                if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
                    return f"{w} needs a value"
                i += 1
        else:
            if seen >= len(positionals):
                return f"extra word {w}"
            choices = positionals[seen].choices
            if choices and w not in choices and w != "X1":
                return f"{w} not one of {sorted(choices)}"
            seen += 1
        i += 1
    return None


def _fill(spec: str) -> str:
    """Replace an f-string field (X1) by a value its option accepts: the first choice, when it has choices."""
    tool, _, args = spec.partition(" ")
    table, _ = cli_text._table()
    leaf = table.get(tool, ("", None))[1]
    if leaf is None or "X1" not in args:
        return spec
    by_name = {}
    for a in leaf._actions:
        for s in a.option_strings:
            by_name[s[2:].replace("-", "_")] = a
        if not a.option_strings:
            by_name[a.dest] = a
    out = []
    for word in args.split():
        key, _, value = word.partition("=")
        action = by_name.get(key)
        if value == "X1" and action is not None and action.choices:
            value = sorted(c for c in action.choices if c)[0]
        out.append(f"{key}={value}")
    return f"{tool} {' '.join(out)}"


class SourceTest(unittest.TestCase):
    def test_every_tool_has_a_real_command(self) -> None:
        table, commands = cli_text._table()
        self.assertEqual(set(table), set(registry.TOOL_MAP))
        for tool, (path, _leaf) in table.items():
            self.assertIn(path.split(" --")[0], commands, tool)

    def test_messages_name_tools_only_through_marks(self) -> None:
        # Unmarked names reach a student at the command line as tool names they can't run.
        for path in _SOURCES:
            for line, text in _string_literals(path):
                if re.fullmatch(r"[a-z_]+", text):
                    continue  # an identifier, not a sentence
                self.assertEqual(_BARE_RE.findall(text), [], f"{path.name}:{line}: {text[:120]}")
                self.assertNotRegex(text, r"(?<![\ue000\w])execute=true", f"{path.name}:{line}")

    def test_every_mark_becomes_a_command_that_runs(self) -> None:
        _, commands = cli_text._table()
        checked = 0
        for path in _SOURCES:
            for line, text in _string_literals(path):
                for spec in _MARK_RE.findall(text):
                    cmd = cli_text.command_for(_fill(spec))
                    self.assertIsNotNone(cmd, f"{path.name}:{line}: {spec}")
                    if cmd != "--execute":
                        self.assertIsNone(_check_command(cmd, commands), f"{path.name}:{line}: `{cmd}`")
                    checked += 1
        self.assertGreater(checked, 150)


class CommandForTest(unittest.TestCase):
    def test_samples(self) -> None:
        cases = {
            "sports_login": "snu sports login",
            "auth_mobile_login": "snu auth login --mobile",
            "mysnu_cert_history kind=postal": "snu mysnu cert history --kind postal",
            "mysnu_cert_postal_info countries=true": "snu mysnu cert postal-info --countries",
            "mysnu_cert_postal_info countries=false": "snu mysnu cert postal-info",
            "library_booking_act act=return": "snu library seat return",
            "career_my kind=mentoring_questions": "snu career my mentoring_questions",
            "mysnu_status_apply form=leave action=cancel": "snu mysnu status-apply leave --cancel",
            "extra_counsel_book slot=20261217-0a1b kind=learning": "snu extra counsel-book learning 20261217-0a1b",
            "extra_programs keyword=...": "snu extra programs --keyword ...",
            "extra_programs keyword=a&b": "snu extra programs --keyword 'a&b'",
            "extra_programs keyword=--help": "snu extra programs --keyword=--help",
            "execute=true": "--execute",
        }
        for spec, want in cases.items():
            self.assertEqual(cli_text.command_for(spec), want, spec)

    def test_arguments_that_do_not_fit_give_no_command(self) -> None:
        for spec in (
            "career_my kind=bogus",  # not one of the choices
            "extra_programs page=abc",  # not a number
            "mysnu_cert_history kind=bad",
            "mysnu_cert_postal_info countries=maybe",
            "career_my nope=1",
            "extra_counsel_book slot=1",  # the first positional (kind) is missing
            "mysnu_status_apply form=leave action=undo",
            "no_such_tool",
        ):
            self.assertIsNone(cli_text.command_for(spec), spec)
        self.assertEqual(toolref.for_cli("\ue000career_my kind=bogus\ue001"), "`career_my kind=bogus`")

    def test_commands_parse(self) -> None:
        parser = cli.build_parser()
        for spec in ("career_my kind=mentoring_questions", "mysnu_status_apply form=leave action=cancel",
                     "extra_counsel_book slot=20261217-0a1b kind=learning", "extra_programs keyword=--help"):
            words = shlex.split(cli_text.command_for(spec))[1:]
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(words)


class RenderTest(unittest.TestCase):
    AUTHORED = "이미 로그인돼 있어. \ue000auth_save\ue001\ue002(snu auth save)\ue003로 저장하고 \ue000execute=true\ue001로 보내."

    def test_both_front_ends(self) -> None:
        self.assertEqual(toolref.for_mcp(self.AUTHORED), "이미 로그인돼 있어. `auth_save`(snu auth save)로 저장하고 `execute=true`로 보내.")
        self.assertEqual(toolref.for_cli(self.AUTHORED), "이미 로그인돼 있어. `snu auth save`로 저장하고 `--execute`로 보내.")
        hint = "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후"
        self.assertEqual(toolref.for_mcp(hint), "`snu auth login --mobile`(휴대폰 승인, 도구 `auth_mobile_login` → `auth_save`) 후")
        self.assertEqual(toolref.for_cli(hint), "`snu auth login --mobile`(휴대폰 승인) 후")

    def test_student_and_school_text_never_change(self) -> None:
        for text in (
            "과제 문법: `execute=true`, 도구 `foo`",
            "`sports_login`을 쓰는 예제 코드",
            "https://x.snu.ac.kr/?execute=true",
            r"C:\data\sports_login\file",
            "예제 sports_login 설명",
            "`auth_save`(snu auth save)",
            "A\ue002B\ue003C",  # marks in text from outside, not in a shape the code writes
            "\ue000no_such_tool\ue001",
            "\ue000sports_login",
            "A\ue002, 도구 \ue000no_such_tool\ue001\ue003B",  # MCP-only text naming an unknown tool
            "A\ue002(snu xyz)\ue003B",  # a command note with no reference before it
            "A\ue002, 도구 \ue000auth_save\ue001 → \ue000no_such_tool\ue001\ue003B",  # one unknown name keeps it all
        ):
            self.assertEqual(toolref.for_cli(text), text)
            self.assertEqual(toolref.for_mcp(text), text)

    def test_cli_json_preview_keeps_the_students_text(self) -> None:
        body = "과제 문법: `execute=true`, 도구 `foo`, `sports_login`"
        data = {"ok": True, "status": "preview", "message": body,
                "note": "보내려면 \ue000execute=true\ue001로 다시 불러.", "tool": "etl_message"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._emit(data, True, None)
        got = json.loads(out.getvalue())
        self.assertEqual(got["message"], body)
        self.assertEqual(got["note"], "보내려면 `--execute`로 다시 불러.")
        self.assertEqual(got["tool"], "etl_message")

    def test_long_text_stays_fast(self) -> None:
        long = ("\ue000career_my kind=mentor\ue001 본문 " * 5000) + "\ue000" + "a" * 50000
        start = time.perf_counter()
        toolref.for_cli(long)
        toolref.for_mcp(long)
        self.assertLess(time.perf_counter() - start, 1.0)


class FrontEndTest(unittest.TestCase):
    def test_mcp_request_id_is_passed_back_untouched(self) -> None:
        payload = {"jsonrpc": "2.0", "id": "id\ue000sports_login\ue001", "result": {"note": "\ue000sports_login\ue001"}}
        out = toolref.render_data(payload, "mcp", skip_keys=toolref.PROTOCOL_KEYS)
        self.assertEqual(out["id"], payload["id"])
        self.assertEqual(out["result"]["note"], "`sports_login`")
        batch = toolref.render_data([payload], "mcp", skip_keys=toolref.PROTOCOL_KEYS)
        self.assertEqual(batch[0]["id"], payload["id"])

    def test_cli_error_message(self) -> None:
        def boom(_args):
            raise cli.auth.AuthRequiredError("로그인이 풀렸어. \ue000sports_login\ue001부터 다시 해 줘.")

        err = io.StringIO()
        args = argparse.Namespace(func=boom, json=False, module="sports")
        parser = mock.Mock()
        parser.parse_args.return_value = args
        with mock.patch.object(cli, "build_parser", return_value=parser), contextlib.redirect_stderr(err):
            # the sports site's own login, not the SSO: an auth problem, not "[재로그인 필요]"
            self.assertEqual(cli.main([]), 1)
        self.assertIn("[인증 문제]", err.getvalue())
        self.assertIn("`snu sports login`부터", err.getvalue())
        self.assertNotRegex(err.getvalue(), "[\ue000-\ue003]")

    def test_cli_text_printed_directly_is_rendered_too(self) -> None:
        def direct(_args):
            print("다음은 \ue000sports_my_reservations\ue001로 확인해.")
            return 0

        out = io.StringIO()
        args = argparse.Namespace(func=direct, json=False, module="sports")
        parser = mock.Mock()
        parser.parse_args.return_value = args
        with mock.patch.object(cli, "build_parser", return_value=parser), contextlib.redirect_stdout(out):
            cli.main([])
        self.assertEqual(out.getvalue(), "다음은 `snu sports my`로 확인해.\n")
        self.assertIs(sys.stdout.__class__.__name__ != "_CliRefStream", True)

    def test_mcp_results_and_errors_carry_tool_names_and_no_marks(self) -> None:
        spec = mock.Mock(schema={"type": "object", "properties": {}, "additionalProperties": False}, returns_images=False,
                         access_tier="public", read_only=True, destructive=False)
        spec.handler = lambda a: {"ok": True, "note": "\ue000sports_login\ue001\ue002(snu sports login)\ue003부터."}
        with mock.patch.dict(mcp_server.TOOL_MAP, {"x_tool": spec}):
            res = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x_tool", "arguments": {}}})
        text = res["result"]["content"][0]["text"]
        self.assertIn("`sports_login`(snu sports login)부터.", json.loads(text)["note"])
        self.assertNotRegex(json.dumps(res, ensure_ascii=False), "[\ue000-\ue003]")

        spec.handler = mock.Mock(side_effect=cli.auth.AuthRequiredError("다시 \ue000auth_save\ue001."))
        with mock.patch.dict(mcp_server.TOOL_MAP, {"x_tool": spec}):
            res = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "x_tool", "arguments": {}}})
        dumped = json.dumps(res, ensure_ascii=False)
        self.assertIn("`auth_save`", dumped)
        self.assertNotRegex(dumped, "[\ue000-\ue003]")


if __name__ == "__main__":
    unittest.main()
