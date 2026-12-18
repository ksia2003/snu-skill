import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import install as installer  # noqa: E402


class InstallerClosingMessageTest(unittest.TestCase):
    def _run(self) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with mock.patch.object(Path, "home", return_value=Path(tmp)), contextlib.redirect_stdout(out):
                self.assertEqual(installer.main(["--target", "claude", "--copy"]), 0)
            return out.getvalue()

    def test_does_not_offer_web_ai_connectors(self) -> None:
        # Web AI apps can't reach SNU sites, so the installer must not point students at them.
        text = self._run()
        for word in ("웹사이트 AI", "ChatGPT", "커스텀 커넥터", " serve "):
            self.assertNotIn(word, text)

    def test_points_at_the_phone_login_next(self) -> None:
        text = self._run()
        self.assertIn("auth login --mobile", text)
        self.assertIn("auth save", text)
        # comments on the command line would be passed to the program as arguments on Windows
        for line in text.splitlines():
            if "auth login --mobile" in line:
                self.assertNotIn("#", line)
                self.assertNotIn("<", line)  # "<id>" is a redirection in every shell


class SnuCommandTest(unittest.TestCase):
    def test_posix_path_with_spaces_survives_the_shell(self) -> None:
        import shlex

        launcher = Path("/tmp/my files/R&D $x/scripts/snu")
        with mock.patch.object(installer.sys, "executable", "/opt/py 3/bin/python3"):
            [(shell, run)] = installer._snu_commands(launcher, windows=False)
        self.assertEqual(shell, "")
        self.assertEqual(shlex.split(run), ["/opt/py 3/bin/python3", "-B", str(launcher)])

    def _windows(self, folder: str, *, with_cmd: bool = True, cwd: str = "elsewhere"):
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / folder / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "snu").write_text("")
            if with_cmd:
                (scripts / "snu.cmd").write_text("")
            with mock.patch.object(Path, "cwd", return_value=Path(tmp) / cwd):
                return Path(tmp), installer._snu_commands(scripts / "snu", windows=True)

    def test_windows_plain_paths_run_in_both_shells(self) -> None:
        tmp, got = self._windows("plain", cwd="plain")
        self.assertEqual(got, [("", str(Path("scripts") / "snu.cmd"))])

    def test_windows_inside_the_scripts_folder(self) -> None:
        tmp, got = self._windows("plain", cwd="plain/scripts")
        self.assertEqual(got, [("", ".\\snu.cmd")])

    def test_windows_special_characters_get_one_command_per_shell(self) -> None:
        for folder in ("with space", "R&D", "Tom $foo", "O'Neil"):
            tmp, got = self._windows(folder)
            cmd = str(tmp / folder / "scripts" / "snu.cmd")
            self.assertEqual(
                got,
                [("PowerShell", "& '" + cmd.replace("'", "''") + "'"), ("명령 프롬프트(cmd)", f'"{cmd}"')],
                folder,
            )

    def test_windows_without_snu_cmd_falls_back_to_python(self) -> None:
        with mock.patch.object(installer.sys, "executable", "C:/Program Files/Python/python.exe"):
            tmp, got = self._windows("x", with_cmd=False)
        launcher = str(tmp / "x" / "scripts" / "snu")
        self.assertEqual(got[0], ("PowerShell", f"& 'C:/Program Files/Python/python.exe' -B '{launcher}'"))
        self.assertEqual(got[1], ("명령 프롬프트(cmd)", f'"C:/Program Files/Python/python.exe" -B "{launcher}"'))


if __name__ == "__main__":
    unittest.main()
