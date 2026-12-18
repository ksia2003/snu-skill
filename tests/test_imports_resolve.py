"""Every `from .module import name` in the package names something that exists.

Imports inside functions run only when that path runs, and tests often replace the function that
holds them; a name removed elsewhere would then break a feature for students with every test green.
"""

from __future__ import annotations

import ast
import importlib
import unittest
from pathlib import Path

PKG = Path(__file__).resolve().parents[1] / "snu_core"


class RelativeImportsTest(unittest.TestCase):
    def test_every_relative_import_resolves(self):
        missing = []
        for fp in sorted(PKG.rglob("*.py")):
            rel = fp.relative_to(PKG.parent).with_suffix("")
            here = ".".join(rel.parts)
            package = here if fp.name == "__init__.py" else here.rsplit(".", 1)[0]
            if fp.name == "__init__.py":
                here = here.rsplit(".", 1)[0]
            for node in ast.walk(ast.parse(fp.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.ImportFrom) or not node.level:
                    continue
                base = importlib.import_module(("." * node.level) + (node.module or ""), package)
                for alias in node.names:
                    if alias.name == "*" or hasattr(base, alias.name):
                        continue
                    try:
                        importlib.import_module(f"{base.__name__}.{alias.name}")
                    except ImportError:
                        missing.append(f"{fp.relative_to(PKG.parent)}:{node.lineno} {base.__name__}.{alias.name}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
