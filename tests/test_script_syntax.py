import unittest
from pathlib import Path


class ScriptSyntaxTests(unittest.TestCase):
    def test_python_scripts_compile(self):
        project = Path(__file__).resolve().parents[1]
        for folder in ("bin", "backend", "host-agent"):
            for path in (project / folder).rglob("*.py"):
                with self.subTest(path=path.relative_to(project)):
                    compile(path.read_bytes(), str(path), "exec")
