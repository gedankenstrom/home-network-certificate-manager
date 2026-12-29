import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pki_suite", ROOT / "bin/pki-test-suite.py")
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)


class SuiteTests(unittest.TestCase):
    def test_complete_lab_keeps_batch_and_adds_host_drill(self):
        steps = suite.laboratory_steps("a" * 64, host_adapter=True)
        commands = [command for _, command in steps]
        self.assertEqual(len(commands), 5)
        self.assertEqual(sum("--rollback-drill" in c for c in commands), 2)
        self.assertEqual(sum("--host-adapter-drill" in c for c in commands), 1)
        self.assertEqual(sum("--restore-drill" in c for c in commands), 1)
        self.assertTrue(all("--confirm-lab" in c for c in commands[1:]))

    def test_standard_suite_remains_available(self):
        commands = [command for _, command in suite.laboratory_steps("b" * 64, systemd_agent=True)]
        self.assertEqual(len(commands), 4)
        self.assertTrue(any("--systemd-agent" in c for c in commands))
        self.assertFalse(any("--host-adapter-drill" in c for c in commands))

    def test_explicit_ca_scenarios_are_separate(self):
        commands = [command for _, command in suite.laboratory_steps("a" * 64, host_adapter=True, ca_scenarios=True)]
        scenarios = [c[c.index("--ca-scenario") + 1] for c in commands if "--ca-scenario" in c]
        self.assertEqual(scenarios, ["intermediate", "renew-root"])


if __name__ == "__main__":
    unittest.main()
