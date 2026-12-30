import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

import vector_one


class LauncherTests(unittest.TestCase):
    def run_main(self, *arguments: str):
        with mock.patch.object(sys, "argv", ["vector_one.py", *arguments]):
            with mock.patch.object(vector_one, "start", return_value=0) as start:
                vector_one.main()
        return start.call_args.args

    def test_default_start_runs_everything_on_loopback(self):
        components, brain_host = self.run_main("start")
        self.assertEqual(components, ["brain", "console", "agent"])
        self.assertEqual(brain_host, "127.0.0.1")

    def test_only_selected_components_are_built(self):
        components, brain_host = self.run_main("start", "--only", "brain", "console", "--brain-host", "0.0.0.0")
        commands = vector_one.build_commands(components, brain_host)
        self.assertEqual([name for name, _, _ in commands], ["Brain", "Console"])
        brain = commands[0][1]
        self.assertEqual(brain[brain.index("--host") + 1], "0.0.0.0")

    def test_agent_can_run_alone(self):
        commands = vector_one.build_commands(["agent"], "127.0.0.1")
        self.assertEqual([name for name, _, _ in commands], ["Agent"])

    def test_agent_only_needs_neither_npm_nor_the_brain(self):
        found = {"dotnet": "/usr/bin/dotnet"}
        with (
            mock.patch.object(vector_one, "LOCK_FILE", Path(__file__).with_name("missing.lock")),
            mock.patch.object(vector_one.shutil, "which", side_effect=found.get),
            mock.patch.object(vector_one, "has_analyst_accounts") as accounts,
            mock.patch.object(vector_one.subprocess, "Popen", side_effect=OSError("stop here")) as popen,
        ):
            self.assertEqual(vector_one.start(["agent"], "127.0.0.1"), 1)
        accounts.assert_not_called()
        self.assertEqual(popen.call_args.args[0][0], "/usr/bin/dotnet")


if __name__ == "__main__":
    unittest.main()
