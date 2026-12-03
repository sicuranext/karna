"""The console's HTTP contract, end to end.

Runs contract/scenario.py in its own process (it configures the console through
the environment before importing it) and compares the normalized result with
contract/http_contract.json: every response, and every request the console made
to Kong and to the model. A refactor must leave it unchanged. After an intended
change, regenerate with `python contract/scenario.py --update` and review the
diff of the golden file.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCENARIO = HERE / "contract" / "scenario.py"
GOLDEN = HERE / "contract" / "http_contract.json"
# The golden file records what the console answers with the framework versions
# it ships with (validation messages, status codes): compare only on those.
FRAMEWORK = ("fastapi", "starlette", "httpx")


def _version_mismatch() -> str | None:
    from importlib.metadata import PackageNotFoundError, version
    pinned = {}
    for line in (HERE / "requirements.txt").read_text().splitlines():
        name, sep, rest = line.partition("==")
        if sep and name.strip() in FRAMEWORK:
            pinned[name.strip()] = rest.split()[0].rstrip("\\").strip()
    for name, wanted in pinned.items():
        try:
            installed = version(name)
        except PackageNotFoundError:
            installed = None
        if installed != wanted:
            return f"{name} {installed} installed, {wanted} pinned: install requirements.txt to run this test"
    return None


class HttpContractTest(unittest.TestCase):
    def test_responses_and_outbound_requests_match_the_golden_file(self):
        mismatch = _version_mismatch()
        if mismatch:
            self.skipTest(mismatch)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "actual.json"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("KARNA_", "KONG_"))}
            proc = subprocess.run([sys.executable, "-W", "ignore", str(SCENARIO), "--out", str(out)],
                                  cwd=HERE, env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-4000:])
            actual = json.loads(out.read_text(encoding="utf-8"))
        expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertEqual([s["step"] for s in actual["steps"]], [s["step"] for s in expected["steps"]])
        for got, want in zip(actual["steps"], expected["steps"]):
            self.maxDiff = None
            self.assertEqual(got, want, f"step {want['step']!r} differs")


if __name__ == "__main__":
    unittest.main()
