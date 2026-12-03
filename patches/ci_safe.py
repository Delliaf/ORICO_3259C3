#!/usr/bin/env python3
"""Source-only W08 checks. No SPI input, dependency download or release claim."""
import argparse
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
# Explicit classes exclude RealBaseline and Real, even if an input is present.
GROUPS = {
    "formats": (".", 6, ("test_builder.CRC", "test_builder_v2.Codec")),
    "native-policy": ("native", 21, ("test_native", "test_multi", "test_durability")),
    "experiment-policy": ("experiments", 89, (
        "test_capacity_guard", "test_cross_complete", "test_cross_eval", "test_e2_eval",
        "test_exp02", "test_f03", "test_f03_capacity", "test_f03_end", "test_identity",
        "test_memory_eval", "test_parking_session", "test_qualify", "test_w1_eval")),
}


def clean_env(home):
    # No inherited tokens, ORICO_BASELINE, PYTHONPATH, or compiler overrides.
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home),
               TEMP=str(home), TMP=str(home), PYTHONDONTWRITEBYTECODE="1")
    return env


def child(name):
    if "ORICO_BASELINE" in os.environ:
        raise ValueError("private input forbidden in CI-safe child")
    directory, expected, modules = GROUPS[name]
    sys.path.insert(0, str(HERE / directory))
    suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
    if suite.countTestCases() != expected:
        raise ValueError(f"{name}: expected {expected} tests, discovered {suite.countTestCases()}")
    with redirect_stdout(sys.stderr):
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    # unittest's wasSuccessful alone allows skipped and expected failures.
    passed = (result.wasSuccessful() and result.testsRun == expected and
              not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    return {"group": name, "expected": expected, "executed": result.testsRun,
            "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
            "failures": len(result.failures), "errors": len(result.errors), "pass": passed}


def run():
    rows = []
    with tempfile.TemporaryDirectory(prefix="w08-ci-safe-") as temp:
        home = Path(temp)
        for name in GROUPS:
            proc = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                   "--child", name], cwd=home, env=clean_env(home),
                                  capture_output=True, text=True, timeout=180)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr, end="")
            if proc.returncode != 0:
                raise ValueError(f"{name}: failed (exit {proc.returncode})")
            row = json.loads(proc.stdout)
            expected = GROUPS[name][1]
            if (row.get("group") != name or row.get("expected") != expected or
                    row.get("executed") != expected or row.get("pass") is not True or
                    any(row.get(k) != 0 for k in ("skipped", "expected_failures", "failures", "errors"))):
                raise ValueError(f"{name}: incomplete result")
            rows.append(row)
    return {"schema": 1, "scope": "source-only synthetic and policy checks", "groups": rows,
            "executed": sum(r["executed"] for r in rows), "pass": True,
            "private_input_used": False, "target_compilation": "not-run",
            "packed_image_qualification": "not-run", "hardware_validated": False,
            "release_approved": False, "gates": {f"G{i}": "not-run" for i in range(7)}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", choices=GROUPS, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        result = child(args.child) if args.child else run()
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0 if result["pass"] else 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
