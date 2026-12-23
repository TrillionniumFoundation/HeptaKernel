#!/usr/bin/env python3
"""Run the unchanged readonly-alias model suite from an isolated interpreter."""
from pathlib import Path
import runpy
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__):
    raise SystemExit("Use python3 -I -S -B with assertions enabled")

root = Path(__file__).resolve().parents[1]
tests = root / "tests"
sys.path.insert(0, str(tests))
runpy.run_path(str(tests / "test_linux_time64_readonly_alias_models.py"), run_name="__main__")
