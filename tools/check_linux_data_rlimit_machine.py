#!/usr/bin/env python3
"""Static exact-object relation; no subject execution."""
from importlib.util import cache_from_source
from pathlib import Path
import sys

analysis_dir = Path(__file__).resolve().parent
analysis_source = analysis_dir / "hia_linux_scalar_machine.py"
if Path(cache_from_source(str(analysis_source))).exists():
    raise SystemExit("Existing analysis-core bytecode cache is not admitted.")
sys.dont_write_bytecode = True
sys.path.insert(0, str(analysis_dir))
from hia_linux_scalar_machine import main

if __name__ == "__main__":
    raise SystemExit(main("linux-data-rlimit", Path(__file__)))
