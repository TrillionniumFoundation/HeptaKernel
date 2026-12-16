#!/usr/bin/env python3
"""Run only pinned Python analysis bytes; never execute a subject."""
import hashlib
from pathlib import Path

CORE_SHA256 = "a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2"
analysis_source = Path(__file__).resolve().with_name("hia_linux_scalar_machine.py")
analysis_bytes = analysis_source.read_bytes()
if hashlib.sha256(analysis_bytes).hexdigest() != CORE_SHA256:
    raise SystemExit("Analysis-core source hash mismatch.")
analysis_globals = {
    "__file__": str(analysis_source),
    "__name__": "hia_linux_scalar_machine_verified",
}
exec(compile(analysis_bytes, str(analysis_source), "exec",
             flags=0, dont_inherit=True, optimize=0), analysis_globals)

if __name__ == "__main__":
    raise SystemExit(analysis_globals["main"](
        "linux-brk-preflight", Path(__file__), analysis_bytes))
