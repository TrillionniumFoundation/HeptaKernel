#!/usr/bin/env python3
"""Check the sparse checkout before running the unchanged locked bootstrap.

The released bootstrap remains byte-identical for downstream compiler source
closures. This invocation layer adds admission only; the original main function
still runs every source, compiler, artifact, and post-build qualification gate.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "kernel_bootstrap_release", ROOT / "tools/bootstrap_hia_kernel.py"
)
bootstrap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bootstrap)


def require_atomic_observer(root: Path) -> None:
    observer = root / "tests/fixtures/hia_kernel_atomic64_observer.c"
    if not observer.is_file():
        raise SystemExit(
            "Missing kernel-profile qualification input: " + str(observer)
            + ". Include tests/fixtures in the pinned Hepta sparse checkout "
            "or restore the file from that same commit using a full checkout, "
            "then retry. Native compilation has not started."
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    root, output = arguments.root.resolve(), arguments.output.resolve()
    # Preserve the original admission order before checking the extra input.
    # The unchanged main repeats these checks and owns the complete build.
    if output.exists():
        raise SystemExit("Use a new output directory; previous evidence is retained")
    lock = json.loads(bootstrap.LOCK.read_bytes())
    if any(key.startswith("HEPTA_HIA_") for key in os.environ):
        raise SystemExit("Run without HEPTA_HIA_ owner selectors")
    bootstrap.source_identity(root, lock["commit"])
    require_atomic_observer(root)
    return bootstrap.main()


if __name__ == "__main__":
    raise SystemExit(main())
