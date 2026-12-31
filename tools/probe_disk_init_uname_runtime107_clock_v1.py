#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the real runtime107 provider import and Linux monotonic clock domain."""
from __future__ import annotations
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    assert not sys.flags.optimize and __debug__
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
    import disk_init_uname_runtime107_provider_v1 as provider
    assert Path(provider.__file__).resolve() == ROOT / "tools/disk_init_uname_runtime107_provider_v1.py"
    domain = provider.clock_domain()
    sources = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if path.is_relative_to(ROOT) and path.suffix == ".py":
            sources[str(path.relative_to(ROOT))] = provider.identity(path)
    assert "tools/disk_init_uname_runtime107_provider_v1.py" in sources
    assert provider.clock_domain() == domain
    report = dict(schema="heptakernel.runtime107-clock-preflight.v1",
        status="CLOCK_DOMAIN_OBSERVED", provider=provider.identity(provider.__file__),
        probe=provider.identity(Path(__file__).resolve()),
        python=provider.identity(Path(sys.executable).resolve()), clock_domain=domain,
        full_provider_import_completed=True, imported_local_sources=sources,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    print(json.dumps(report, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
