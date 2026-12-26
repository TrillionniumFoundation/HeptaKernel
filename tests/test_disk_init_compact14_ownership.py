#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check compact ownership with the independent page-set and lifetime model."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_compact14 as compact
import test_disk_init_anon_ownership as reference


def suite(output, compiler):
    _, objects, _ = inputs(output)
    obj = compact.compile_provider(output, compiler, "ownership", objects[60])
    library = output / "ownership.so"
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-z,noexecstack", obj, "-o", library)
    # Reuse every independent case and all byte / canary comparisons.
    with tempfile.TemporaryFile(mode="wt", dir=output) as trace:
        campaign = reference.Campaign({"shared_library": {"path": str(library)}}, None, trace)
        reference.positive_cases(campaign)
        reference.admission_cases(campaign)
        reference.owned_state_cases(campaign)
        reference.lifetime_cases(campaign)
    require(set(campaign.statuses) == {0, -22, -5} and len(campaign.lifetimes) == 4,
            "ownership reference coverage differs")
    require(digest(obj) == compact.OBJECTS["ownership"] and digest(compiler) == compact.COMPILER,
            "ownership inputs changed")
    return dict(status="PASS", counts=dict(campaign.counts), statuses=dict(campaign.statuses),
                phases=dict(campaign.phases), object_sha256=digest(obj))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact14-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().compact14_compiler), sort_keys=True))
