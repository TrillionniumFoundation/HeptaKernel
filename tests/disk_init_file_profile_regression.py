# SPDX-License-Identifier: GPL-2.0-only
"""Cumulative regression entry points for images with mutable RAM files."""
import sys
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_access as access
import test_disk_init_file_modes as modes
import test_disk_init_openat2 as how
import test_disk_init_file_rename as rename
import test_disk_init_file_lifetime as lifetime
import test_disk_init_file_create as create
from build_disk_init_credential_queries import require

PROFILES = ("file-rename", "file-lifetime", "file-create", "statfs", "flock")


def workloads(profile="file-create"):
    stage = PROFILES.index(profile)
    result = {"directory-chmod": modes.directory_workload,
              "access": access.workload,
              "file-modes": modes.workload,
              "openat2": create.openat2_workload if stage >= 2 else how.workload,
              "file-rename": partial(rename.workload, replacement=stage >= 1)}
    if stage >= 1:
        result["file-lifetime"] = lifetime.workload
    if stage >= 2:
        result["file-create"] = create.workload
    if stage >= 3:
        import test_disk_init_statfs as statfs
        result["statfs"] = statfs.workload
    if stage >= 4:
        import test_disk_init_flock as flock
        result["flock"] = flock.workload
    return result


def host_checks(library, profile="file-create"):
    stage = PROFILES.index(profile)
    prior = how.host_checks(library, files=True, creation=stage >= 2)
    changed = rename.host_checks(library, replacement=stage >= 1)
    require(changed["directory_cases"] == 250, "directory rename matrix")
    nested = dict(frames=changed["frames"], retained=prior)
    if stage >= 1:
        latest = create.host_checks(library) if stage >= 2 else lifetime.host_checks(library)
        unlinked = latest["retained"] if stage >= 2 else latest
        require(unlinked["retained"] == changed["retained"], "directory controls diverged")
        unlinked["retained"] = nested
        nested = latest
    if stage >= 3:
        import test_disk_init_statfs as statfs
        latest = statfs.host_checks(library)
        latest["retained"] = nested
        nested = latest
    if stage >= 4:
        import test_disk_init_flock as flock
        latest = flock.host_checks(library)
        latest["retained"] = nested
        nested = latest
    return nested
