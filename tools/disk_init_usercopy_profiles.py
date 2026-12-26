#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Selectable, reproducible HIA providers for the disk-init usercopy slot."""
from pathlib import Path
import sys
from typing import Callable, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_task_controls as task
import build_disk_init_directories as dirs
import build_disk_init_directory_rename as rename
import build_disk_init_directory_statx as statx
import build_disk_init_fallocate as fallocate
import build_disk_init_truncate as truncate
import build_disk_init_directory_chmod as chmod
import build_disk_init_access as access
import build_disk_init_file_modes as modes
import build_disk_init_openat2 as how
import build_disk_init_file_rename as file_rename
import build_disk_init_file_lifetime as lifetime
import build_disk_init_file_create as create
import build_disk_init_statfs as statfs
import disk_init_signal_wait as sigwait
import disk_init_sigmask as sigmask
import build_disk_init_flock as flock
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import digest, require


class Profile(NamedTuple):
    compose: Callable[[], bytes]
    builder: Callable[[Path], bytes]
    sha256: str

    def compile(self, compiler):
        source = self.compose()
        data = self.builder(compiler)
        require(digest(data) == self.sha256 and source == self.compose(),
                "changed usercopy source or object")
        return data


PROFILES = {
    "task": Profile(task.compose_task, task.compile_task,
                    "c2a2f82883ec214e5985b6ce9e22fc425e73619b86503264469d298326289671"),
    "directories": Profile(dirs.compose_directories, dirs.compile_directories,
                           "f508ad9c69e3c85855658b43da05f6d87703d2d391713cde2a7a42328151a869"),
    "rename": Profile(rename.compose_rename, rename.compile_rename,
                      "e9b5372326f01e588775651d820197d5216e4e2e3a002e6ad113b36058fe6085"),
    "directory-statx": Profile(statx.compose_directory_statx, statx.compile_directory_statx,
                               "8f7dd4261ff4bbcbd6e27b926d9cf9e215b7620121ffa2a82919a47dd2da06a3"),
    "fallocate": Profile(fallocate.compose_fallocate, fallocate.compile_fallocate,
                         "47feb99c5e11871d8240157f0cf4e4b3adc918e22ee6e74695cee9c05edca6a7"),
    "truncate": Profile(truncate.compose_truncate, truncate.compile_truncate,
                        "9077ae73ac79246d34432cabaa67469a9307e8c9ea6c822c9ecbdf550d9f24de"),
    "directory-chmod": Profile(chmod.compose_directory_chmod, chmod.compile_directory_chmod,
                               "59b29495deefd2b1a4a4e0bf2369da47986ee41684d9a2f49c2b6c41688f9ecc"),
    "access": Profile(access.compose_access, access.compile_access,
                      "6c338a3a04347bfa8397160c5f9e7e4ced1f55c2269d8e6a3c669ce0143af21e"),
    "file-modes": Profile(modes.compose_file_modes, modes.compile_file_modes,
                          "cedaf3687c0607009335a13e570cceb786414261f511985c87df916e72e646fc"),
    "openat2": Profile(how.compose_openat2, how.compile_openat2,
                       "8c1787e353b8cceb5d48b4b94a74b56279a7adcaa97b7d293b7a8008f9fa8d5b"),
    "file-rename": Profile(file_rename.compose_file_rename, file_rename.compile_file_rename,
                           "656c4f864e5e9784e9cfc1a4c180a24ea7bf19cb66b7e88ea5c8902f923fc46a"),
    "file-lifetime": Profile(lifetime.compose_file_lifetime, lifetime.compile_file_lifetime,
                             "f3c96e4d432ac158e9dc8eed9fecdc0baf5a1def5db9f2a3e70501ae21698bb1"),
    "file-create": Profile(create.compose_file_create, create.compile_file_create,
                           "eec53af9e36fa93d2bfa9f84ea93e07bdfe5731805f7fdf7059cf56555bed4de"),
    "statfs": Profile(statfs.compose_statfs, statfs.compile_statfs,
                      "b13aea088851239bd64b68b7a477a0a7cdec4565ac78e610942f9ae583f5b02d"),
    "flock": Profile(flock.compose_flock, flock.compile_flock,
                     "f1d1bbe6aa31a8f8d146c9cfcf64ef623f786225121163a11b895f1c9c819019"),
    "sigmask": Profile(sigmask.compose, sigmask.compile_signal,
                       "11367c44daa8e6d88facb270d246be949730c77250d7fc3a4058103e3ebd56ea"),
    "signal-wait": Profile(sigwait.compose, sigwait.compile_signal,
                       "d7d5a3148e68d0f9a9bd513436eca2c0679c8d4b5f94bb46001c954e99489a25"),
}


def build_profile(name, compiler, disjoint, output):
    import build_disk_init_compat as compat
    current = PROFILES[name]
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o" and
            digest(objects[75].read_bytes()) == task.PARENT, "usercopy mismatch")
    disjoint = disjoint.resolve(strict=True)
    require(digest(disjoint.read_bytes()) == base.COMPILER and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "disjoint compiler or bridge mismatch")
    bridge, source = compat.compose(), current.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / f"{name}.hepta").write_bytes(source)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(current.compile(compiler))
    require(source == current.compose() and bridge == compat.compose(), "inputs changed")
    base.link(output, objects)
    return dict(profile=name, native_objects=len(objects), full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], output / f"{name}.hepta", output / "guest.elf",
                    output / "guest32.elf")})
