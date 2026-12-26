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
}
