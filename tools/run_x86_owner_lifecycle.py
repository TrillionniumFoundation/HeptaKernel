#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use explicit module paths for future lifecycle campaigns.

The original lifecycle driver and its accepted r3 receipt remain unchanged.
This entrypoint is itself included in new report source inventories.
"""
from __future__ import annotations
import importlib.util,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]


def exact_module(name,path):
    path=Path(path).resolve()
    spec=importlib.util.spec_from_file_location(name,path)
    if spec is None or spec.loader is None:raise ValueError("Cannot load exact source: "+str(path))
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve()!=path:raise ValueError("Imported source path changed")
    return module


def configure(driver,repository,support_root,*,source_root=ROOT):
    repository,support_root,source_root=map(lambda p:Path(p).resolve(),(repository,support_root,source_root))
    # These modules contain top-level path insertion. Load each named dependency
    # from its assigned source role, then pin the shared canonical module names
    # before the inherited support driver's loader imports them.
    paths={
        "normalize_x86_owner_current_frame_v1":repository/"tools/normalize_x86_owner_current_frame_v1.py",
        "admit_x86_owner_current_frame_v1":repository/"tools/admit_x86_owner_current_frame_v1.py",
        "bootstrap_hia_kernel":repository/"tools/bootstrap_hia_kernel.py",
        "build_x86_owner_current_frame_v1":repository/"tools/build_x86_owner_current_frame_v1.py",
        "virtio_blk_legacy_support":repository/"tests/virtio_blk_legacy_support.py",
        "runtime103_qmp_binding":repository/"tools/runtime103_qmp_binding.py",
        "x86_owner_current_frame_guest_evidence":support_root/"tools/x86_owner_current_frame_guest_evidence.py",
        "owner_qemu_runtime":support_root/"tools/owner_qemu_runtime.py",
        "bootstrap_hia_kernel_rf":repository/"tools/bootstrap_hia_kernel_rf.py",
        "test_x86_owner_current_frame_qemu":support_root/"tests/test_x86_owner_current_frame_qemu.py",
        "x86_owner_lifecycle_cases":source_root/"tools/x86_owner_lifecycle_cases.py",
        "x86_owner_lifecycle_evidence":source_root/"tools/x86_owner_lifecycle_evidence.py"}
    modules={name:exact_module(name,path) for name,path in paths.items()}
    modules["test_x86_owner_current_frame_qemu"].load(repository)
    for name,path in paths.items():
        if Path(sys.modules[name].__file__).resolve()!=path:
            raise ValueError("Nested import changed an assigned source role: "+name)
    driver.cases=modules["x86_owner_lifecycle_cases"]
    driver.owner=modules["build_x86_owner_current_frame_v1"]
    driver.elf=modules["virtio_blk_legacy_support"].elf
    driver.original=modules["test_x86_owner_current_frame_qemu"]
    driver.qmp=modules["runtime103_qmp_binding"]
    driver.trace_support=modules["x86_owner_current_frame_guest_evidence"]
    driver.runtime=modules["owner_qemu_runtime"]
    driver.evidence=modules["x86_owner_lifecycle_evidence"]
    driver.SELECTED_LIFECYCLE_MODULES=modules
    return {name:str(Path(module.__file__).resolve()) for name,module in modules.items()}


def entry():
    driver=exact_module("_owner_lifecycle_frozen_driver",ROOT/"tests/test_x86_owner_lifecycle_qemu.py")
    inherited_sources=driver.source_inputs
    def sources(repository):
        result=inherited_sources(repository)
        result[str(Path(__file__).resolve())]=driver.identity(__file__)
        for module in driver.SELECTED_LIFECYCLE_MODULES.values():
            path=str(Path(module.__file__).resolve());result[path]=driver.identity(path)
        return result
    driver.load=lambda repository,support:configure(driver,repository,support)
    driver.source_inputs=sources
    driver.main()


if __name__=="__main__":entry()

