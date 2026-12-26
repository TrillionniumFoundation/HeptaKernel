# SPDX-License-Identifier: GPL-2.0-only
"""Select a normalized exception frame or ordinary status at the shared HIA stop entry."""
from hashlib import sha256

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_fault_capture as capture
import disk_init_stop_outcome as stop
import faultcall_contract as contract

SOURCE = ROOT / "src/disk_init_faultcall.hepta"
SOURCE_SHA = "a1e5e46c96987c90f5b77724c6e565666b96f838ae996916e6058392ac65874f"
PREVIOUS = "d1c2578297d5eaf7fcbf086c38c5d6b5039e6521bff8ebb6a1c285b11af641b3"
FRAME = 0x441000 - 208


def source():
    data = SOURCE.read_bytes()
    prior = stop.source()
    a = b"fn stop_outcome_status("
    b = b"  status_at:usize ="
    require(sha256(data).hexdigest() == SOURCE_SHA and
            data[data.index(a):data.index(b"fn faultcall_publish(")] ==
            prior[prior.index(a):prior.index(b"fn native_disk_init_stop_start(")] and
            data[data.index(b):] == prior[prior.index(b):prior.index(b"block invalid()")] +
            b"end\n" + prior[prior.index(b"fn stop_start_read_word("):],
            "fault or original stop source differs")
    return data


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == contract.COMPILER, "fault-call compiler changed")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    contract.inspect_object(raw)
    require(run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw and
            digest(compiler) == contract.COMPILER and source() == data, "fault-call reproduction differs")
    obj = output / "fault-stop.o"
    obj.write_bytes(raw)
    return obj
