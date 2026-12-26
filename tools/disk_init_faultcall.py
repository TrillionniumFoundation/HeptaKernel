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


VECTOR_SHA = "f030cd1eeda38d74dfbb8cfd662f9b9ba93eed04a752d08775df9fc949d23d17"
VECTOR_LOCK = ROOT / "compatibility/hia-stopvector/toolchain-lock.json"
VECTOR_LOCK_SHA = "d6a94ca5e359d90ac4b75ed82d5eae8e3b95d0b2d1e59c923204614ecb5a59ec"


def source(vector=False):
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
    if vector:
        data = data.replace(b"hepta.hia.program.faultcall.v1", b"hepta.hia.program.stopvector.v1", 1)
        require(sha256(data).hexdigest() == VECTOR_SHA and digest(VECTOR_LOCK) == VECTOR_LOCK_SHA,
                "stop vector source or lock differs")
    return data


def compile_owner(output, compiler, *, vector=False):
    expected = contract.VECTOR_COMPILER if vector else contract.COMPILER
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == expected, "fault-call compiler changed")
    data = source(vector)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    contract.inspect_object(raw, vector=vector)
    require(run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw and
            digest(compiler) == expected and source(vector) == data, "fault-call reproduction differs")
    if vector:
        (output / "stopvector.hepta").write_bytes(data)
    obj = output / "fault-stop.o"
    obj.write_bytes(raw)
    return obj
