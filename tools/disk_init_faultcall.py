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


GATE_SOURCE = ROOT / "src/disk_init_fault_gate.hepta"
GATE_LOCK = ROOT / "compatibility/hia-faultgate/toolchain-lock.json"
GATE_SHA = "1de97b6f37d21b136efb3d7c7f5f98efd9fc843bf1dde6083683bb03dbeb2634"
GATE_LOCK_SHA = "5a22e320b19ec10ff4449e37ee917c8cfccd529fe10043c9e2d89772d550f488"
HALT_SOURCE = ROOT / "src/disk_init_halt_stop.hepta"
HALT_LOCK = ROOT / "compatibility/hia-haltstop/toolchain-lock.json"
HALT_SHA = "8efe292d97784cf970bfd8224671ae09c900c28725386ec393f6b6166840a8c4"
HALT_LOCK_SHA = "0918b73812771138558e9edae87f6efa4cb9cdaf370ef60301278c0f1f392a7e"
VECTOR_SHA = "f030cd1eeda38d74dfbb8cfd662f9b9ba93eed04a752d08775df9fc949d23d17"
VECTOR_LOCK = ROOT / "compatibility/hia-stopvector/toolchain-lock.json"
VECTOR_LOCK_SHA = "d6a94ca5e359d90ac4b75ed82d5eae8e3b95d0b2d1e59c923204614ecb5a59ec"


def source(vector=False, *, halt=False, gate=False):
    if gate:
        require(vector and halt and digest(GATE_LOCK) == GATE_LOCK_SHA, "unbound IST1 profile")
        prior = source(True, halt=True)
        data = GATE_SOURCE.read_bytes()
        start = b"fn native_disk_init_stop_start("
        require(sha256(data).hexdigest() == GATE_SHA and data[data.index(start):] == prior[prior.index(start):],
                "IST1 private stop body differs")
        return data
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
    if halt:
        require(vector and digest(HALT_LOCK) == HALT_LOCK_SHA, "unbound stop transfer profile")
        prior = data
        data = HALT_SOURCE.read_bytes()
        # Retain the original two providers, capture and publication logic.
        require(sha256(data).hexdigest() == HALT_SHA and
                data[data.index(b"block resolve("):data.index(b"  jump stopped()")] ==
                prior[prior.index(b"block resolve("):prior.index(b"  ret(done)")] and
                data[data.index(b"fn stop_outcome_shape("):] == prior[prior.index(b"fn stop_outcome_shape("):],
                "terminal stop implementation differs")
    return data


def compile_owner(output, compiler, *, vector=False, halt=False, gate=False):
    expected = contract.GATE_COMPILER if gate else contract.HALT_COMPILER if halt else contract.VECTOR_COMPILER if vector else contract.COMPILER
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == expected, "fault-call compiler changed")
    data = source(vector, halt=halt, gate=gate)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    contract.inspect_object(raw, vector=vector, halt=halt, gate=gate)
    require(run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw and
            digest(compiler) == expected and source(vector, halt=halt, gate=gate) == data, "fault-call reproduction differs")
    if vector:
        (output / ("faultgate.hepta" if gate else "haltstop.hepta" if halt else "stopvector.hepta")).write_bytes(data)
    obj = output / "fault-stop.o"
    obj.write_bytes(raw)
    return obj
