# SPDX-License-Identifier: GPL-2.0-only
"""Observe the fixed hardware user-entry boundary inside a qualified HIA owner."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_prepare_user as ready
import entrycall_contract as contract

SOURCE = ROOT / "src/disk_init_user_entry.hepta"
SOURCE_SHA = "b17e702d213a449cd58a2d872b39caee9dec5b9200626ad732ec19d8f85264ad"
LOCK = ROOT / "compatibility/hia-entrycall/toolchain-lock.json"


def source_paths():
    return {Path(__file__).resolve(), Path(contract.__file__).resolve(), SOURCE, LOCK}


def compile_owner(output, compiler, prepared, terminal):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER and
            digest(prepared) == ready.contract.OBJECT and digest(terminal) == contract.TERMINAL_SHA,
            "user-entry compiler or provider changed")
    source = SOURCE.read_bytes()
    require(sha256(source).hexdigest() == SOURCE_SHA, "user-entry source changed")
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable entry build")
    contract.inspect_object(raw)
    ready.contract.inspect_object(prepared.read_bytes())
    contract.terminal(terminal.read_bytes())
    obj = output / "user-entry.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    direct = "    leaq initial_frame(%rip),%rdi\nenter_call_site:\n    call native_enter_user\n"
    previous = "    call " + contract.READY + "\n"
    require(assembly.count(direct) == assembly.count(previous) == 1 and
            assembly.count("enter_call_return:\nstop_outcome_returned:") == 1,
            "missing prepared entry or tagged return")
    return assembly.replace(direct, "").replace(previous, "    call " + contract.SYMBOL + "\n")


def verify(images, symbols, raw, prepared, terminal):
    require(digest(SOURCE) == SOURCE_SHA and symbols["initial_frame"] == symbols["user_context"] + 32 == 0x4C1020,
            "user-entry source or fixed frame changed")
    native = contract.terminal(terminal)
    ready.contract.bind_images(images, symbols, prepared)
    returns = contract.bind_images(images, symbols, raw)
    for image in images:
        ready.bind(image, symbols, entrycall=True)
        for name in (contract.SYMBOL, contract.READY, contract.TERMINAL, "initial_frame", "user_context"):
            require(image["symbols"][name]["value"] == symbols[name], "user-entry symbol differs")
        require(binding.section_bytes(image, symbols[contract.TERMINAL] - 290, 334) == native,
                "loaded hardware terminal differs")
    # Require the entire MOVABS, spill, reload, register transfer and direct call.
    # No branch may enter the middle of this sequence in the boot proof.
    argument = bytes.fromhex("48 b8") + struct.pack("<Q", symbols["initial_frame"])
    argument += bytes.fromhex("48 89 85 b0 ff ff ff 48 8b 85 b0 ff ff ff 48 89 c7")
    site = returns[1] - 5
    start = site - len(argument)
    call = b"\xe8" + struct.pack("<i", symbols[contract.TERMINAL] - returns[1])
    for image in images:
        require(binding.section_bytes(image, start, len(argument) + 5) == argument + call,
                "fixed handoff argument or transfer differs")
    return dict(argument_site=start, argument=argument, call_site=site,
                prepare_return=returns[0], terminal_return=returns[1])


def bind_owners(images, symbols, rows):
    payloads = []
    for name, expected in ((contract.SYMBOL, contract.OBJECT), (contract.READY, ready.contract.OBJECT),
                           (contract.TERMINAL, contract.TERMINAL_SHA)):
        owners = [row for row in rows if name in row["exports"]]
        require(len(owners) == 1 and owners[0]["object_sha256"] == expected and
                owners[0]["exports"][name] == symbols[name], "wrong entry owner")
        raw = Path(owners[0]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "entry owner bytes differ")
        payloads.append(raw)
    return verify(images, symbols, *payloads)
