# SPDX-License-Identifier: GPL-2.0-only
"""Link the disk-init HIA prelink admission gates without invoking ld."""
import ctypes as C
from hashlib import sha256
from struct import unpack_from
import subprocess

from disk_init_boot_observe import ROOT, require, digest, run
from disk_init_boot_tables import COMPILER
from hia_link_scalar_support import elf

CORE = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
SOURCE = ROOT / "src/disk_init_gate_link.hepta"
SOURCE_SHA = "b191dd22c8b61b6e0b3f9344331cefe1a56b867bc7261d4d617213062bb0d45a"
EXECUTABLE = "fc437e3bf497b32bef54947272e2254c87abe03bb81f596374ab6e0af0341318"
NAME = "gate-link"
GATES = {
    "156715bcc2e570826400573763652f36de0b22f26bbf9221d37d8eacefb7d09a":
        ("f7806a93ae6e5b75bbcb54e319d8f6b6a1afceda365b450f39c9e88123b4d652", "3503b84c900414c40e3e4af749190686cb0063ab7bb363123179253732421763"),
    "373a57f1ae1f8ace1d2489d2552415b0fe185fb9076dbfeb3cbfa5483ba2711b":
        ("917036282f62fe65766ae357827629bd956b2e502b0df1487a2fd0d7f5a9595d", "7f486fa26644728baea5c591008db3f49e92be4914ab65a3e0a9772e86578cf0"),
}


def prepare(directory, compiler):
    path = directory / NAME
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA, "gate linker inputs")
    raw = run(compiler, cwd=directory, input=source, env={"PATH": ""})
    require(sha256(raw).hexdigest() == EXECUTABLE and raw == run(compiler, cwd=directory, input=source, env={"PATH": ""})
            and source == SOURCE.read_bytes() and digest(compiler) == COMPILER, "unstable gate linker")
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o700)
    return path.resolve(strict=True)


def verify_pair(source, raw, shared):
    pin = sha256(raw).hexdigest()
    require(pin in GATES and (sha256(source).hexdigest(), sha256(shared).hexdigest()) == GATES[pin],
            "unknown gate input or shared library")
    obj, target = elf(raw), elf(shared)
    before = obj["sections"][".text"]["data"]
    text = target["sections"][".text"]
    require(before == text["data"] and (text["flags"], text["offset"], text["address"]) == (6, 4096, 4096)
            and not any(row["type"] in (4, 9) for row in target["sections"].values())
            and target["symbols"] == {"f0": dict(obj["symbols"]["f0"], value=4096)},
            "gate body, export or relocation changed")
    symbols = target["sections"][".dynsym"]["data"]
    require(len(symbols) == 48 and unpack_from("<IBBHQQ", symbols, 24) == (1, 18, 0, 1, 4096, 78)
            and target["sections"][".dynstr"]["data"] == b"\x00f0\x00", "unexpected gate dynamic symbol")
    segments = [unpack_from("<II6Q", shared, 64+i*56) for i in range(6)]
    require([(row[1], row[2], row[5]) for row in segments if row[0] == 1] ==
            [(4, 0, 4096), (5, 4096, len(before)), (6, 155648, 112)]
            and [row[1] for row in segments if row[0] == 0x6474e551] == [6], "gate load segments")
    return dict(source_sha256=GATES[pin][0], object_sha256=pin, shared_sha256=GATES[pin][1],
                text_sha256=sha256(before).hexdigest())


def emit(linker, source, raw):
    pin = sha256(raw).hexdigest()
    require(pin in GATES and sha256(source).hexdigest() == GATES[pin][0]
            and not linker.is_symlink() and digest(linker) == EXECUTABLE, "gate object or linker")
    shared = run(linker, input=raw, cwd=linker.parent, env={"PATH": ""})
    require(shared == run(linker, input=raw, cwd=linker.parent, env={"PATH": ""}) and digest(linker) == EXECUTABLE,
            "unstable gate link")
    verify_pair(source, raw, shared)
    return shared


def load(linker, directory, source_path, core_compiler):
    source = source_path.read_bytes()
    compiler = core_compiler.resolve(strict=True)
    require(digest(compiler) == CORE, "gate compiler")
    result = subprocess.run([str(compiler)], input=source, cwd=directory, env={"PATH": ""},
                            capture_output=True, check=True, timeout=30)
    raw = result.stdout
    require(not result.stderr and raw == run(compiler, input=source, cwd=directory, env={"PATH": ""})
            and source_path.read_bytes() == source and digest(compiler) == CORE, "gate compilation changed")
    shared = emit(linker, source, raw)
    (directory / "gate.hepta").write_bytes(source)
    (directory / "gate.stdout").write_bytes(raw)
    (directory / "gate.stderr").write_bytes(result.stderr)
    (directory / "gate.o").write_bytes(raw)
    path = directory / "gate.so"
    path.write_bytes(shared)
    receipt = verify_pair(source, raw, path.read_bytes())
    code = elf(raw)["sections"][".text"]["data"]
    library = C.CDLL(str(path.resolve(strict=True)))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint32
    require(C.string_at(C.cast(function, C.c_void_p).value, len(code)) == code, "loaded gate body changed")
    return library, function, dict(source_sha256=receipt["source_sha256"], object_sha256=receipt["object_sha256"],
                                  loaded_complete_text_sha256=receipt["text_sha256"],
                                  loaded_complete_text_unchanged=True, compiler_sha256=CORE, undefined_symbols=[])


def load_profile(linker, directory, core_compiler, capacity):
    """Bind the existing 24- and 32-object profiles with their exact output lengths."""
    import hia_view_prelink24 as small
    import hia_view_prelink32 as large
    require(capacity in (24, 32), "gate capacity")
    owner = small if capacity == 24 else large
    lock = owner.load_lock()
    require(digest(core_compiler) == lock["compiler_sha256"], "profile compiler")
    library, function, receipt = load(linker, directory, owner.SOURCE, core_compiler)
    require(receipt["source_sha256"] == lock["source_sha256"] and
            receipt["object_sha256"] == lock["object_sha256"] and
            receipt["loaded_complete_text_sha256"] == lock["text_sha256"] and
            owner.load_lock() == lock, "gate lock changed")
    receipt.update(profile=lock["profile"], lock_sha256=digest(owner.LOCK_PATH),
                   object_capacity=capacity, abi_record_capacity=lock["abi_record_capacity"],
                   output_bytes=lock["output_bytes"], workspace_bytes=lock["workspace_bytes"])
    if capacity == 24:
        receipt["original_16_object_gate_and_locks_unchanged"] = True
    else:
        receipt["original_16_and_24_object_gates_and_locks_unchanged"] = True
    return library, function, receipt
