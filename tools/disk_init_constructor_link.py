# SPDX-License-Identifier: GPL-2.0-only
"""Produce dependency-free ELF64 constructor libraries using a HIA executable."""
from hashlib import sha256

from disk_init_boot_observe import ROOT, require, run, digest
from disk_init_boot_tables import COMPILER

SOURCE = ROOT / "src/disk_init_constructor_link.hepta"
SOURCE_SHA = "41db6101bd5a353db7e2163cd8724d9152c75d8b75efa1c2ab52925222e011dd"
EXECUTABLE = "dc27717b82c737fb709ed996cff1e2b65e9edb6eaa79da923f639b69355303fc"
NAME = "constructor-link"
SHARED = {
    "boot-arguments": "59e0dc201a990c7aafc5583e2cc7cad218d937c8a01e5935c954dc18144ffaad",
    "boot-records": "f0636f424e5442c3c0b59fdb8a2287b05cbd438a0c1c7db0a8ea434c544df4dd",
    "boot-tables": "5ef44a7b40be3f5d0983736d67f75cd36aa48e9d493b7ccafa08f8842b10ece6",
    "entry-vectors": "8635c5f6cd39bcfe1778ff9cf83d772a2db437e83c13aa8296a20426a11fecba",
    "kernel-export": "2b90f4e8009c087452c2261ae6fdd6941be763ce5428da309aa4fca862026c45",
    "multiboot-elf32": "b69067fb3f823b5597a344982a7afbbfec8b7da8b3027f20f24f44c7bcff385b",
    "stop-vector": "fef24b10fb3c08479726f4a8c056657720ca3ae82fe1717725c38f717e664fce",
    "trap-stubs": "b729b19f955e527b23e9f98e868c1cdb8243c709a5d3ef877accf06610771f43",
}


TARGETS = {**SHARED,
           "symbol-list": "d0be61bb4580b65c69d62f5fd14ff84e41744917d10f6183028358721075218d",
           "graph-link": "f5180335859d9ba848f7aad4fd785be3174a01427aded6cc0704abc2e4066c96",
           "kernel-link": "258010cde532e23a2ea790d6db35623e184556b68147d401a850f666b9cd8ee0",
           "boot-finalize": "ba3d809f151d2b66d4f476d9209b979d64eeb2c0f66a56b96324b9c891cedae6"}


def prepare(directory, compiler):
    compiler = compiler.resolve(strict=True)
    linker = directory / NAME
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA,
            "constructor linker source or compiler changed")
    if not linker.exists():
        code = run(compiler, cwd=directory, input=source, env={"PATH": ""})
        require(sha256(code).hexdigest() == EXECUTABLE and
                code == run(compiler, cwd=directory, input=source, env={"PATH": ""}) and
                digest(compiler) == COMPILER and source == SOURCE.read_bytes(), "unstable constructor linker")
        with linker.open("xb") as stream:
            stream.write(code)
        linker.chmod(0o700)
    require(not linker.is_symlink() and linker.is_file() and digest(linker) == EXECUTABLE,
            "constructor linker changed")
    return linker.resolve(strict=True)


def emit(directory, compiler, stem, raw):
    import disk_init_native_constructors as host
    require(stem in TARGETS and sha256(raw).hexdigest() ==
            host.providers(include_elf32=True, include_finalize=True)[stem][0],
            "wrong constructor linker input")
    linker = prepare(directory, compiler)
    shared = run(linker, cwd=directory, input=raw, env={"PATH": ""})
    require(sha256(shared).hexdigest() == TARGETS[stem] and
            shared == run(linker, cwd=directory, input=raw, env={"PATH": ""}) and
            digest(linker) == EXECUTABLE, "constructor output changed")
    host.verify(stem, raw, shared)
    return shared


def metadata(directory):
    import disk_init_native_constructors as host
    linker = directory / NAME
    require(not linker.is_symlink() and digest(linker) == EXECUTABLE and digest(SOURCE) == SOURCE_SHA and
            SHARED.keys() == host.providers(include_elf32=True).keys(), "constructor linker inventory")
    for stem, expected in SHARED.items():
        require(digest(directory / (stem + ".so")) == expected, "linked constructor differs: " + stem)
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER,
                executable_sha256=EXECUTABLE, shared_sha256=dict(SHARED))


def verify(directory, report):
    active = "constructor_link" in report
    require((directory / NAME).is_file() == active, "missing or unexpected constructor linker")
    if active:
        require(report["constructor_link"] == metadata(directory) and
                all(type(report.get(key)) is dict for key in ("native_constructors", "multiboot_elf32", "native_exports")),
                "constructor linker report")
        actual = dict(report["native_constructors"])
        actual["kernel-export"] = report["native_exports"].get("writer")
        actual["multiboot-elf32"] = report["multiboot_elf32"].get("writer")
        require(actual.keys() == SHARED.keys() and
                all(type(actual[name]) is dict and actual[name].get("shared_sha256") == expected
                    for name, expected in SHARED.items()),
                "constructor receipts disagree")
