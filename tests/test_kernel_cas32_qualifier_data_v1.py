#!/usr/bin/env python3
"""Pure-data tests for qualifier bindings; never compile or invoke a CAS32 subject."""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 pure-data controls require assertions")
sys.dont_write_bytecode = True
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
QUALIFIER = ROOT / "tools/qualify_hia_kernel_cas32_v1.py"
AUTHOR = ROOT / "tools/author_hia_kernel_cas32_v1.py"


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    assert path.read_bytes() == raw
    return identity(raw)


def jbytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def elf_fixture(machine, *, linked=False, kind=3, prefix=b"", symbol_delta=0,
                duplicate=False, writable=False, relocation=False, size_delta=0):
    """Fabricate metadata and byte arrays; never execute the fabricated bytes."""
    obj_f0, obj_size = len(machine) - 3, 3
    text = prefix + machine + (machine if duplicate else b"") + (b"\x90" * 9 if linked else b"")
    address = (0x400100 if kind == 2 else 0x100) if linked else 0
    text_offset = 256
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.rela.text\0"
    string_data = b"\0f0\0"
    f0 = len(prefix) + obj_f0 + symbol_delta if linked else obj_f0
    symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 1,
        address + f0, obj_size + size_delta)
    relocations = struct.pack("<QQq", address + len(prefix), 8, 0) if relocation else b""
    raw = bytearray(text_offset)
    raw.extend(text)
    chunks = [(text_offset, len(text))]
    for data in (symbols, string_data, names, relocations):
        raw.extend(bytes((-len(raw)) % 8))
        chunks.append((len(raw), len(data)))
        raw.extend(data)
    raw.extend(bytes((-len(raw)) % 8))
    shoff = len(raw)
    sections = [(0,) * 10]
    sections += [
        (names.index(b".text"), 1, 6, address, *chunks[0], 0, 0, 16, 0),
        (names.index(b".symtab"), 2, 0, 0, *chunks[1], 3, 1, 8, 24),
        (names.index(b".strtab"), 3, 0, 0, *chunks[2], 0, 0, 1, 0),
        (names.index(b".shstrtab"), 3, 0, 0, *chunks[3], 0, 0, 1, 0),
        (names.index(b".rela.text"), 4, 0, 0, *chunks[4], 2, 1, 8, 24)]
    for section in sections:
        raw.extend(struct.pack("<IIQQQQIIQQ", *section))
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    raw[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, kind if linked else 1, 62, 1, 0,
        64 if linked else 0, shoff, 0, 64, 56 if linked else 0, 1 if linked else 0, 64, 6, 4)
    if linked:
        raw[64:120] = struct.pack("<IIQQQQQQ", 1, 7 if writable else 5, text_offset,
            address, address, len(text), len(text), 16)
    return bytes(raw)


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    source = QUALIFIER.read_bytes()
    ast.parse(source)
    standalone = output / "standalone-validator.py"
    write(standalone, source)
    spec = importlib.util.spec_from_file_location("_cas32_binding_data_test", standalone)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(source, str(standalone), "exec", dont_inherit=True), module.__dict__)
    records = []

    def accepted(label, call):
        value = call()
        records.append(dict(name=label, outcome="ACCEPTED", result=value))

    def rejected(label, call):
        try:
            call()
        except (ValueError, KeyError, OSError, struct.error) as error:
            records.append(dict(name=label, outcome="REJECTED", error=type(error).__name__,
                                message=str(error)))
        else:
            raise AssertionError("Control accepted: " + label)

    machine = b"\x90" * 17 + module.GUARD + module.OPCODE + module.NORMALIZE + b"\x90\x90\xc3"
    obj = elf_fixture(machine)
    prefix = b"\xcc" * 31
    write(output / "synthetic-elf/probe.o.data", obj)
    for kind in (2, 3):
        linked = elf_fixture(machine, linked=True, kind=kind, prefix=prefix)
        write(output / f"synthetic-elf/linked-kind-{kind}.data", linked)
        accepted("linked-elf-kind-" + str(kind),
                 lambda linked=linked: module.linked_subject_check(obj, linked))
    rejected("linked-entry-offset", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix, symbol_delta=1)))
    rejected("linked-entry-size", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix, size_delta=1)))
    rejected("linked-subject-duplicated", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix, duplicate=True)))
    rejected("linked-subject-bytes-changed", lambda: module.linked_subject_check(obj,
        elf_fixture(machine.replace(module.OPCODE, b"\x90" * len(module.OPCODE)),
                    linked=True, prefix=prefix)))
    rejected("linked-load-writable", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix, writable=True)))
    rejected("object-text-relocation", lambda: module.linked_subject_check(
        elf_fixture(machine, relocation=True), elf_fixture(machine, linked=True, prefix=prefix)))
    rejected("linked-text-load-relocation", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix, relocation=True)))
    rejected("linked-not-executable-elf", lambda: module.linked_subject_check(obj, obj))
    rejected("linked-truncated-table", lambda: module.linked_subject_check(obj,
        elf_fixture(machine, linked=True, prefix=prefix)[:-1]))

    historic, moved, name = Path("/original/provider"), output / "moved-provider", "correct"
    base = dict(bytes=0, sha256=hashlib.sha256(b"").hexdigest())
    fresh = dict(schema="synthetic-metadata-helper-only", status="PASS", native_returns=7,
                 native_return_count_known=True, expected_control=None, first_difference=None)
    for field in ("stdout", "stderr"):
        fresh[field] = dict(path=str(moved / "commands/native-correct" / (field + ".bin")),
                            mode="0o400", **base)
    fresh["artifacts"] = [dict(path=str(moved / "native/correct/artifacts" / relative),
                              relative=relative, mode="0o400", **base)
                          for relative in ("a.bin", "b.bin")]
    saved = copy.deepcopy(fresh)
    for item in (saved["stdout"], saved["stderr"], *saved["artifacts"]):
        item["path"] = item["path"].replace(str(moved), str(historic), 1)
        item["mode"] = "0o600"
    write(output / "reader-metadata/saved.json", jbytes(saved))
    write(output / "reader-metadata/relocated.json", jbytes(fresh))
    accepted("reader-historical-to-relocated-custody",
             lambda: module.saved_reader_check(saved, fresh, str(historic), moved, name))
    for label, action in (
        ("reader-count-changed", lambda data: data.__setitem__("native_returns", 8)),
        ("reader-stream-path-changed", lambda data: data["stdout"].__setitem__("path", "/wrong")),
        ("reader-historical-mode-changed", lambda data: data["artifacts"][0].__setitem__("mode", "0o400")),
        ("reader-hash-changed", lambda data: data["artifacts"][0].__setitem__("sha256", "0" * 64)),
        ("reader-artifact-order-changed", lambda data: data["artifacts"].reverse()),
        ("reader-extra-field", lambda data: data.__setitem__("unbound", True)),
    ):
        altered = copy.deepcopy(saved)
        action(altered)
        rejected(label, lambda altered=altered:
                 module.saved_reader_check(altered, fresh, str(historic), moved, name))

    for label, value in (
        ("author-only", dict(schema=module.SCHEMA, status="AUTHOR_ONLY_PASS", profile=module.PROFILE)),
        ("old-kernel", dict(schema="legacy.kernel", status="PASS", profile="hepta.hia.program.kernel-tlb.v1")),
        ("unexecuted-cas32", dict(schema=module.SCHEMA, status="PASS", profile=module.PROFILE,
                                native_qualified=False)),
    ):
        path = output / "admission-controls" / label
        write(path / "qualification.json", jbytes(value))
        rejected("admission-" + label, lambda path=path: module.validate_compiler(path))

    commands = []
    for entry, script in (("author", AUTHOR), ("qualifier", QUALIFIER)):
        for opt in ("-O", "-OO"):
            label = entry + "-" + opt[1:]
            case = output / "front-guards" / label
            case.mkdir(parents=True, mode=0o700, exist_ok=False)
            requested = case / "must-not-exist"
            argv = [sys.executable, opt, "-I", "-B", str(script),
                    "--upstream-root", str(output / "absent-input"), "--output", str(requested)]
            write(case / "argv.json", jbytes(argv))
            done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  check=False, timeout=30)
            write(case / "stdout.bin", done.stdout)
            write(case / "stderr.bin", done.stderr)
            result = dict(argv=argv, returncode=done.returncode,
                          stdout=identity(done.stdout), stderr=identity(done.stderr),
                          output_created=requested.exists(), entry=entry, optimization=opt,
                          process_started=True, process_completed=True)
            write(case / "exit.json", jbytes(result))
            assert done.returncode == 1 and done.stdout == b"" and not requested.exists()
            assert b"requires assertions" in done.stderr
            commands.append(result)
            records.append(dict(name="front-" + label, outcome="REJECTED_BEFORE_OUTPUT"))
    report = dict(schema="heptakernel.kernel-cas32-qualifier-pure-data-controls.v1",
        status="PASS", qualifier=identity(source), author=identity(AUTHOR.read_bytes()),
        test_driver=identity(Path(__file__).read_bytes()), standalone_import="PASS",
        ast_parse="PASS", records=records, front_commands=commands,
        synthetic_helper_accepts=sum(row["outcome"] == "ACCEPTED" for row in records),
        synthetic_helper_rejections=sum(row["outcome"] == "REJECTED" for row in records),
        optimization_refusals=len(commands), actual_python_child_processes=len(commands),
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
        new_native_subject_invocations=0, guest_executions=0, native_qualification_credit=False,
        previous_frontend_v1_raw_records_recovered=False,
        previous_frontend_v1_lost_with_executor_reset=True)
    write(output / "report.json", jbytes(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
