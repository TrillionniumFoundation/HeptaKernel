from pathlib import Path
import ast
import ctypes
import hashlib
import json
import os
import resource
import signal
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "native-01"
HARNESS = ROOT / "source/tests/linux_ether_crc_native.c"
OBJECT = ROOT / "compile-01/ether-crc.o"
CRC32_OBJECT = ROOT / "providers/crc32.o"
BITREV_OBJECT = ROOT / "providers/bitrev.o"
OWNERSHIP = ROOT / "original/original-ownership.py"
FRAME = ROOT / "original/original-frame.py"
REFERENCE = ROOT / "source/tests/linux_ether_crc_reference.h"

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("Expected ordinary file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Input changed: " + str(path))
    return raw

def select(path, blob, names, namespace):
    raw = regular(path)
    if identity(raw)["git_blob"] != blob:
        raise ValueError("Source identity: " + str(path))
    tree = ast.parse(raw, filename=str(path))
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if len(selected) != len(names) or {node.name for node in selected} != set(names):
        raise ValueError("Exact function selection")
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec"), namespace)
    return identity(raw)

def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 ** 2, 8 * 1024 ** 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def main():
    source = regular(HARNESS)
    raw_object = regular(OBJECT)
    crc32_object = regular(CRC32_OBJECT)
    bitrev_object = regular(BITREV_OBJECT)
    reference = regular(REFERENCE)
    if identity(reference)["git_blob"] != "608620bbb68acbe965a9ccbe10a480ed110f37e0":
        raise ValueError("Frozen Linux reference header")
    if identity(source)["git_blob"] != "502de716c9cb2d88b1c44f84eeda7dea14b2c09c" or identity(raw_object)["git_blob"] != "5eac2363de12ea75dd65c4893cae4f6029013f83":
        raise ValueError("Frozen native inputs")
    if identity(crc32_object) != {"bytes": 6560, "sha256": "819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a", "git_blob": "10c698d1537477db66e40cae7cbe7c9128d14536"}:
        raise ValueError("Frozen original CRC32 provider")
    if identity(bitrev_object) != {"bytes": 4456, "sha256": "91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f", "git_blob": "fc42def1b39910329950cc059416bdd0f36a6733"}:
        raise ValueError("Frozen original bitrev provider")
    gcc = Path("/usr/bin/gcc").resolve(strict=True)
    gcc_raw = regular(gcc)
    if identity(gcc_raw)["git_blob"] != "64bfade7b0b4c125a28c6a56b8c5acd951304923":
        raise ValueError("Expected host GCC")
    ownership_source = select(OWNERSHIP, "3a33f41f815cafc1950df46d5d1755093145ecba",
                              ["owned_child_pids", "begin_child_ownership", "close_owned_descendants", "wrapper_stop_signal"], globals())
    namespace = {"struct": struct, "hashlib": hashlib,
                 "ELF_HEADER": struct.Struct("<16sHHIQQQIHHHHHH"),
                 "SECTION": struct.Struct("<IIQQQQIIQQ"), "SYMBOL": struct.Struct("<IBBHQQ")}
    frame_source = select(FRAME, "9db079c9cea596c818119c425f3d9ce5ee15a585",
                          ["need", "identity", "canonical_object"], namespace)
    names = ["native_linux_ether_crc", "native_linux_ether_crc_le"]
    metadata = {"source_export_order": names,
                "source_import_order": ["native_linux_crc32_le", "native_linux_bitrev32"],
                "imports": {"native_linux_crc32_le": {"parameters": [3, 6], "result": 3, "effects": 10, "call_sites": 2},
                            "native_linux_bitrev32": {"parameters": [3], "result": 3, "effects": 8, "call_sites": 1}},
                "exports": {name: {"parameters": [6], "result": 3, "effects": 10, "call_sites": 0} for name in names}}
    profile = {"section": ".hia.abi", "magic": "HIALVW01", "records": 4, "external_calls": 3, "contract": 1}
    canonical = namespace["canonical_object"](raw_object, metadata, profile)
    crc32_names = ["native_linux_crc32_le", "native_linux_crc32_be", "native_linux_crc32c"]
    bitrev_names = ["native_linux_bitrev8", "native_linux_bitrev16", "native_linux_bitrev32"]
    crc32_metadata = {"source_export_order": crc32_names, "source_import_order": [], "imports": {},
                      "exports": {name: {"parameters": [3, 6], "result": 3, "effects": 10, "call_sites": 0} for name in crc32_names}}
    bitrev_metadata = {"source_export_order": bitrev_names, "source_import_order": [], "imports": {},
                       "exports": {name: {"parameters": [3], "result": 3, "effects": 8, "call_sites": 0} for name in bitrev_names}}
    provider_profile = {"section": ".hia.abi", "magic": "HIALVW01", "records": 3, "external_calls": 0, "contract": 1}
    canonical_providers = {
        "crc32": namespace["canonical_object"](crc32_object, crc32_metadata, provider_profile),
        "bitrev": namespace["canonical_object"](bitrev_object, bitrev_metadata, provider_profile)}
    for name, provider_metadata in (("native_linux_crc32_le", crc32_metadata), ("native_linux_bitrev32", bitrev_metadata)):
        imported, exported = metadata["imports"][name], provider_metadata["exports"][name]
        if any(imported[key] != exported[key] for key in ("parameters", "result", "effects")) or profile["contract"] != provider_profile["contract"]:
            raise ValueError("Exact import/provider typed contract")
    section_at = struct.unpack_from("<Q", raw_object, 40)[0]
    rela = struct.unpack_from("<IIQQQQIIQQ", raw_object, section_at + 6 * 64)
    expected_relocations = [(100, (4 << 32) | 4, -4), (126, (5 << 32) | 4, -4), (262, (4 << 32) | 4, -4)]
    if rela[5] != 72 or [struct.unpack_from("<QQq", raw_object, rela[4] + i * 24) for i in range(3)] != expected_relocations:
        raise ValueError("Three frozen original CALL relocations")
    OUT.mkdir(mode=0o700)
    ownership = begin_child_ownership()
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(signum, wrapper_stop_signal)
    signal.setitimer(signal.ITIMER_REAL, 180)
    report = {"schema": "heptakernel.ether-crc-native.v1", "status": "STARTED",
              "harness": identity(source), "object": identity(raw_object), "gcc": identity(gcc_raw),
              "ownership_source": ownership_source, "frame_source": frame_source,
              "canonical_object": canonical, "metadata": metadata, "profile": profile,
              "provider_objects": {"crc32": identity(crc32_object), "bitrev": identity(bitrev_object)},
              "canonical_providers": canonical_providers, "provider_profile": provider_profile,
              "provider_metadata": {"crc32": crc32_metadata, "bitrev": bitrev_metadata},
              "exact_typed_import_bindings": 2, "original_call_relocations": expected_relocations,
              "object_link_order": ["ether-crc", "crc32", "bitrev"],
              "ownership": ownership, "commands": [], "new_hia_compilations": 0,
              "new_guest_entries": 0, "full_linux_acceptance": "HOLD"}

    def invoke(label, argv, timeout):
        stdout = OUT / (label + ".stdout")
        stderr = OUT / (label + ".stderr")
        row = {"label": label, "argv": argv, "cwd": str(ROOT), "timeout_seconds": timeout,
               "environment": {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}}
        report["commands"].append(row)
        process = None
        started = time.monotonic()
        try:
            with stdout.open("xb") as out, stderr.open("xb") as err:
                process = subprocess.Popen(argv, cwd=ROOT, env=row["environment"], stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=err, close_fds=True, preexec_fn=child_limits)
                process.wait(timeout=timeout)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
            row["exit_code"] = None if process is None else process.returncode
            row["elapsed_seconds"] = time.monotonic() - started
            row["cleanup"] = close_owned_descendants(ownership)
            for name, path in (("stdout", stdout), ("stderr", stderr)):
                if path.exists():
                    path.chmod(0o600)
                    row[name] = identity(regular(path))
        if row["exit_code"] != 0 or row["cleanup"]["closed"] is not True or row["cleanup"]["signals"] or row["cleanup"]["reaped"]:
            raise ValueError("Command failed or left owned children: " + label)
        if row["stderr"]["bytes"]:
            raise ValueError("Unexpected stderr: " + label)
        return regular(stdout)

    try:
        native = OUT / "ether-crc-native"
        invoke("gcc-build", [str(gcc), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                             "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", str(HARNESS), str(OBJECT), str(CRC32_OBJECT), str(BITREV_OBJECT), "-o", str(native)], 60)
        native_raw = regular(native)
        report["native"] = identity(native_raw)
        observed = json.loads(invoke("native", [str(native)], 60))
        page = observed.get("page_size")
        if type(page) is not int or page < 64 or page > 1048576:
            raise ValueError("Recorded page size")
        capacity = ((4097 + 32 + page - 1) // page) * page
        expected = {"status": "PASS", "exports": 2, "ordinary_lengths": 74,
                    "patterns": 4, "placements": 3, "single_byte_values": 256,
                    "two_byte_values": 65536, "mac_vectors": 6,
                    "vector_cases": 66095, "ordinary_calls": 396570,
                    "ffi_zero_calls": 4, "attempts": 396574,
                    "linux_reference_calls": 132190, "polynomial_calls": 66095,
                    "input_bytes": 1160718,
                    "whole_buffer_bytes_compared": 396570 * capacity,
                    "page_size": page, "capacity": capacity,
                    "known_raw_answers": 2, "guest_entries": 0}
        if any(observed.get(key) != value for key, value in expected.items()) or observed.get("whole_buffer_bytes_compared", 0) <= 0:
            raise ValueError("Unexpected native result: " + repr(observed))
        if regular(HARNESS) != source or regular(REFERENCE) != reference or regular(OBJECT) != raw_object or regular(CRC32_OBJECT) != crc32_object or regular(BITREV_OBJECT) != bitrev_object or regular(gcc) != gcc_raw or regular(native) != native_raw:
            raise ValueError("Frozen input or native output changed")
        report.update(status="NATIVE_BYTE_SEMANTICS_PASS", result=observed, inputs_and_native_unchanged=True,
                      dynamic_host_scope="GCC executable and selected source helpers are pinned; this does not claim a hermetic libc or full host SDK.")
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        report["final_cleanup"] = close_owned_descendants(ownership)
        if report["final_cleanup"]["closed"] is not True:
            report["status"] = "CLOSURE_UNKNOWN"
        (OUT / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
