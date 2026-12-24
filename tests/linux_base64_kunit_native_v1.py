#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute three pinned original Base64 KUnit assertion bodies on ordinary host views."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LINUX = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
CANDIDATE = "42118724ab983f00036b57857ce66b8b3181c678"
PATHS = {
    "kunit": ("tests/linux_reference/base64_kunit_locked/lib/tests/base64_kunit.c", "f7252070c3593b4a8f68734e11f0f22f606d3c8a", "9f74d6b700a38018c13e21a965a5949c5ccad2d187fb699f61fea208d4e20b0f"),
    "base64": ("tests/linux_reference/base64_locked/lib/base64.c", "325c7332b049288421bb8d059bfbe09c6e210492", "832166e9b148438a27b56c92fd8c77814b5ac33ae0aefa6f73221df6f3b6f2aa"),
    "header": ("tests/linux_reference/base64_locked/include/linux/base64.h", "a2c6c9222da36a308c4f91267e9c70a4c48c2e5b", "6f30e5758d432e2fc11db2ebf3eedaee9ec23a29414d37038adc6dc94371247b"),
}
SOURCE = ROOT / "src/linux_base64_v1.hepta"
HOST = ROOT / "tests/fixtures/linux_base64_kunit_v1/host.c"
COMPILER_SHA = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE_SHA = "84d69fcb907a69cccfaf6bc7989b980d9b38213874773462497a2751620013ea"
OBJECT_SHA = "1d3d149229828c1496440659ee8f725830ace834cbcac7b3f7fb0ade152ec210"
EXPORTS = ["native_linux_base64_encode_v1", "native_linux_base64_decode_v1"]


def sha(data): return hashlib.sha256(data).hexdigest()


def git_blob(data): return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def run(*args, **kwargs):
    proc = subprocess.run([str(a) for a in args], capture_output=True, **kwargs)
    if proc.returncode:
        raise RuntimeError(f"command exit {proc.returncode}: {proc.stderr.decode(errors='replace')}")
    return proc.stdout


def locked(name):
    file, blob, digest = PATHS[name]
    data = (ROOT / file).read_bytes()
    assert git_blob(data) == blob and sha(data) == digest, name
    return data


def build_native(comp, d, source):
    raw = run(comp, input=source, env={"PATH": ""})
    assert raw == run(comp, input=source, env={"PATH": ""}) and sha(raw) == OBJECT_SHA
    obj = d / "base64.o"; obj.write_bytes(raw)
    abi = d / "abi.bin"
    run("objcopy", "--dump-section", ".hia.abi=" + str(abi), obj, d / "obj-copy.o")
    data = abi.read_bytes()
    assert data[:8] == b"HIALVW01" and struct.unpack_from("<QQQ", data, 8) == (1, 2, 320)
    records = []
    for i in range(2):
        off = 32 + 320*i
        kind, length, arity, result, effects = struct.unpack_from("<5Q", data, off)
        name = data[off+168:off+168+length].decode()
        params = list(struct.unpack_from("<"+"Q"*arity, data, off+40))
        records.append({"name": name, "kind": kind, "parameters": params, "result": result, "effects": effects})
    assert records == [{"name": name, "kind": 2, "parameters": [7, 6, 1, 1], "result": 1, "effects": 14} for name in EXPORTS]
    assert not re.search(rb"R_X86_64_\w+", run("readelf", "-Wr", obj))
    shared = d / "base64_native.so"
    run("ld", "-shared", "-z", "noexecstack", "-Bsymbolic", "--no-undefined", obj, "-o", shared)
    assert not run("nm", "-u", shared).strip()
    assert b"NEEDED" not in run("readelf", "-d", shared)
    assert b"There are no relocations" in run("readelf", "-Wr", shared)
    return {"object_sha256": sha(raw), "object_bytes": len(raw), "object_double_compile_exact": True,
            "abi": records, "shared_sha256": sha(shared.read_bytes()), "shared_bytes": shared.stat().st_size}


def main():
    assert __debug__
    ap = argparse.ArgumentParser(); ap.add_argument("--compiler", required=True, type=Path); ap.add_argument("--report", required=True, type=Path)
    args = ap.parse_args(); comp = args.compiler.resolve()
    assert sha(comp.read_bytes()) == COMPILER_SHA
    source = SOURCE.read_bytes(); assert sha(source) == SOURCE_SHA
    original, header, kunit = locked("base64"), locked("header"), locked("kunit")
    start = b"/* ---------- Helpers for encode ---------- */"; end = b"/* ---------- Test registration ---------- */"
    assert kunit.count(start) == kunit.count(end) == 1
    body = kunit[kunit.index(start):kunit.index(end)]
    assert b"ktime_get_ns" not in body and b"kmalloc" not in body
    assert kunit.count(b"KUNIT_CASE(") == 4
    call_bodies = body[body.index(b"static void base64_std_encode_tests"): ]
    shapes = {name: len(re.findall(rb"\b" + name.encode() + rb"\(", call_bodies)) for name in ("expect_encode_ok", "expect_decode_ok", "expect_decode_err", "base64_encode", "base64_decode")}
    assert shapes == {"expect_encode_ok":22,"expect_decode_ok":22,"expect_decode_err":14,"base64_encode":4,"base64_decode":4}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp); shim = d / "linux"; shim.mkdir()
        shims = {
            "types.h": "#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t u8;typedef uint32_t u32;typedef int8_t s8;typedef int32_t s32;\n",
            "kernel.h": "#define likely(x) (x)\n#define unlikely(x) (x)\n",
            "export.h": "#define EXPORT_SYMBOL_GPL(x)\n",
            "string.h": "#include <string.h>\n",
            "base64.h": header.decode(),
        }
        for name, content in shims.items(): (shim / name).write_text(content)
        assert (shim / "base64.h").read_bytes() == header
        (d / "base64_kunit_body.inc").write_bytes(body); (d / "host.c").write_bytes(HOST.read_bytes()); (d / "original.c").write_bytes(original)
        native = build_native(comp, d, source)
        tool = run("cc", "--version").decode().splitlines()[0]
        # Relative source arguments keep UBSan's embedded diagnostics independent of the temp directory.
        base = ["cc", "-std=gnu11", "-fno-builtin", "-I.", "-ffile-prefix-map="+str(d)+"=."]
        profiles = [("original-O0-signed", False, ["-O0", "-fsigned-char"]),
                    ("original-O2-signed", False, ["-O2", "-fsigned-char"]),
                    ("original-O2-unsigned", False, ["-O2", "-funsigned-char"]),
                    ("original-host-UBSan", False, ["-O2", "-fsigned-char", "-fsanitize=undefined", "-fno-sanitize-recover=all"]),
                    ("native-O0", True, ["-O0"]), ("native-O2", True, ["-O2"]),
                    ("native-host-UBSan", True, ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"])]
        results = []; canonical = None
        def build(name, is_native, flags, original_flags=None):
            exe = d / name
            if not is_native:
                obj = d / (name+".o")
                run(*base, *(flags if original_flags is None else original_flags), "-Dbase64_encode=original_base64_encode", "-Dbase64_decode=original_base64_decode", "-c", "original.c", "-o", obj.name, cwd=d)
                run(*base, *flags, "-DHOST_NATIVE=0", "host.c", obj.name, "-o", exe.name, cwd=d)
            else:
                run(*base, *flags, "-DHOST_NATIVE=1", "host.c", "-L.", "-Wl,-rpath,$ORIGIN", "-Wl,--no-undefined", "-l:base64_native.so", "-o", exe.name, cwd=d)
                imports = run("nm", "-D", exe).decode()
                assert all(re.search(r"\bU "+name+r"$", imports, flags=re.M) for name in EXPORTS)
                assert b"base64_native.so" in run("readelf", "-d", exe)
            return exe
        for name, is_native, flags in profiles:
            exe = build(name, is_native, flags, ["-O2", "-fsigned-char"] if name == "original-host-UBSan" else None); actual = run(exe)
            assert actual.startswith(b"CALL E ") and actual.rstrip().endswith(b"SUMMARY 66 26 40 16 110 0"), actual.splitlines()[-1:]
            assert sum(line.startswith(b"CALL ") for line in actual.splitlines()) == 66
            if canonical is None: canonical = actual
            else: assert actual == canonical, name
            results.append({"profile": name, "actual_exit": 0, "transcript_sha256": sha(actual), "transcript_bytes": len(actual), "consumer_sha256": sha(exe.read_bytes())})
        # The exact original uses signed left shifts of reverse-map -1 for '='.
        # Do not claim a strict original-C UBSan pass or alter the reference.
        strict = build("original-strict-UBSan-probe", False, ["-O2", "-fsigned-char", "-fsanitize=undefined", "-fno-sanitize-recover=all", "-DHOST_STRICT_PROBE=1"])
        strict_result = subprocess.run([str(strict)], capture_output=True)
        diagnostic = strict_result.stderr.decode().replace(str(d)+"/", "")
        assert strict_result.returncode == 1 and "original.c:147:52: runtime error: left shift of negative value -1" in diagnostic
        assert "BEFORE_DECODE 4 1 0 5a673d3d" in diagnostic, diagnostic
        strict_calls=sum(line.startswith(b"CALL ") for line in strict_result.stdout.splitlines())
        assert 0 < strict_calls < 66 and b"SUMMARY" not in strict_result.stdout
        needle = b'"Zg==", true, BASE64_STD);'
        assert body.count(needle) == 1
        (d/"base64_kunit_body.inc").write_bytes(body.replace(needle,b'"Zx==", true, BASE64_STD);',1))
        wrong = build("wrong-expected", True, ["-O2"])
        rejection = subprocess.run([str(wrong)], capture_output=True)
        assert rejection.returncode == 1 and b"assertion failed" in rejection.stderr and rejection.stdout.rstrip().endswith(b"SUMMARY 66 26 40 16 110 1")
        assert canonical is not None
        receipt = {"schema":"hepta-base64-kunit-ordinary-host-v1", "status":"PASS", "linux_commit":LINUX,
            "candidate_parent":CANDIDATE, "original_files":{name:{"repo_path":row[0],"git_blob":row[1],"sha256":row[2]} for name,row in PATHS.items()},
            "source_sha256":SOURCE_SHA,"compiler_sha256":COMPILER_SHA,"ordinary_host_compiler":tool,
            "host_adapter_sha256":sha(HOST.read_bytes()),"unchanged_original_body_sha256":sha(body),"unchanged_original_body_bytes":len(body),
            "original_helpers":3,"original_lexical_call_shapes":shapes,
            "harness_preflight_history":["first run rejected wrong anticipated ABI record order after matching frozen object SHA","second run original-O0 yielded actual 66 calls/110 assertions; static original body recount corrected the expected 65/108 harness count; original C and native source unchanged","strict original-C UBSan actually failed at source line 147; retained as explicit probe, not relabelled pass","first repeat produced equal functional transcripts but two wrapper UBSan executable hashes differed; relative source arguments remove temporary diagnostic path dependency"],"executed_original_function_bodies":["base64_std_encode_tests","base64_std_decode_tests","base64_variant_tests"],
            "excluded_original_function_bodies":["base64_performance_tests"],"original_registered_bodies":4,
            "calls_per_profile":66,"encode_calls":26,"decode_calls":40,"negative_decode_calls":16,"assertions_per_profile":110,
            "original_generic_C_calls":66*4,"native_calls":66*3,"complete_output_transcript":"identical all seven profiles; destination input shape/poison/capacity, rc, and all output bytes",
            "profiles":results,"native":native,"wrong_expected":{"exit":rejection.returncode,"failed_assertions":1,"stdout_sha256":sha(rejection.stdout),"stderr_sha256":sha(rejection.stderr)},
            "strict_original_C_UBSan":{"status":"FAIL_ORIGINAL_SIGNED_SHIFT","exit":strict_result.returncode,"completed_calls_before_failure":strict_calls,"stdout_sha256":sha(strict_result.stdout),"normalized_diagnostic":diagnostic,"input_hex":"5a673d3d","padding":True,"variant":0,"original_source_line":147,"original_compiler_behavior_preserved":True},
            "scope":"Original ordinary assertion-body bytes under user-space C assertion/array-size shim. Original benchmark uses allocation, random bytes and time so excluded. The exact original strict UBSan fails on a signed shift; ordinary C profiles and host-wrapper-only UBSan retain the original implementation. UBSan of host wrapper is not instrumentation of HIA. No stock KUnit, native kernel, or production replacement.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","assertions_per_profile":110,"native_calls":198,"original_C_calls":264,"wrong_expected_exit":1,"transcript_sha256":sha(canonical)}))


if __name__ == "__main__": main()
