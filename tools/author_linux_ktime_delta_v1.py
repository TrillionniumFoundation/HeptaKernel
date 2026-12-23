"""Deterministic supplied-value ktime delta source; ancestors are data, never imported."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_ktime_delta_v1.hepta"
ABI_REL = "compatibility/native-linux-ktime-delta-v1-abi.json"
LOCK_REL = "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json"
SOURCE = ROOT / SOURCE_REL
ABI = ROOT / ABI_REL
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
PARENT = "src/linux_ktime_units_v1.hepta"
PARENT_ABI = "compatibility/native-linux-ktime-units-v1-abi.json"
INTERPRETER_PARENT = "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt"
EXPORTS = ["native_linux_ktime_us_delta_v1", "native_linux_ktime_ms_delta_v1"]
DIVISORS = [1000, 1000000]
RENAMES = {
    "native_linux_ktime_to_us_v1": "lktime_delta_to_us_v1",
    "native_linux_ktime_to_ms_v1": "lktime_delta_to_ms_v1",
    "lktime_units_div_1000_v1": "lktime_delta_div_1000_v1",
    "lktime_units_div_1000000_v1": "lktime_delta_div_1000000_v1",
}
PINS = [
  {
    "bytes": 5542,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420,
    "origin_path": "include/linux/ktime.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/linux/ktime.h",
    "repository": "torvalds/linux",
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a"
  },
  {
    "bytes": 7039,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "origin_path": "include/linux/types.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 426,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420,
    "origin_path": "include/vdso/time64.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/vdso/time64.h",
    "repository": "torvalds/linux",
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834"
  },
  {
    "bytes": 863,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "origin_path": "include/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 2035,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "origin_path": "include/uapi/linux/types.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1466,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "origin_path": "include/asm-generic/bitsperlong.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 1107,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "path": "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 321,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "path": "tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "torvalds/linux",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 81061,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "mode": 420,
    "origin_path": "Makefile",
    "path": "tests/linux_reference/ktime_delta_locked/Makefile",
    "repository": "torvalds/linux",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  {
    "bytes": 10220,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "bee3b1bca9a7b46bcf9911f036c3280e77b4405a",
    "mode": 420,
    "origin_path": "Documentation/atomic_t.txt",
    "path": "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
    "repository": "torvalds/linux",
    "sha256": "717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0"
  },
  {
    "bytes": 321,
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "git_blob": "ed109a964c778914d0b1641d201f65cb6e94ea8c",
    "mode": 420,
    "origin_path": "Documentation/core-api/wrappers/atomic_t.rst",
    "path": "tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst",
    "repository": "torvalds/linux",
    "sha256": "80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10"
  },
  {
    "bytes": 86483,
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420,
    "origin_path": "tools/generate_hia_selfhost.py",
    "path": "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",
    "repository": "TrillionniumFoundation/Hepta",
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
  },
  {
    "bytes": 3642,
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420,
    "origin_path": "tools/hia_selfhost_signed.py",
    "path": "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt",
    "repository": "TrillionniumFoundation/Hepta",
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555"
  },
  {
    "bytes": 4436,
    "commit": "bac1871aeadbbbfee143b0cb2e1db7b716e113ec",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 5278,
    "commit": "bac1871aeadbbbfee143b0cb2e1db7b716e113ec",
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "origin_path": "src/linux_ktime_units_v1.hepta",
    "path": "src/linux_ktime_units_v1.hepta",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  {
    "bytes": 5845,
    "commit": "bac1871aeadbbbfee143b0cb2e1db7b716e113ec",
    "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3",
    "mode": 420,
    "origin_path": "compatibility/native-linux-ktime-units-v1-abi.json",
    "path": "compatibility/native-linux-ktime-units-v1-abi.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312"
  },
  {
    "bytes": 12525,
    "commit": "bac1871aeadbbbfee143b0cb2e1db7b716e113ec",
    "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d",
    "mode": 420,
    "origin_path": "tests/linux_ktime_units_v1_interpreter.py",
    "path": "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8"
  }
]
NEW_INPUTS = [
  "src/linux_ktime_delta_v1.hepta",
  "compatibility/native-linux-ktime-delta-v1-abi.json",
  "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json",
  "tools/author_linux_ktime_delta_v1.py",
  "tests/linux_ktime_delta_v1_reference.py",
  "tests/linux_ktime_delta_v1_cases.py",
  "tests/linux_ktime_delta_v1_interpreter.py",
  "tests/test_linux_ktime_delta_v1_models.py",
  "tests/test_author_linux_ktime_delta_v1.py",
  "docs/native-linux-ktime-delta-v1.md"
]
ABI_TEMPLATE = r'''{
  "schema": "heptakernel.native-linux-ktime-delta-v1-abi.v1",
  "profile": "hepta.hia.program.disjoint.v1",
  "source": "src/linux_ktime_delta_v1.hepta",
  "linux_reference": {"commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d", "lock": "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json"},
  "metadata_contract": 1,
  "exports": [
    {"name": "native_linux_ktime_us_delta_v1", "parameters": ["later:u64", "earlier:u64"], "parameter_codes": [1,1], "result": "u64", "result_code": 1, "scalar_register_words": 2, "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1, "divisor": 1000},
    {"name": "native_linux_ktime_ms_delta_v1", "parameters": ["later:u64", "earlier:u64"], "parameter_codes": [1,1], "result": "u64", "result_code": 1, "scalar_register_words": 2, "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1, "divisor": 1000000}
  ],
  "export_count": 2,
  "imports": [],
  "import_count": 0,
  "buffers": 0,
  "state": 0,
  "time_reads": 0,
  "input_domain": {"raw_min": 0, "raw_max": 18446744073709551615, "signed_min": -9223372036854775808, "signed_max": 9223372036854775807},
  "input_encoding": "Each of two independent raw u64 words denotes a two's-complement s64 ktime_t nanosecond value",
  "output_encoding": "Raw u64 two's-complement signed quotient; negative results are data, never errno",
  "subtraction": "Interpret signed later-earlier under the pinned Linux two's-complement wrap contract before division",
  "rounding": "toward_zero",
  "saturation": false,
  "s64_min_supported": true,
  "target_selection": {
    "architecture": "x86-64 LP64",
    "CONFIG_64BIT": true,
    "BITS_PER_LONG": 64,
    "kernel_C_flag": "-fno-strict-overflow",
    "overflow_semantics": "Linux's documented -fno-strict-overflow implies -fwrapv, so signed subtraction wraps modulo 2^64",
    "later_flag_override": false,
    "KCFLAGS": "",
    "scope": "Selected fixed Linux kernel build contract, not a claim about ISO C overflow or arbitrary later compiler-flag overrides"
  },
  "upstream_semantic_files": ["include/linux/ktime.h", "Makefile", "Documentation/atomic_t.txt", "Documentation/core-api/wrappers/atomic_t.rst"],
  "arithmetic_invariants": [
    "The signed mathematical difference lies in [-(2^64-1),2^64-1]; one addition/subtraction of 2^64 restores the signed target interval",
    "The raw target difference is (later-earlier) modulo 2^64",
    "S64_MIN magnitude is 2^63, representable by the private unsigned division loop",
    "Divisors are the positive constants 1000 and 1000000; no zero or signed-min/-1 division exists",
    "The four private conversion functions are complete rename-only copies of the fixed units parent",
    "For target signed difference n and divisor d, n=q*d+r with abs(r)<d and r zero or of the sign of n",
    "For raw difference exactly 2^63 both argument orders produce S64_MIN; antisymmetry is not asserted at that antipodal difference"
  ],
  "qualification": {"stage": "source_and_model_only", "new_C_compilations": 0, "new_HIA_compilations": 0, "new_decoder_calls": 0, "new_gate_calls": 0, "new_library_loads": 0, "new_subject_calls": 0, "new_guest": 0, "new_privileged_actions": 0, "actual_Linux_C_build": false},
  "default_runtime_integrated": false,
  "full_linux_acceptance": "HOLD"
}'''

def identity(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def encoded(value: dict) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths() -> list[str]:
    result = sorted([row["path"] for row in PINS] + NEW_INPUTS)
    assert len(result) == len(set(result)) == 28
    return result

def read_inputs() -> dict[str, bytes]:
    result = {}
    for row in PINS:
        path = ROOT / row["path"]
        assert path.is_file() and not path.is_symlink(), row["path"]
        raw = path.read_bytes()
        assert identity(raw) == {k:row[k] for k in ("bytes", "sha256", "git_blob")}, row["path"]
        assert stat.S_IMODE(path.stat().st_mode) == row["mode"], row["path"]
        result[row["path"]] = raw
    return result

def functions(raw: bytes) -> dict[str, bytes]:
    matches = list(re.finditer(rb"(?m)^fn ([A-Za-z0-9_]+)\(", raw))
    result = {}
    for match in matches:
        name = match[1].decode("ascii")
        assert name not in result
        end = raw.find(b"\nend\n", match.start())
        assert end >= 0
        result[name] = raw[match.start():end+5]
    return result

def renamed(raw: bytes, mapping: dict[str, str]) -> bytes:
    pattern = rb"\b(?:" + b"|".join(re.escape(k.encode()) for k in mapping) + rb")\b"
    return re.sub(pattern, lambda match: mapping[match[0].decode()].encode(), raw)

def wrapper(name: str, callee: str) -> bytes:
    assert name in EXPORTS and callee in list(RENAMES.values())[:2]
    return f'''fn {name}(later:u64,earlier:u64) -> (u64) effects(trap) entry(start)
block start(later:u64,earlier:u64)
  delta:u64 = int.sub.wrap(later,earlier)
  result:u64 = call(delta) {{"function":"{callee}"}}
  ret(result)
end
'''.encode()

def verify_upstream(inputs: dict[str, bytes]) -> None:
    prefix = "tests/linux_reference/ktime_delta_locked/"
    ktime = inputs[prefix+"include/linux/ktime.h"].decode()
    assert "#define ktime_sub(lhs, rhs)\t((lhs) - (rhs))" in ktime
    for unit in ("us", "ms"):
        pattern = (r"static inline s64 ktime_"+unit+r"_delta\(const ktime_t later, const ktime_t earlier\)"
                   r"\n\{\n\s+return ktime_to_"+unit+r"\(ktime_sub\(later, earlier\)\);\n\}")
        assert re.search(pattern, ktime), unit
    assert "#if BITS_PER_LONG < 64" in ktime
    assert "WARN_ON(div < 0);" in ktime and "return kt / div;" in ktime
    assert "return ktime_divns(kt, NSEC_PER_USEC);" in ktime
    assert "return ktime_divns(kt, NSEC_PER_MSEC);" in ktime
    build = inputs[prefix+"Makefile"].decode()
    flag = "KBUILD_CFLAGS\t+= -fno-strict-overflow"
    assert build.count(flag) == 1
    assert build.index(flag) < build.index("KBUILD_CFLAGS   += $(KCFLAGS)")
    assert "-fno-wrapv" not in build and "-fstrict-overflow" not in build
    docs = inputs[prefix+"Documentation/atomic_t.txt"].decode()
    assert ("the kernel uses -fno-strict-overflow\n"
            "(which implies -fwrapv) and defines signed overflow to behave like\n"
            "2s-complement.") in docs
    rst = inputs[prefix+"Documentation/core-api/wrappers/atomic_t.rst"].decode()
    assert ".. include:: ../../atomic_t.txt" in rst
    assert re.search(r"typedef\s+s64\s+ktime_t\s*;", inputs[prefix+"include/linux/types.h"].decode())
    constants = inputs[prefix+"include/vdso/time64.h"].decode()
    assert re.search(r"#define\s+NSEC_PER_USEC\s+1000L", constants)
    assert re.search(r"#define\s+NSEC_PER_MSEC\s+1000000L", constants)
    assert re.search(r"typedef\s+__s64\s+s64\s*;", inputs[prefix+"include/asm-generic/int-ll64.h"].decode())
    assert "typedef __signed__ long long __s64;" in inputs[prefix+"include/uapi/asm-generic/int-ll64.h"].decode()
    assert "#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64" in inputs[prefix+"include/asm-generic/bitsperlong.h"].decode()
    assert "defined(__x86_64__) && !defined(__ILP32__)" in inputs[prefix+"arch/x86/include/uapi/asm/bitsperlong.h"].decode()
    compiler = inputs["tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt"].decode()
    signed = inputs["tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt"].decode()
    assert '"u64": 1' in compiler
    assert "if op == @int.sub.wrap@:\n            emit(o, w, 72)\n            emit(o, w, 41)\n            emit(o, w, 200)" in compiler
    assert "if op == @compare.ge@:\n            cond = 147" in compiler
    assert "if signed_type(at) == 1:" in compiler
    assert "if op == @int.shl.checked@ or op == @int.shr.checked@:" in compiler
    assert "if t >= 11 and t <= 15:" in signed
    lock = json.loads(inputs["compatibility/hia-link-disjoint-toolchain-lock.json"])
    assert lock["profile"] == PROFILE and lock["metadata_contract"] == 1
    assert lock["link_payload_limits"]["functions"] == 128
    parent_abi = json.loads(inputs[PARENT_ABI])
    assert parent_abi["source_identity"] == identity(inputs[PARENT])
    assert parent_abi["profile"] == PROFILE and parent_abi["rounding"] == "toward_zero"
    assert parent_abi["export_count"] == 2 and parent_abi["import_count"] == 0
    assert [row["divisor"] for row in parent_abi["exports"]] == DIVISORS

def derive_source(inputs: dict[str, bytes]) -> bytes:
    verify_upstream(inputs)
    parent = functions(inputs[PARENT])
    assert list(parent) == list(RENAMES)
    header = ("hia-asm.v1 "+PROFILE+" selfhost_elf\nexports("+",".join(EXPORTS)+")\n").encode()
    public = b"".join(wrapper(name, callee) for name, callee in zip(EXPORTS, list(RENAMES.values())[:2]))
    private = b"".join(renamed(parent[name], RENAMES) for name in RENAMES)
    return header + public + private

def restore_parent(candidate: bytes, inputs: dict[str, bytes]) -> bytes:
    found = functions(candidate)
    assert list(found) == EXPORTS + list(RENAMES.values())
    reverse = {v:k for k,v in RENAMES.items()}
    old = inputs[PARENT]
    header = old[:old.index(b"\nfn ")+1]
    return header + b"".join(renamed(found[new], reverse) for new in RENAMES.values())

def inverse_report(candidate: bytes, inputs: dict[str, bytes]) -> dict:
    found = functions(candidate)
    assert list(found) == EXPORTS + list(RENAMES.values())
    for name, callee in zip(EXPORTS, list(RENAMES.values())[:2]):
        assert found[name] == wrapper(name, callee)
    assert restore_parent(candidate, inputs) == inputs[PARENT]
    assert candidate == derive_source(inputs)
    assert b"\n\n" not in candidate
    return {
        "functions": len(found), "blocks": len(re.findall(rb"(?m)^block ", candidate)),
        "instructions": len(re.findall(rb"(?m)^  \S", candidate)),
        "new_public_functions": 2, "complete_renamed_parent_functions": 4,
        "complete_parent_module_inverse": identity(inputs[PARENT]),
        "exact_public_subtract_before_divide": True,
        "signed_machine_operations": 0, "external_imports": 0,
        "input_bits_each": 64, "private_division_iteration_bits": 64,
    }

def lock_document() -> dict:
    return {
        "schema": "heptakernel.linux-ktime-delta-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": "x86-64 LP64; CONFIG_64BIT=y; BITS_PER_LONG=64; default -fno-strict-overflow and no later KCFLAGS override",
        "scope": "Whole semantic/type/word-size/build-flag/documentation files; not a recursive Linux C build-input closure",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
    }

def abi_document(source: bytes, proof: dict) -> dict:
    document = json.loads(ABI_TEMPLATE)
    assert [row["name"] for row in document["exports"]] == EXPORTS
    assert [row["divisor"] for row in document["exports"]] == DIVISORS
    document["source_identity"] = identity(source)
    document["proof"] = proof
    document["profile_and_parent_evidence"] = [row for row in PINS if row["repository"] != "torvalds/linux"]
    return document

def author() -> tuple[bytes, dict, dict, dict]:
    inputs = read_inputs()
    source = derive_source(inputs)
    proof = inverse_report(source, inputs)
    return source, abi_document(source, proof), lock_document(), proof

def check() -> dict:
    source, abi, lock, proof = author()
    assert SOURCE.read_bytes() == source
    assert ABI.read_bytes() == encoded(abi)
    assert (ROOT/LOCK_REL).read_bytes() == encoded(lock)
    records = {}
    for name in source_paths():
        path = ROOT/name
        assert path.is_file() and not path.is_symlink(), name
        assert stat.S_IMODE(path.stat().st_mode) == 0o644, name
        records[name] = {**identity(path.read_bytes()), "mode": 420}
    return {"status": "PASS", **proof, "source_inputs": records,
            "source_identity": identity(source), "abi_identity": identity(encoded(abi)),
            "qualification": abi["qualification"]}

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        source, abi, lock, _ = author()
        for path, raw in ((SOURCE,source),(ABI,encoded(abi)),(ROOT/LOCK_REL,encoded(lock))):
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
    print(json.dumps(check(),sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
