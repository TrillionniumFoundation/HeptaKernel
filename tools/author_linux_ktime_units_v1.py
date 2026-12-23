"""Author the two scalar ktime unit conversions from exact, pinned source text.

This module reads the two compiler .py.txt files as data only. It never imports,
evaluates, compiles or executes either compiler source.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_ktime_units_v1.hepta"
ABI_REL = "compatibility/native-linux-ktime-units-v1-abi.json"
LOCK_REL = "compatibility/native-linux-ktime-units-v1-linux-source-lock.json"
SOURCE = ROOT / SOURCE_REL
ABI = ROOT / ABI_REL
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.disjoint.v1"
PARENT = "src/linux_calendar64_values_v1.hepta"
PARENT_FUNCTION = "lcal64_div_100_v1"
EXPORTS = ["native_linux_ktime_to_us_v1", "native_linux_ktime_to_ms_v1"]
DIVISORS = [1000, 1000000]
PINS = [{'path': 'tests/linux_reference/ktime_units_locked/include/linux/ktime.h', 'origin_path': 'include/linux/ktime.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': 'f247e564602fcc0614d8f1cf08e340dfa280c381', 'bytes': 5542, 'sha256': '760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/linux/types.h', 'origin_path': 'include/linux/types.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': '53e0adca4b9fb516e5b7bbcaadeced855fa567b2', 'bytes': 7039, 'sha256': 'd3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/vdso/time64.h', 'origin_path': 'include/vdso/time64.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': 'b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb', 'bytes': 426, 'sha256': '7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h', 'origin_path': 'include/asm-generic/int-ll64.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': 'a248545f1e18ca3919a3971fa2df23ec09194807', 'bytes': 863, 'sha256': '6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h', 'origin_path': 'include/uapi/asm-generic/int-ll64.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': '1ed06964257c384b9a8cb0df90a650d043f8f232', 'bytes': 879, 'sha256': 'faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h', 'origin_path': 'include/uapi/linux/types.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': '48b933938877d95d6c2a412ed2d7b2e62ace2797', 'bytes': 2035, 'sha256': 'f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h', 'origin_path': 'include/asm-generic/bitsperlong.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': '90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0', 'bytes': 1466, 'sha256': '58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h', 'origin_path': 'include/uapi/asm-generic/bitsperlong.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': 'fadb3f857f2855db40dca88333d977e6a51b4c11', 'bytes': 1107, 'sha256': 'fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6', 'mode': 420}, {'path': 'tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h', 'origin_path': 'arch/x86/include/uapi/asm/bitsperlong.h', 'repository': 'torvalds/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'git_blob': '5d72c84588388793d0d54a21b8252c48af3347d6', 'bytes': 321, 'sha256': '8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43', 'mode': 420}, {'path': 'tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt', 'origin_path': 'tools/generate_hia_selfhost.py', 'repository': 'TrillionniumFoundation/Hepta', 'commit': 'f33d8da316de8fdf27b504371f1a5310997ff548', 'git_blob': '5a509c2592420c6fcb869be2dc41da2e1630a419', 'bytes': 86483, 'sha256': '3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0', 'mode': 420}, {'path': 'tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt', 'origin_path': 'tools/hia_selfhost_signed.py', 'repository': 'TrillionniumFoundation/Hepta', 'commit': 'f33d8da316de8fdf27b504371f1a5310997ff548', 'git_blob': 'd831a704c6e21eb9d2bcf145d18a229c53916b5d', 'bytes': 3642, 'sha256': 'eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555', 'mode': 420}, {'path': 'compatibility/hia-link-disjoint-toolchain-lock.json', 'origin_path': 'compatibility/hia-link-disjoint-toolchain-lock.json', 'repository': 'TrillionniumFoundation/HeptaKernel', 'commit': 'b97aeccdd1e2bce83ac6cd4323aac7bf7475bfdb', 'git_blob': 'a4b8a2a59ba99c11187cd93c8b0ca402088cd28f', 'bytes': 4436, 'sha256': 'c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04', 'mode': 420}, {'path': 'src/linux_calendar64_values_v1.hepta', 'origin_path': 'src/linux_calendar64_values_v1.hepta', 'repository': 'TrillionniumFoundation/HeptaKernel', 'commit': 'b97aeccdd1e2bce83ac6cd4323aac7bf7475bfdb', 'git_blob': 'a898ee81e1a565f33975da21918dce4190035048', 'bytes': 9133, 'sha256': 'c3608b5030f3a35a0fb9827b4bb336084826373aa51ab9141a0919a07f134d81', 'mode': 420}]
NEW_INPUTS = [
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_ktime_units_v1.py",
    "tests/linux_ktime_units_v1_reference.py",
    "tests/linux_ktime_units_v1_cases.py",
    "tests/linux_ktime_units_v1_interpreter.py",
    "tests/test_linux_ktime_units_v1_models.py",
    "tests/test_author_linux_ktime_units_v1.py",
    "docs/native-linux-ktime-units-v1.md",
]


def identity(raw: bytes) -> dict:
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def source_paths() -> list[str]:
    paths = sorted([row["path"] for row in PINS] + NEW_INPUTS)
    assert len(paths) == len(set(paths))
    return paths


def read_inputs() -> dict[str, bytes]:
    result = {}
    for row in PINS:
        path = ROOT / row["path"]
        assert path.is_file() and not path.is_symlink(), row["path"]
        raw = path.read_bytes()
        assert identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")}, row["path"]
        assert stat.S_IMODE(path.stat().st_mode) == row["mode"], row["path"]
        result[row["path"]] = raw
    return result


def functions(raw: bytes) -> dict[str, bytes]:
    matches = list(re.finditer(rb"(?m)^fn ([A-Za-z0-9_]+)\(", raw))
    result = {}
    for match in matches:
        name = match[1].decode("ascii")
        assert name not in result, name
        end = raw.find(b"\nend\n", match.start())
        assert end >= 0, name
        result[name] = raw[match.start():end + 5]
    return result


def helper_name(divisor: int) -> str:
    assert divisor in DIVISORS
    return "lktime_units_div_" + str(divisor) + "_v1"


def derive_helper(original: bytes, divisor: int) -> bytes:
    assert divisor in DIVISORS
    replacements = [
        (("fn " + PARENT_FUNCTION + "(").encode(), ("fn " + helper_name(divisor) + "(").encode()),
        (b'bit_count:u64 = const() {"value":32}', b'bit_count:u64 = const() {"value":64}'),
        (b'divisor:u64 = const() {"value":100}', ('divisor:u64 = const() {"value":' + str(divisor) + '}').encode()),
        (b'subtract_divisor:u64 = const() {"value":100}', ('subtract_divisor:u64 = const() {"value":' + str(divisor) + '}').encode()),
    ]
    value = original
    for old, new in replacements:
        # Match complete indented lines for the two divisor definitions: the
        # "divisor" suffix also occurs in "subtract_divisor".
        if old.startswith(b"fn "):
            assert value.count(old) == 1
            value = value.replace(old, new)
        else:
            old_line, new_line = b"  " + old + b"\n", b"  " + new + b"\n"
            assert value.count(old_line) == 1, old
            value = value.replace(old_line, new_line)
    return value


def restore_helper(candidate: bytes, divisor: int) -> bytes:
    replacements = [
        (("fn " + helper_name(divisor) + "(").encode(), ("fn " + PARENT_FUNCTION + "(").encode()),
        (b'  bit_count:u64 = const() {"value":64}' + b"\n", b'  bit_count:u64 = const() {"value":32}' + b"\n"),
        (('  divisor:u64 = const() {"value":' + str(divisor) + '}\n').encode(), b'  divisor:u64 = const() {"value":100}' + b"\n"),
        (('  subtract_divisor:u64 = const() {"value":' + str(divisor) + '}\n').encode(), b'  subtract_divisor:u64 = const() {"value":100}' + b"\n"),
    ]
    value = candidate
    for old, new in replacements:
        assert value.count(old) == 1, old
        value = value.replace(old, new)
    return value


def wrapper(name: str, divisor: int) -> bytes:
    assert name in EXPORTS and divisor in DIVISORS
    return f'''fn {name}(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  sign_bit:u64 = const() {{"value":9223372036854775808}}
  is_negative:bool = compare.ge(value,sign_bit)
  branch is_negative negative(value) positive(value)
block positive(positive_value:u64)
  positive_result:u64 = call(positive_value) {{"function":"{helper_name(divisor)}"}}
  ret(positive_result)
block negative(negative_value:u64)
  negative_zero:u64 = const() {{"value":0}}
  magnitude:u64 = int.sub.wrap(negative_zero,negative_value)
  quotient:u64 = call(magnitude) {{"function":"{helper_name(divisor)}"}}
  negative_result:u64 = int.sub.wrap(negative_zero,quotient)
  ret(negative_result)
end
'''.encode()


def verify_upstream(inputs: dict[str, bytes]) -> None:
    prefix = "tests/linux_reference/ktime_units_locked/"
    ktime = inputs[prefix + "include/linux/ktime.h"].decode()
    assert "#if BITS_PER_LONG < 64" in ktime
    assert "static inline s64 ktime_divns(const ktime_t kt, s64 div)" in ktime
    assert "WARN_ON(div < 0);" in ktime and "return kt / div;" in ktime
    assert "return ktime_divns(kt, NSEC_PER_USEC);" in ktime
    assert "return ktime_divns(kt, NSEC_PER_MSEC);" in ktime
    assert re.search(r"typedef\s+s64\s+ktime_t\s*;", inputs[prefix + "include/linux/types.h"].decode())
    constants = inputs[prefix + "include/vdso/time64.h"].decode()
    assert re.search(r"#define\s+NSEC_PER_USEC\s+1000L", constants)
    assert re.search(r"#define\s+NSEC_PER_MSEC\s+1000000L", constants)
    types = inputs[prefix + "include/asm-generic/int-ll64.h"].decode()
    assert re.search(r"typedef\s+__s64\s+s64\s*;", types)
    rawtypes = inputs[prefix + "include/uapi/asm-generic/int-ll64.h"].decode()
    assert "typedef __signed__ long long __s64;" in rawtypes
    assert "#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64" in inputs[prefix + "include/asm-generic/bitsperlong.h"].decode()
    assert "defined(__x86_64__) && !defined(__ILP32__)" in inputs[prefix + "arch/x86/include/uapi/asm/bitsperlong.h"].decode()
    compiler = inputs["tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt"].decode()
    signed = inputs["tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt"].decode()
    assert '"u64": 1' in compiler
    assert "if op == @compare.ge@:\n            cond = 147" in compiler
    assert "if signed_type(at) == 1:" in compiler
    assert "if op == @int.sub.wrap@:" in compiler
    assert "if op == @int.shl.checked@ or op == @int.shr.checked@:" in compiler
    assert "if t >= 11 and t <= 15:" in signed
    lock = json.loads(inputs["compatibility/hia-link-disjoint-toolchain-lock.json"])
    assert lock["profile"] == PROFILE and lock["metadata_contract"] == 1
    assert lock["link_payload_limits"]["functions"] == 128


def derive_source(inputs: dict[str, bytes]) -> bytes:
    verify_upstream(inputs)
    original = functions(inputs[PARENT])[PARENT_FUNCTION]
    header = "hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n"
    pieces = [wrapper(name, divisor) for name, divisor in zip(EXPORTS, DIVISORS)]
    pieces += [derive_helper(original, divisor) for divisor in DIVISORS]
    # Every function already owns its final newline. The locked v1 parser
    # requires the next token to be fn or EOF, not an extra newline.
    return header.encode() + b"".join(pieces)


def inverse_report(candidate: bytes, inputs: dict[str, bytes]) -> dict:
    original = functions(inputs[PARENT])[PARENT_FUNCTION]
    found = functions(candidate)
    assert list(found) == EXPORTS + [helper_name(x) for x in DIVISORS]
    inverses = []
    for name, divisor in zip(EXPORTS, DIVISORS):
        assert found[name] == wrapper(name, divisor)
        restored = restore_helper(found[helper_name(divisor)], divisor)
        assert restored == original
        inverses.append({"function": helper_name(divisor), "divisor": divisor, "restored": identity(restored)})
    assert candidate == derive_source(inputs)
    return {
        "functions": len(found),
        "blocks": len(re.findall(rb"(?m)^block ", candidate)),
        "instructions": len(re.findall(rb"(?m)^  \S", candidate)),
        "whole_parent_helper_inverses": inverses,
        "public_wrapper_exact": True,
        "external_imports": 0,
        "signed_machine_operations": 0,
        "input_bits": 64,
        "iteration_bits": 64,
    }


def lock_document() -> dict:
    return {
        "schema": "heptakernel.linux-ktime-units-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": "CONFIG_64BIT=y; x86-64 LP64; BITS_PER_LONG=64; no x32 or 32-bit branch",
        "scope": "Whole selected semantic/type/word-size source files; not a recursive C build-input closure",
        "files": [{**row, "local_path": row["path"]} for row in PINS
                  if row["repository"] == "torvalds/linux"],
    }


def abi_document(source: bytes, proof: dict) -> dict:
    return {
        "schema": "heptakernel.native-linux-ktime-units-v1-abi.v1",
        "profile": PROFILE, "source": SOURCE_REL, "source_identity": identity(source),
        "linux_source_lock": LOCK_REL, "linux_commit": LINUX_COMMIT,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "target_semantics": "Linux CONFIG_64BIT ktime_divns with positive constant divisor; signed division truncates toward zero",
        "exports": [
            {"name": name, "parameters": ["value:u64"], "parameter_codes": [1],
             "result": "u64", "result_code": 1, "scalar_register_words": 1,
             "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
             "input_encoding": "all raw u64 words interpreted as two's-complement s64 nanoseconds",
             "output_encoding": "raw u64 two's-complement signed quotient; negative values are data, never errno",
             "divisor": divisor}
            for name, divisor in zip(EXPORTS, DIVISORS)
        ],
        "imports": [], "import_count": 0, "export_count": 2, "metadata_contract": 1,
        "buffers": 0, "time_reads": 0, "state": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "input_domain": {"raw_min": 0, "raw_max": (1 << 64) - 1,
                         "signed_min": -(1 << 63), "signed_max": (1 << 63) - 1},
        "saturation": False, "rounding": "toward_zero", "s64_min_supported": True,
        "proof": proof,
        "arithmetic_invariants": [
            "negative magnitude is (0-input) mod 2^64, including magnitude 2^63 for S64_MIN",
            "64 steps use checked right shifts at exactly indices 63 through 0",
            "0 <= remainder < divisor and next remainder candidate <= 2*divisor-1",
            "quotient-prefix and remainder are unsigned words; final sign uses wrapping subtraction from zero",
            "for signed input n: n=q*d+r, abs(r)<d, and r is zero or has the sign of n",
        ],
        "profile_evidence": [row for row in PINS if row["repository"] != "torvalds/linux"],
        "qualification": {
            "stage": "source_and_model_only",
            "new_hia_compilations": 0, "new_c_compilations": 0, "new_decoder_calls": 0,
            "new_gate_calls": 0, "new_library_loads": 0, "new_subject_calls": 0,
            "new_guest_boots": 0, "new_privileged_actions": 0,
            "syscall_or_clock_implementation": False,
        },
    }


def encoded(value: dict) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def author() -> tuple[bytes, dict, dict, dict]:
    inputs = read_inputs()
    source = derive_source(inputs)
    proof = inverse_report(source, inputs)
    return source, abi_document(source, proof), lock_document(), proof


def check() -> dict:
    source, abi, lock, proof = author()
    assert SOURCE.read_bytes() == source
    assert ABI.read_bytes() == encoded(abi)
    assert (ROOT / LOCK_REL).read_bytes() == encoded(lock)
    records = {}
    for name in source_paths():
        path = ROOT / name
        assert path.is_file() and not path.is_symlink(), name
        assert stat.S_IMODE(path.stat().st_mode) == 0o644, name
        records[name] = identity(path.read_bytes())
    return {"status": "PASS", **proof, "source_inputs": records,
            "source_identity": identity(source), "abi_identity": identity(encoded(abi)),
            "qualification": abi["qualification"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        source, abi, lock, _ = author()
        for path, raw in ((SOURCE, source), (ABI, encoded(abi)), (ROOT / LOCK_REL, encoded(lock))):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
    print(json.dumps(check(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
