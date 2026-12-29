#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent data-only UUID/GUID parser cases and whole-prefix oracle.

This module does not execute Linux C, KUnit, random UUID generation, HIA,
a compiler, or a native target. KUnit tables and the ctype table are parsed
as frozen data. Actual resident buffer cases are separate from logical
u64 length-boundary checks.
"""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
LOCKED = ROOT / "tests/linux_reference/uuid_guid_v1_locked"
VECTOR_PATH = ROOT / "tests/fixtures/linux_uuid_guid_v1/original-parser-test-vectors.json"
VALID = "native_linux_uuid_is_valid_v1"
UUID = "native_linux_uuid_parse_v1"
GUID = "native_linux_guid_parse_v1"
EXPORTS = (VALID, UUID, GUID)
VARIANTS = ("drop-hyphen-validation", "guid-no-swap", "write-before-validation")
MASK64 = (1 << 64) - 1
MAX_LENGTH = (1 << 63) - 1
EINVAL = (-22) & MASK64
HIA_BAD_SHAPE = (-256) & MASK64
TEST_SHA256 = "cd25ba01e64e02690b1a1ec2777b7704b96ab65d3995ef3725160c94e64691c1"
CTYPE_SHA256 = "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
CTYPE_HEADER_SHA256 = "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
BASE_FIELDS = {"id", "family", "export", "captured_hex", "initial_output_hex"}
CONTROL_FIELDS = {"variant", "wrong_return_code", "wrong_output_hex"}
PREFIX = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
CANONICAL = b"00112233-4455-6677-8899-aabbccddeeff"
POISON = bytes.fromhex("a55ac33c96696996a55ac33c96696996")
SEPARATORS = (8, 13, 18, 23)

def validate(export, captured, initial_output):
    if type(export) is not str or export not in EXPORTS:
        raise ValueError("Unknown export")
    if type(captured) is not bytes or type(initial_output) is not bytes:
        raise ValueError("Roots must be complete immutable byte strings")
    if export == VALID and initial_output:
        raise ValueError("Validator has no output parameter")

def admitted_lengths(export, captured_len, output_len):
    """Logical ABI lengths; huge values here do not assert resident allocation."""
    if export not in EXPORTS:
        raise ValueError("Unknown export")
    if any(type(x) is not int or not 0 <= x <= MASK64 for x in (captured_len, output_len)):
        raise ValueError("Length is not a u64")
    if export == VALID:
        if output_len != 0:
            raise ValueError("Validator has no output parameter")
        return 36 <= captured_len <= MAX_LENGTH
    return 36 <= captured_len <= MAX_LENGTH and 16 <= output_len <= MAX_LENGTH

def unpack_case(case):
    if type(case) is not dict or set(case) not in (BASE_FIELDS, BASE_FIELDS | CONTROL_FIELDS):
        raise ValueError("Unexpected case fields")
    if any(type(case[k]) is not str or not case[k] for k in ("id", "family", "export")):
        raise ValueError("Case labels must be nonempty strings")
    roots = []
    for key in ("captured_hex", "initial_output_hex"):
        text = case[key]
        if type(text) is not str:
            raise ValueError("Root encoding must be text")
        value = bytes.fromhex(text)
        if value.hex() != text:
            raise ValueError("Root encoding is not canonical")
        roots.append(value)
    validate(case["export"], *roots)
    if "variant" in case:
        if case["variant"] not in VARIANTS:
            raise ValueError("Unknown control")
        if type(case["wrong_return_code"]) is not int or not 0 <= case["wrong_return_code"] <= MASK64:
            raise ValueError("Control return is not u64")
        out = bytes.fromhex(case["wrong_output_hex"])
        if out.hex() != case["wrong_output_hex"] or len(out) != len(roots[1]):
            raise ValueError("Control changed output root shape")
    return tuple(roots)

def model(export, captured, initial_output):
    """Regex grammar plus grouped integers, independent of the HIA byte loop."""
    validate(export, captured, initial_output)
    if not admitted_lengths(export, len(captured), len(initial_output)):
        return dict(return_code=0 if export == VALID else HIA_BAD_SHAPE,
                    output_hex=initial_output.hex(), original_entries=0)
    prefix = captured[:36]
    valid = PREFIX.fullmatch(prefix) is not None
    if export == VALID:
        return dict(return_code=int(valid), output_hex="", original_entries=1)
    if not valid:
        return dict(return_code=EINVAL, output_hex=initial_output.hex(), original_entries=1)
    fields = prefix.decode("ascii").split("-")
    if export == UUID:
        result = bytes.fromhex("".join(fields))
    else:
        result = (int(fields[0], 16).to_bytes(4, "little")
                  + int(fields[1], 16).to_bytes(2, "little")
                  + int(fields[2], 16).to_bytes(2, "little")
                  + bytes.fromhex(fields[3] + fields[4]))
    return dict(return_code=0, output_hex=(result + initial_output[16:]).hex(), original_entries=1)

def expected(case):
    return model(case["export"], *unpack_case(case))

def original_entries(case):
    captured, initial_output = unpack_case(case)
    return int(admitted_lengths(case["export"], len(captured), len(initial_output)))

def classification(case):
    captured, initial_output = unpack_case(case)
    if not 36 <= len(captured) <= MAX_LENGTH:
        return "refused-input-shape"
    if case["export"] != VALID and not 16 <= len(initial_output) <= MAX_LENGTH:
        return "refused-output-shape"
    if PREFIX.fullmatch(captured[:36]) is None:
        return "invalid-syntax"
    return "valid" if case["export"] == VALID else "success"

def record(label, family, export, captured, initial_output):
    validate(export, captured, initial_output)
    return dict(id=label, family=family, export=export, captured_hex=captured.hex(),
                initial_output_hex=initial_output.hex())

def _pinned(path, expected_sha):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise ValueError("Frozen original changed: " + str(path))
    return data.decode("utf-8")

def _without_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)

def kunit_vectors():
    """Extract complete fixed parser arrays as data; execute no KUnit function."""
    source = _pinned(LOCKED / "lib/tests/uuid_kunit.c", TEST_SHA256)
    good = re.search(r"static const struct test_uuid_data test_uuid_test_data\[\] = \{(.*?)\n\};", source, re.S)
    bad = re.search(r"static const char \* const test_uuid_wrong_data\[\] = \{(.*?)\n\};", source, re.S)
    if good is None or bad is None:
        raise ValueError("Missing complete original arrays")
    valid_pattern = re.compile(
        r'\{\s*\.uuid\s*=\s*("[^"\\]*")\s*,\s*'
        r'\.le\s*=\s*GUID_INIT\(([^()]*)\)\s*,\s*'
        r'\.be\s*=\s*UUID_INIT\(([^()]*)\)\s*,\s*\}\s*,', re.S)
    good_body = good.group(1)
    valid = []
    for index, match in enumerate(valid_pattern.finditer(good_body)):
        literal, le_args, be_args = match.groups()
        text = ast.literal_eval(literal).encode("ascii")
        arguments = []
        for expr in (le_args, be_args):
            terms = [item.strip() for item in expr.split(",")]
            if len(terms) != 11 or any(re.fullmatch(r"0x[0-9a-fA-F]+", t) is None for t in terms):
                raise ValueError("Unexpected initializer grammar")
            arguments.append([int(t, 16) for t in terms])
        le = struct.pack("<IHH8B", *arguments[0])
        be = struct.pack(">IHH8B", *arguments[1])
        valid.append(dict(index=index, source_line=source.count("\n", 0, good.start(1)+match.start())+1,
                          string_literal=literal, string_hex=text.hex(), c_string_hex=(text+b"\0").hex(),
                          guid_initializer=arguments[0], uuid_initializer=arguments[1],
                          expected_guid_hex=le.hex(), expected_uuid_hex=be.hex(),
                          original_return_code=0))
    if len(valid) != 3 or valid_pattern.sub("", good_body).strip():
        raise ValueError("Valid array was not completely consumed")
    bad_body = bad.group(1)
    literal_pattern = re.compile(r'"[^"\\]*"\s*,')
    invalid = []
    for index, match in enumerate(literal_pattern.finditer(bad_body)):
        literal = match.group(0).rstrip(",").strip()
        text = ast.literal_eval(literal).encode("ascii")
        captured = text + b"\0"
        padded = captured.ljust(36, b"\xa5")
        invalid.append(dict(index=index, source_line=source.count("\n", 0, bad.start(1)+match.start())+1,
                            string_literal=literal, string_hex=text.hex(), c_string_hex=captured.hex(),
                            original_return_code=EINVAL, raw_root_shape_admitted=len(captured)>=36,
                            raw_root_adapter_return_code=EINVAL if len(captured)>=36 else HIA_BAD_SHAPE,
                            admitted_padded_root_hex=padded.hex(),
                            distinction="Padding preserves the original NUL; no original test is executed."))
    if len(invalid) != 3 or _without_comments(literal_pattern.sub("", bad_body)).strip():
        raise ValueError("Invalid array was not completely consumed")
    parser_functions = {
        "uuid_test_guid_valid": "guid_parse(data->uuid, &le)",
        "uuid_test_uuid_valid": "uuid_parse(data->uuid, &be)",
        "uuid_test_guid_invalid": "guid_parse(uuid, &le)",
        "uuid_test_uuid_invalid": "uuid_parse(uuid, &be)",
    }
    for name, call in parser_functions.items():
        body = re.search(r"static void " + name + r"\(struct kunit \*test\)\n\{(.*?)\n\}", source, re.S)
        if body is None or body.group(1).count(call) != 1:
            raise ValueError("Original parser test function changed")
    return dict(schema="heptakernel.linux-uuid-guid-original-parser-vectors.v1",
                source=dict(upstream_path="lib/tests/uuid_kunit.c",
                            local_path="tests/linux_reference/uuid_guid_v1_locked/lib/tests/uuid_kunit.c",
                            sha256=TEST_SHA256, bytes=len(source.encode("utf-8")),
                            commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
                            git_blob="2ef64fbe67d6f9de5762ac8d625332957cc9f1ee"),
                valid=valid, invalid=invalid,
                parser_test_functions=list(parser_functions),
                parser_calls_in_original_test_functions=12,
                original_tests_executed=False, original_C_calls=0,
                excluded_random_generation_tests=True,
                short_string_policy="Raw resident C-string root and separate padded root retaining the original NUL; shape refusal is not original syntax refusal.")

def original_vectors():
    stored = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    if stored != kunit_vectors():
        raise ValueError("Saved parser vectors differ from complete frozen arrays")
    return stored

def _literal_specs():
    """Expected bytes/status here are literals independent of the main oracle."""
    u = bytes.fromhex("00112233445566778899aabbccddeeff")
    g = bytes.fromhex("33221100554477668899aabbccddeeff")
    specs = []
    def add(label, export, captured, output, status, result, entry):
        specs.append((record("literal-"+label, "literal", export, captured, output),
                      dict(return_code=status, output_hex=result.hex(), original_entries=entry)))
    add("validator-empty", VALID, b"", b"", 0, b"", 0)
    add("validator-short", VALID, CANONICAL[:35], b"", 0, b"", 0)
    add("validator-canonical", VALID, CANONICAL, b"", 1, b"", 1)
    add("validator-upper", VALID, CANONICAL.upper(), b"", 1, b"", 1)
    add("validator-NUL-suffix", VALID, CANONICAL+b"\0garbage", b"", 1, b"", 1)
    add("validator-prefix-NUL", VALID, CANONICAL[:35]+b"\0", b"", 0, b"", 1)
    add("validator-no-hyphen", VALID, CANONICAL[:8]+b"/"+CANONICAL[9:], b"", 0, b"", 1)
    add("validator-zero-bits", VALID, b"00000000-0000-0000-0000-000000000000", b"", 1, b"", 1)
    add("validator-all-f-bits", VALID, b"ffffffff-ffff-ffff-ffff-ffffffffffff", b"", 1, b"", 1)
    for export, result, tag in ((UUID, u, "uuid"), (GUID, g, "guid")):
        add(tag+"-canonical", export, CANONICAL, POISON, 0, result, 1)
        add(tag+"-upper-and-suffix", export, CANONICAL.upper()+b"\xff\0ignored", POISON+b"\x10\x20\x30",
            0, result+b"\x10\x20\x30", 1)
        add(tag+"-bad-output-shape", export, CANONICAL, POISON[:15], HIA_BAD_SHAPE, POISON[:15], 0)
        add(tag+"-bad-input-shape", export, CANONICAL[:35], POISON, HIA_BAD_SHAPE, POISON, 0)
        add(tag+"-empty-roots", export, b"", b"", HIA_BAD_SHAPE, b"", 0)
        add(tag+"-last-byte-invalid", export, CANONICAL[:35]+b"g", POISON, EINVAL, POISON, 1)
        add(tag+"-hyphen-invalid", export, CANONICAL[:8]+b"/"+CANONICAL[9:], POISON+b"\x77",
            EINVAL, POISON+b"\x77", 1)
        add(tag+"-initial-NUL", export, b"\0"+CANONICAL[1:], POISON, EINVAL, POISON, 1)
        add(tag+"-all-zero", export, b"00000000-0000-0000-0000-000000000000", POISON,
            0, bytes(16), 1)
        add(tag+"-all-ff", export, b"ffffffff-ffff-ffff-ffff-ffffffffffff", POISON,
            0, b"\xff"*16, 1)
    return specs

def literal_checks():
    checks = []
    for case, wanted in _literal_specs():
        actual = expected(case)
        if actual != wanted:
            raise ValueError("Literal mismatch: " + case["id"])
        checks.append(dict(id=case["id"], expected=wanted, actual=actual, status="PASS"))
    return checks

def controls():
    long_output = POISON + bytes.fromhex("0123456789abcdef")
    first = record("wrong-drop-hyphen", "single-site-control", VALID,
                   CANONICAL[:8]+b"/"+CANONICAL[9:], b"")
    first.update(variant=VARIANTS[0], wrong_return_code=1, wrong_output_hex="")
    second = record("wrong-guid-no-swap", "single-site-control", GUID, CANONICAL, long_output)
    second.update(variant=VARIANTS[1], wrong_return_code=0,
                  wrong_output_hex="00112233445566778899aabbccddeeff"+long_output[16:].hex())
    third = record("wrong-write-before-validation", "single-site-control", UUID,
                   CANONICAL[:35]+b"g", long_output)
    third.update(variant=VARIANTS[2], wrong_return_code=EINVAL,
                 wrong_output_hex=(b"\0"+long_output[1:]).hex())
    rows = [first, second, third]
    for case in rows:
        good = expected(case)
        if original_entries(case) != 1:
            raise ValueError("Control did not enter original algorithm")
        if (good["return_code"], good["output_hex"]) == (case["wrong_return_code"], case["wrong_output_hex"]):
            raise ValueError("Control does not distinguish its mutation")
    return rows

def _wire_text(raw):
    if type(raw) is not bytes or len(raw) != 16:
        raise ValueError("Wire test vector must contain 16 bytes")
    h = raw.hex()
    return "-".join((h[:8], h[8:12], h[12:16], h[16:20], h[20:])).encode("ascii")

def cases():
    rows, seen = [], set()
    def add(label, family, export, captured, output=None):
        if output is None:
            output = b"" if export == VALID else POISON
        key = (export, captured, output)
        if key in seen:
            return
        seen.add(key)
        rows.append(record(label, family, export, captured, output))
    for case, wanted in _literal_specs():
        add(case["id"], case["family"], case["export"], *unpack_case(case))
    vectors = original_vectors()
    for kind in ("valid", "invalid"):
        for item in vectors[kind]:
            captured = bytes.fromhex(item["c_string_hex"])
            for export in EXPORTS:
                tag = export.removeprefix("native_linux_").removesuffix("_v1")
                family = "original-parser-"+kind if export != VALID else "derived-original-validity"
                add("kunit-"+kind+"-"+str(item["index"])+"-"+tag, family, export, captured)
                if kind == "invalid" and not item["raw_root_shape_admitted"]:
                    add("kunit-short-padded-"+tag, "original-short-preserved-NUL",
                        export, bytes.fromhex(item["admitted_padded_root_hex"]))
    # Every possible input byte at every grammar position, including signed-char values.
    for offset in range(36):
        for value in range(256):
            text = CANONICAL[:offset]+bytes([value])+CANONICAL[offset+1:]
            add("byte-"+str(offset)+"-"+str(value), "all-byte-position-validator", VALID, text)
    representatives = (0, 1, 9, 10, 13, 32, 45, 47, 48, 57, 58, 64, 65, 70, 71,
                       90, 96, 97, 102, 103, 127, 128, 160, 255)
    for export in (UUID, GUID):
        tag = "uuid" if export == UUID else "guid"
        for offset in range(36):
            for value in representatives:
                text = CANONICAL[:offset]+bytes([value])+CANONICAL[offset+1:]
                add(tag+"-class-"+str(offset)+"-"+str(value), "parser-byte-class-position", export, text)
        for offset in (0, 35):
            for value in range(256):
                text = CANONICAL[:offset]+bytes([value])+CANONICAL[offset+1:]
                add(tag+"-all-byte-"+str(offset)+"-"+str(value), "parser-edge-all-bytes", export, text)
        for offset in range(16):
            for value in (1, 128, 255):
                raw = bytes(offset)+bytes([value])+bytes(15-offset)
                add(tag+"-basis-"+str(offset)+"-"+str(value), "output-byte-permutation", export, _wire_text(raw))
    # All version and variant high nibbles are legal syntax: no RFC-bit admission filter.
    for version in range(16):
        for variant in range(16):
            raw = bytearray(bytes.fromhex("00112233445566778899aabbccddeeff"))
            raw[6] = (version << 4) | (raw[6] & 15)
            raw[8] = (variant << 4) | (raw[8] & 15)
            captured = _wire_text(bytes(raw))
            for export in EXPORTS:
                add("nibbles-"+str(version)+"-"+str(variant)+"-"+str(EXPORTS.index(export)),
                    "unrestricted-version-variant-bits", export, captured)
    # Deterministic test data only; no UUID generation implementation is exercised.
    rng = random.Random(0x5547494450415253)
    for index in range(256):
        raw = bytes(rng.randrange(256) for _ in range(16))
        captured = _wire_text(raw)
        if index % 3 == 1:
            captured = captured.upper()
        elif index % 3 == 2:
            captured = bytes(c-32 if 97 <= c <= 102 and pos % 2 else c
                             for pos, c in enumerate(captured))
        suffix = bytes(rng.randrange(256) for _ in range(index % 9))
        output = bytes(rng.randrange(256) for _ in range(16+index % 9))
        for export in EXPORTS:
            add("deterministic-valid-"+str(index)+"-"+str(EXPORTS.index(export)),
                "deterministic-valid", export, captured+suffix, b"" if export == VALID else output)
    for index in range(96):
        captured = bytes(rng.randrange(256) for _ in range(36+index % 7))
        for export in EXPORTS:
            add("deterministic-invalid-"+str(index)+"-"+str(EXPORTS.index(export)),
                "deterministic-arbitrary-bytes", export, captured)
    for length in range(36):
        for export in EXPORTS:
            add("input-shape-"+str(length)+"-"+str(EXPORTS.index(export)),
                "resident-input-shape", export, CANONICAL[:length])
    for export in (UUID, GUID):
        for length in (0, 1, 7, 8, 15, 16, 17, 31, 32, 64):
            output = bytes((i*73+165) % 256 for i in range(length))
            for bad in (False, True):
                captured = CANONICAL[:35]+b"g" if bad else CANONICAL
                add("output-shape-"+str(EXPORTS.index(export))+"-"+str(length)+"-"+str(int(bad)),
                    "resident-output-shape", export, captured, output)
        for index, output in enumerate((bytes(16), b"\xff"*16, bytes(range(16)), POISON+b"\x00\xff"*8)):
            for offset in (0, 8, 13, 18, 23, 35):
                captured = CANONICAL[:offset]+b"\0"+CANONICAL[offset+1:]
                add("error-output-"+str(EXPORTS.index(export))+"-"+str(index)+"-"+str(offset),
                    "error-output-preservation", export, captured, output)
    for suffix in (b"\0", b"\xff", b"\n", b"g", b"ignored\0suffix", bytes(range(256))):
        for export in EXPORTS:
            add("suffix-"+suffix[:8].hex()+"-"+str(EXPORTS.index(export)),
                "ignored-input-suffix", export, CANONICAL+suffix)
    for total in (64, 4096, 4097, 65536):
        suffix = (b"\xff\x00g-\n"*((total-36+4)//5))[:total-36]
        for export in EXPORTS:
            add("resident-long-"+str(total)+"-"+str(EXPORTS.index(export)),
                "resident-long-ignored-suffix", export, CANONICAL+suffix)
    for item in controls():
        add(item["id"]+"-correct", "control-witness-correct", item["export"], *unpack_case(item))
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate case id")
    for row in rows:
        unpack_case(row)
    return rows

def independent_properties():
    """Byte-table, struct-layout and range properties; no native execution."""
    header = _pinned(LOCKED / "include/linux/ctype.h", CTYPE_HEADER_SHA256)
    flags = {name: int(value, 16) for name, value in
             re.findall(r"^#define\s+(_[A-Z]+)\s+(0x[0-9a-fA-F]+)\b", header, re.M)}
    if flags != {"_U":1, "_L":2, "_D":4, "_C":8, "_P":16, "_S":32, "_X":64, "_SP":128}:
        raise ValueError("Original ctype flag definitions changed")
    source = _pinned(LOCKED / "lib/ctype.c", CTYPE_SHA256)
    table = re.search(r"const unsigned char _ctype\[\] = \{(.*?)\};", source, re.S)
    if table is None:
        raise ValueError("Original ctype table is missing")
    terms = [x.strip() for x in _without_comments(table.group(1)).split(",")]
    if len(terms) != 256:
        raise ValueError("Original ctype table length changed")
    values = []
    for term in terms:
        if re.fullmatch(r"(?:0|_[A-Z]+)(?:\|_[A-Z]+)*", term) is None:
            raise ValueError("Unexpected ctype initializer expression")
        value = 0
        for flag in term.split("|"):
            value |= 0 if flag == "0" else flags[flag]
        values.append(value)
    c_hex = {i for i, value in enumerate(values) if value & (flags["_D"] | flags["_X"])}
    ascii_hex = set(b"0123456789abcdefABCDEF")
    if c_hex != ascii_hex:
        raise ValueError("Regex hexadecimal alphabet differs from original ctype table")
    rng = random.Random(0x4755494453545255)
    layout_checks = 0
    for index in range(512):
        raw = bytes(rng.randrange(256) for _ in range(16))
        text = _wire_text(raw)
        # Fixed struct conversion provides an oracle independent of grouped int decoding.
        fields = struct.unpack(">IHH8B", raw)
        swapped = struct.pack("<IHH8B", *fields)
        if struct.pack("<IHH8B", *struct.unpack(">IHH8B", swapped)) != raw:
            raise ValueError("GUID field permutation is not involutive")
        suffix = bytes(rng.randrange(256) for _ in range(index % 17))
        out = POISON+suffix
        for export, wanted in ((UUID, raw), (GUID, swapped)):
            for captured in (text, text.upper()+b"\xff\0ignored"):
                got = model(export, captured, out)
                if got != dict(return_code=0, output_hex=(wanted+suffix).hex(), original_entries=1):
                    raise ValueError("Independent struct layout or ignored-suffix check failed")
                layout_checks += 1
    logical_lengths = 0
    for n in (0, 1, 35, 36, 37, MAX_LENGTH, MAX_LENGTH+1, MASK64):
        if admitted_lengths(VALID, n, 0) != (n in (36, 37, MAX_LENGTH)):
            raise ValueError("Validator logical length boundary failed")
        logical_lengths += 1
        for m in (0, 1, 15, 16, 17, MAX_LENGTH, MAX_LENGTH+1, MASK64):
            wanted = n in (36, 37, MAX_LENGTH) and m in (16, 17, MAX_LENGTH)
            for export in (UUID, GUID):
                if admitted_lengths(export, n, m) != wanted:
                    raise ValueError("Parser logical length boundary failed")
                logical_lengths += 1
    vectors = original_vectors()
    original_initializer_checks = 0
    for item in vectors["valid"]:
        text = bytes.fromhex(item["c_string_hex"])
        for export, key in ((UUID, "expected_uuid_hex"), (GUID, "expected_guid_hex")):
            if model(export, text, POISON)["output_hex"] != item[key]:
                raise ValueError("Original KUnit initializer differs from independent model")
            original_initializer_checks += 1
    short_distinctions = 0
    for item in vectors["invalid"]:
        for export in (UUID, GUID):
            raw = bytes.fromhex(item["c_string_hex"])
            got = model(export, raw, POISON)
            if got["return_code"] != item["raw_root_adapter_return_code"] or got["output_hex"] != POISON.hex():
                raise ValueError("Original invalid row adapter result changed")
            if len(raw) < 36:
                padded = bytes.fromhex(item["admitted_padded_root_hex"])
                if not padded.startswith(raw):
                    raise ValueError("Padding changed the original resident NUL")
                if model(export, padded, POISON) != dict(return_code=EINVAL, output_hex=POISON.hex(), original_entries=1):
                    raise ValueError("Padded original short string must be admitted syntax failure")
                if got["original_entries"] != 0:
                    raise ValueError("Short root must be shape refusal")
                short_distinctions += 1
    return dict(status="PASS", ctype_entries=256, ctype_hex_values=sorted(c_hex),
                struct_layout_case_and_suffix_checks=layout_checks,
                logical_u64_length_boundary_checks=logical_lengths,
                huge_length_checks_use_no_resident_allocation=True,
                original_initializer_checks=original_initializer_checks,
                short_original_shape_vs_syntax_checks=short_distinctions,
                KUnit_tests_executed=False, original_C_calls=0, compiler_calls=0,
                HIA_source_interpreter_calls=0, native_calls=0, library_loads=0)

def summary(rows=None):
    if rows is None:
        rows = cases()
    outcomes = [expected(row) for row in rows]
    for row, outcome in zip(rows, outcomes):
        if outcome["original_entries"] != original_entries(row):
            raise ValueError("Admission observation model disagrees")
        captured, initial = unpack_case(row)
        if row["export"] != VALID and outcome["return_code"] != 0 and outcome["output_hex"] != initial.hex():
            raise ValueError("Failure must preserve complete output")
        if row["export"] != VALID and outcome["return_code"] == 0 and outcome["output_hex"][32:] != initial.hex()[32:]:
            raise ValueError("Success changed output suffix")
    return dict(schema="heptakernel.linux-uuid-guid-case-summary.v1", cases=len(rows),
                by_export=dict(sorted(Counter(row["export"] for row in rows).items())),
                by_family=dict(sorted(Counter(row["family"] for row in rows).items())),
                classifications=dict(sorted(Counter(classification(row) for row in rows).items())),
                model_expected_original_entries=sum(x["original_entries"] for x in outcomes),
                model_expected_admission_refusals=sum(x["original_entries"] == 0 for x in outcomes),
                captured_lengths=sorted({len(unpack_case(row)[0]) for row in rows}),
                output_lengths=sorted({len(unpack_case(row)[1]) for row in rows}),
                case_role="independent model fixtures, not native observations",
                original_C_calls=0, compiler_calls=0, native_calls=0, library_loads=0)
