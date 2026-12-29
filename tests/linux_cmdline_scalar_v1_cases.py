#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded cmdline scalar catalog: regex tokens and Python big integers.

No HIA template or native library is imported. Original KUnit tables are retained
as data; their random generation, range parser and next_arg tests are not run.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import re

ROOT = Path(__file__).resolve().parents[1]
MEMPARSE = "native_linux_memparse_v1"
GET_OPTION = "native_linux_get_option_v1"
EXPORTS = (MEMPARSE, GET_OPTION)
VARIANTS = ("integer-overflow-zero", "consume-bare-suffix", "keep-no-digit-output")
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
HIA_BAD_SHAPE = (1 << 64) - 256
MAX_CAPTURE = 4096
POISON = bytes.fromhex("a51c73e0b49f062dd2883bf1c75a90e6")
VECTORS = ROOT / "tests/fixtures/linux_cmdline_scalar_v1/original-scalar-test-vectors.json"
ORIGINAL_ROOT = ROOT / "tests/linux_reference/cmdline_scalar_v1_locked"
KUNIT_SHA256 = "84f38a99a481f078a93240be12fb3975fca69fca1e8cf22d78dace6a66258ed8"
SIZES_SHA256 = "9aeebd2f071d26f4d74657b8331d75299d530742516864bb7913e0178a876f72"
C_STRING = r'"(?:\\.|[^"\\])*"'
_DIGITS = {8: re.compile(rb"[0-7]*"), 10: re.compile(rb"[0-9]*"),
           16: re.compile(rb"[0-9a-fA-F]*")}
_HEX_PREFIX = re.compile(rb"0[xX][0-9a-fA-F]")
_SUFFIX = {ord(letter): shift for letter, shift in
           (("k", 10), ("m", 20), ("g", 30), ("t", 40), ("p", 50), ("e", 60))}
_SUFFIX.update({letter - 32: shift for letter, shift in tuple(_SUFFIX.items())})

def require(condition, message):
    if not condition:
        raise ValueError(message)

def _identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def _c_text(token):
    value = json.loads(token)
    require(type(value) is str, "C literal must be a string")
    return value.encode("ascii")

def _table(raw, declaration):
    start = raw.index(declaration)
    end = raw.index(b"\n};", start) + len(b"\n};")
    block = raw[start:end]
    return block, dict(byte_offset=start, **_identity(block))

def extract_original_vectors(kunit_raw, sizes_raw):
    """Extract only literal scalar tables; no C or original KUnit code executes."""
    require(hashlib.sha256(kunit_raw).hexdigest() == KUNIT_SHA256, "Fixed KUnit source differs")
    require(hashlib.sha256(sizes_raw).hexdigest() == SIZES_SHA256, "Fixed sizes header differs")
    constants = {}
    for name, expression in re.findall(rb"^#define\s+(SZ_[0-9]+[KMGT]?)\s+([^\r\n]+)", sizes_raw, re.M):
        text = expression.decode().strip()
        match = re.fullmatch(r"_AC\((0x[0-9a-fA-F]+),\s*ULL\)|(0x[0-9a-fA-F]+)", text)
        require(match is not None, "Unexpected fixed SZ literal")
        constants[name.decode()] = int(match.group(1) or match.group(2), 16)
    def number(expression):
        factors = expression.strip().split("*")
        value = 1
        for factor in factors:
            factor = factor.strip()
            if factor == "ULLONG_MAX":
                item = MASK64
            elif factor in constants:
                item = constants[factor]
            else:
                match = re.fullmatch(r"([0-9]+)(?:ULL|LL|UL|U|L)?", factor)
                require(match is not None, "Unsupported original numeric expression: " + factor)
                item = int(match.group(1))
            value *= item
        require(0 <= value <= MASK64, "Original literal outside u64")
        return value
    strings_raw, strings_span = _table(kunit_raw, b"static const char *cmdline_test_strings[] = {")
    values_raw, values_span = _table(kunit_raw, b"static const int cmdline_test_values[] = {")
    mem_raw, mem_span = _table(kunit_raw, b"static const struct cmdline_test_memparse_entry testdata[] = {")
    strings = [_c_text(token) for token in re.findall(C_STRING, strings_raw.decode("ascii"))]
    value_body = values_raw.decode("ascii").split("{", 1)[1].rsplit("}", 1)[0]
    require(re.fullmatch(r"[\s,0-9]+", value_body) is not None, "Unexpected original return-code array")
    returns = [int(token) for token in re.findall(r"[0-9]+", value_body)]
    require(len(strings) == len(returns) == 16, "Original scalar punctuation table changed")
    pattern = re.compile(r"\{\s*(" + C_STRING + r")\s*,\s*(" + C_STRING + r")\s*,\s*([^}]+)\}")
    memparse = []
    for index, match in enumerate(pattern.finditer(mem_raw.decode("ascii"))):
        captured, stop, expression = _c_text(match.group(1)), _c_text(match.group(2)), match.group(3).strip()
        require(b"\0" not in captured and len(stop) <= 1, "Unexpected original scalar string")
        memparse.append(dict(index=index, input_hex=captured.hex(),
                             unrecognized_first_byte=stop[0] if stop else 0,
                             unrecognized_literal_hex=stop.hex(), result=number(expression),
                             original_result_expression=expression))
    require(len(memparse) == 30, "Original memparse literal table changed")
    return dict(
        schema="heptakernel.linux-cmdline-scalar-original-test-vectors.v1",
        repository="gregkh/linux", commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
        originals={"lib/tests/cmdline_kunit.c": _identity(kunit_raw),
                   "include/linux/sizes.h": _identity(sizes_raw)},
        source_regions={"cmdline_test_strings": strings_span,
                        "cmdline_test_values": values_span, "memparse_testdata": mem_span},
        punctuation=[dict(index=i, string_hex=raw.hex(), leading_integer_return=returns[i])
                     for i, raw in enumerate(strings)],
        memparse=memparse,
        interpretation=dict(original_memparse_observes_value_and_next_character=True,
                            original_scalar_punctuation_strings=16,
                            deterministic_numeric_replacements=[0, 1, 7, 63, 127, 255],
                            upstream_random_generator_executed=False,
                            upstream_test_functions_executed=False,
                            excluded_original_suites=["get_options/ranges", "next_arg"])
    )

def original_vectors():
    original = extract_original_vectors((ORIGINAL_ROOT / "lib/tests/cmdline_kunit.c").read_bytes(),
                                        (ORIGINAL_ROOT / "include/linux/sizes.h").read_bytes())
    saved = json.loads(VECTORS.read_bytes())
    require(saved == original, "Retained literal vectors differ from fixed original tables")
    return original

def _integer_prefix(text):
    """Find a maximal digit token with regex, then convert once with Python int."""
    require(type(text) is bytes and b"\0" not in text, "Numeric token receives pre-NUL bytes")
    if _HEX_PREFIX.match(text):
        base, prefix = 16, 2
    elif text.startswith(b"0"):
        base, prefix = 8, 0
    else:
        base, prefix = 10, 0
    match = _DIGITS[base].match(text, prefix)
    require(match is not None, "Digit regex must match the empty prefix")
    digits = match.group()
    value = min(int(digits, base), MASK64) if digits else 0
    return value, match.end(), bool(digits), base

def admitted_lengths(export, input_length, output_length, want_value=0):
    require(export in EXPORTS, "Unknown export")
    require(type(input_length) is int and type(output_length) is int, "Exact view lengths required")
    require(type(want_value) is int and 0 <= want_value <= MASK64, "Exact raw u64 want flag required")
    return (1 <= input_length <= MAX_CAPTURE and output_length == 16
            and (export == MEMPARSE or want_value in (0, 1)))

def model(export, captured, want_value, initial_output):
    require(export in EXPORTS and type(captured) is bytes and type(initial_output) is bytes,
            "Raw byte roots and known export required")
    require(type(want_value) is int and 0 <= want_value <= MASK64, "Exact full raw want flag required")
    require(export != MEMPARSE or want_value == 0, "memparse has no want_value ABI parameter")
    refusal = dict(return_code=HIA_BAD_SHAPE, output_hex=initial_output.hex(), original_entries=0)
    if not admitted_lengths(export, len(captured), len(initial_output), want_value):
        return refusal
    terminator = captured.find(b"\0")
    if terminator < 0:
        return refusal
    text = captured[:terminator]
    output = bytearray(initial_output)
    if export == MEMPARSE:
        value, cursor, found, _ = _integer_prefix(text)
        if found and cursor < len(text) and text[cursor] in _SUFFIX:
            value = min(value << _SUFFIX[text[cursor]], MASK64)
            cursor += 1
        output[:8] = value.to_bytes(8, "little")
        output[8:16] = cursor.to_bytes(8, "little")
        return dict(return_code=0, output_hex=output.hex(), original_entries=1)
    negative = text.startswith(b"-")
    start = int(negative)
    value, consumed, found, _ = _integer_prefix(text[start:])
    cursor = start + consumed
    if negative:
        value = (-value) & MASK64
    if want_value and text:
        output[8:12] = (value & MASK32).to_bytes(4, "little")
    result = 0
    if found:
        delimiter = text[cursor:cursor + 1]
        result = 2 if delimiter == b"," else 3 if delimiter == b"-" else 1
        cursor += int(result == 2)
    output[:8] = cursor.to_bytes(8, "little")
    return dict(return_code=result, output_hex=output.hex(), original_entries=1)

def unpack_case(case):
    ordinary = {"id", "family", "export", "captured_hex", "want_value", "initial_output_hex"}
    extra = {"variant", "wrong_return_code", "wrong_output_hex"}
    require(type(case) is dict and set(case) in (ordinary, ordinary | extra), "Unexpected case fields")
    require(type(case["id"]) is str and type(case["family"]) is str, "Stable case labels required")
    require(case["export"] in EXPORTS, "Unknown case export")
    require(type(case["want_value"]) is int and 0 <= case["want_value"] <= MASK64, "Raw want flag is not u64")
    require(case["export"] != MEMPARSE or case["want_value"] == 0, "memparse cannot pass a want flag")
    roots = []
    for field in ("captured_hex", "initial_output_hex"):
        value = case[field]
        require(type(value) is str, "Canonical hex required")
        raw = bytes.fromhex(value)
        require(raw.hex() == value, "Noncanonical root hex")
        roots.append(raw)
    return tuple(roots)

def expected(case):
    captured, initial = unpack_case(case)
    return model(case["export"], captured, case["want_value"], initial)

def classification(case):
    captured, initial = unpack_case(case)
    if not admitted_lengths(case["export"], len(captured), len(initial), case["want_value"]):
        return "refused-shape-or-flag"
    if b"\0" not in captured:
        return "refused-missing-NUL"
    text = captured.split(b"\0", 1)[0]
    if not text:
        return "admitted-empty"
    token = text[1:] if case["export"] == GET_OPTION and text.startswith(b"-") else text
    _, _, found, _ = _integer_prefix(token)
    return "admitted-number" if found else "admitted-no-digits"

def cases():
    result, seen = [], set()
    def add(family, export, captured, want=0, initial=POISON):
        key = (export, captured, want, initial)
        if key in seen:
            return
        seen.add(key)
        result.append(dict(id="case-%05d" % len(result), family=family, export=export,
                           captured_hex=captured.hex(), want_value=want, initial_output_hex=initial.hex()))
    def all_views(family, captured):
        add(family, MEMPARSE, captured)
        for want in (0, 1):
            add(family, GET_OPTION, captured, want)
    vectors = original_vectors()
    for row in vectors["memparse"]:
        add("upstream/memparse-literal", MEMPARSE, bytes.fromhex(row["input_hex"]) + b"\0")
    for row in vectors["punctuation"]:
        punct = bytes.fromhex(row["string_hex"])
        for want in (0, 1):
            add("upstream/no-integer", GET_OPTION, punct + b"\0", want)
            for number in (0, 1, 7, 63, 127, 255):
                digits = str(number).encode()
                add("upstream/fixed-leading-integer", GET_OPTION, digits + punct + b"\0", want)
                add("upstream/fixed-trailing-integer", GET_OPTION, punct + digits + b"\0", want)
    lexemes = [
        b"", b"0", b"1", b"7", b"8", b"9", b"00", b"09", b"078", b"0x", b"0X",
        b"0x0", b"0Xf", b"0xg", b"0xfE", b"0xE", b"0b10", b"0o10",
        b"+", b"-", b"--", b"++1", b"+1", b"-0", b"-1", b"-0x80", b"-0x",
        b"1,", b"1-", b"1,,", b"1,-", b"1-2", b"-1,", b"-1-", b"1K", b"1kB",
        b" 1", b"\t1", b"\n1", b"1\n", b"1 ", b"\xff1", b"1\xff",
        b".5", b"1.5", b"inf", b"NaN", b"0x1p2", b"0x1e", b"08K",
    ] + [bytes((letter,)) for letter in sorted(_SUFFIX)]
    for text in lexemes:
        all_views("lexical/literal", text + b"\0")
    numbers = sorted({0, 1, MASK64, MASK64 + 1, 1 << 65,
                      *(value for bit in range(65) for value in ((1 << bit) - 1, 1 << bit, (1 << bit) + 1))})
    for value in numbers:
        for radix, text in ((10, str(value).encode()), (8, ("0" + format(value, "o")).encode()),
                            (16, ("0x" + format(value, "x")).encode())):
            add("numeric/power-neighborhood-base%d" % radix, MEMPARSE, text + b"\0")
            add("numeric/power-neighborhood-option-base%d" % radix, GET_OPTION, text + b"\0", 1)
            add("numeric/power-neighborhood-negative-base%d" % radix, GET_OPTION, b"-" + text + b"\0", 1)
    for suffix, shift in sorted(_SUFFIX.items()):
        threshold = MASK64 >> shift
        for value in sorted({0, 1, max(0, threshold - 1), threshold, threshold + 1, MASK64, MASK64 + 1}):
            for text in (str(value).encode(), ("0" + format(value, "o")).encode(),
                         ("0x" + format(value, "x")).encode()):
                add("numeric/suffix-overflow-boundary", MEMPARSE, text + bytes((suffix,)) + b"\0")
    for value in range(256):
        byte = bytes((value,))
        for prefix in (b"", b"0", b"0x", b"1", b"-"):
            text = prefix + byte + b"7\0"
            add("bytes/exhaustive-token-position", MEMPARSE, text)
            add("bytes/exhaustive-token-position", GET_OPTION, text, 1)
    alphabet = (b"0", b"1", b"7", b"8", b"9", b"x", b"X", b"+", b"-", b",", b"K", b"f")
    for first in alphabet:
        for second in alphabet:
            all_views("lexical/two-byte-products", first + second + b"\0")
    for length in (0, 1, 2, 3, 15, 35, 63, 255, 4095, 4096, 4097):
        captured = b"" if length == 0 else b"1" * (length - 1) + b"\0"
        for out_length in (0, 1, 4, 8, 12, 15, 16, 17, 32):
            initial = (POISON * ((out_length + 15) // 16))[:out_length]
            add("shape/resident-length-matrix", MEMPARSE, captured, initial=initial)
            for want in (0, 1):
                add("shape/resident-length-matrix", GET_OPTION, captured, want, initial)
    for length in (1, 2, 35, 255, 4095, 4096):
        all_views("shape/missing-terminator", b"9" * length)
    for text in (b"", b"1", b"-", b"1,", b"0x", b"18446744073709551616", b"0xFF"):
        for flag in (0, 1, 2, 3, 1 << 31, 1 << 32, (1 << 32) | 1, 1 << 63, MASK64):
            add("flag/full-u64-admission", GET_OPTION, text + b"\0", flag)
    for text in (b"", b"-", b"1K", b"-0x80000000,", b"18446744073709551616E"):
        for tail in (b"\xff", b"\0\xfftail", bytes(range(256)), b"x" * 4000):
            if len(text) + 1 + len(tail) <= MAX_CAPTURE:
                all_views("capture/ignored-after-first-NUL", text + b"\0" + tail)
    for text in (b"0" * 4095, b"9" * 4095, b"0x" + b"f" * 4093,
                 b"-" + b"9" * 4094, b"0" * 4094 + b"K", b"0x" + b"0" * 4092 + b"E"):
        all_views("capture/maximum-admitted", text + b"\0")
    rng = random.Random(0x7595C0D113)
    suffixes = (b"", b",", b"-", b"K", b"e", b"G,more", b"\xff", b"\n", b".5", b"x")
    for index in range(256):
        value = rng.getrandbits(1 + rng.randrange(160))
        base = rng.choice((8, 10, 16))
        text = (("0" + format(value, "o")) if base == 8 else
                ("0x" + format(value, "x")) if base == 16 else str(value)).encode()
        text = rng.choice((b"", b"", b"-", b"+", b" ")) + text + rng.choice(suffixes)
        export = EXPORTS[index % 2]
        add("random/fixed-numeric", export, text + b"\0", 0 if export == MEMPARSE else (0 if index % 3 == 0 else 1))
    for index in range(256):
        length = rng.randrange(49)
        raw = bytes(rng.randrange(256) for _ in range(length))
        export = EXPORTS[index % 2]
        add("random/fixed-byte-string", export, raw + b"\0", 0 if export == MEMPARSE else (index // 2) % 2)
    require(len(result) < 10000, "Catalog must stay bounded below ten thousand")
    return result

def controls():
    correct_overflow = MASK64.to_bytes(8, "little") + (20).to_bytes(8, "little")
    wrong_overflow = (0).to_bytes(8, "little") + (20).to_bytes(8, "little")
    wrong_suffix = (0).to_bytes(8, "little") + (1).to_bytes(8, "little")
    wrong_option = (1).to_bytes(8, "little") + POISON[8:]
    rows = [
        dict(id="control-integer-overflow-zero", family="incorrect/saturation", export=MEMPARSE,
             captured_hex=b"18446744073709551616\0".hex(), want_value=0, initial_output_hex=POISON.hex(),
             variant=VARIANTS[0], wrong_return_code=0, wrong_output_hex=wrong_overflow.hex()),
        dict(id="control-consume-bare-suffix", family="incorrect/bare-suffix", export=MEMPARSE,
             captured_hex=b"K\0".hex(), want_value=0, initial_output_hex=POISON.hex(),
             variant=VARIANTS[1], wrong_return_code=0, wrong_output_hex=wrong_suffix.hex()),
        dict(id="control-keep-no-digit-output", family="incorrect/no-digit-value", export=GET_OPTION,
             captured_hex=b"-\0".hex(), want_value=1, initial_output_hex=POISON.hex(),
             variant=VARIANTS[2], wrong_return_code=0, wrong_output_hex=wrong_option.hex()),
    ]
    require(expected(rows[0])["output_hex"] == correct_overflow.hex(), "Overflow witness literal differs")
    for row in rows:
        actual = expected(row)
        require((row["wrong_return_code"], row["wrong_output_hex"]) !=
                (actual["return_code"], actual["output_hex"]), "Incorrect implementation lacks a witness")
    return rows

def literal_checks():
    rows = []
    def check(export, captured, want, result, first_word, value_bits=None):
        actual = model(export, captured, want, POISON)
        output = bytes.fromhex(actual["output_hex"])
        require(actual["return_code"] == result and actual["original_entries"] == 1, "Literal return/admission differs")
        require(int.from_bytes(output[:8], "little") == first_word, "Literal first word differs")
        if export == MEMPARSE:
            require(int.from_bytes(output[8:], "little") == value_bits, "Literal memparse cursor differs")
        elif value_bits is None:
            require(output[8:] == POISON[8:], "Literal must retain optional value and tail")
        else:
            require(int.from_bytes(output[8:12], "little") == value_bits, "Literal option bits differ")
            require(output[12:] == POISON[12:], "Literal option tail changed")
        rows.append(dict(export=export,captured_hex=captured.hex(),want_value=want,
                         return_code=result,first_word=first_word,value_bits=value_bits))
    for row in original_vectors()["memparse"]:
        raw = bytes.fromhex(row["input_hex"]) + b"\0"
        actual = model(MEMPARSE, raw, 0, POISON);output = bytes.fromhex(actual["output_hex"])
        value, cursor = int.from_bytes(output[:8],"little"),int.from_bytes(output[8:],"little")
        require(value == row["result"] and raw[cursor] == row["unrecognized_first_byte"],
                "Original memparse literal result or next character differs")
        rows.append(dict(upstream_memparse_index=row["index"],value=value,cursor=cursor,
                         next_character=raw[cursor]))
    for captured, result, cursor, bits in (
        (b"\0",0,0,None),(b"-\0",0,1,0),(b"--7\0",0,1,0),(b"+7\0",0,0,0),
        (b"1,\0",2,2,1),(b"1-\0",3,1,1),(b"-1,\0",2,3,MASK32),
        (b"08\0",1,1,0),(b"0x\0",1,1,0),(b"0xF,\0",2,4,15),
        (b"2147483648\0",1,10,1<<31),(b"-2147483648\0",1,11,1<<31),
        (b"4294967296\0",1,10,0),(b"-4294967296\0",1,11,0),
        (b"18446744073709551616\0",1,20,MASK32),
        (b"-18446744073709551616\0",1,21,1),
        (b"\xff1\0",0,0,0),(b"-0x\0",1,2,0),
    ):
        check(GET_OPTION,captured,1,result,cursor,bits)
        check(GET_OPTION,captured,0,result,cursor,None)
    for captured,value,cursor in (
        (b"\0",0,0),(b"K\0",0,0),(b"E\0",0,0),(b"+1K\0",0,0),(b"-1\0",0,0),
        (b"0x\0",0,1),(b"08K\0",0,1),(b"0x1e\0",30,4),
        (b"18446744073709551616K\0",MASK64,21),
        (b"16E\0",MASK64,3),(b"15E\0",15<<60,3),
        (b"1K\0ignored",1024,2),
    ):
        check(MEMPARSE,captured,0,0,value,cursor)
    punctuation = original_vectors()["punctuation"]
    for row in punctuation:
        text=bytes.fromhex(row["string_hex"])
        actual=model(GET_OPTION,text+b"\0",1,POISON)
        require(actual["return_code"]==0 and int.from_bytes(bytes.fromhex(actual["output_hex"])[:8],"little")==int(text.startswith(b"-")),
                "Original no-integer punctuation cursor differs")
        for number in (0,1,7,63,127,255):
            lead=str(number).encode()+text
            observed=model(GET_OPTION,lead+b"\0",1,POISON)
            expected_code=row["leading_integer_return"]
            require(observed["return_code"]==expected_code,"Original leading-integer return differs")
            require(int.from_bytes(bytes.fromhex(observed["output_hex"])[:8],"little")==len(str(number))+int(expected_code==2),
                    "Original leading-integer cursor differs")
            tail=text+str(number).encode()
            observed=model(GET_OPTION,tail+b"\0",1,POISON)
            expected_code=1 if text in (b"",b"-") else 0
            expected_cursor=len(tail) if expected_code else int(text.startswith(b"-"))
            require(observed["return_code"]==expected_code and int.from_bytes(bytes.fromhex(observed["output_hex"])[:8],"little")==expected_cursor,
                    "Original trailing-integer literal differs")
    return dict(status="PASS",literal_observations=rows,memparse_upstream_vectors=30,
                punctuation_originals=16,fixed_leading_integer_checks=96,fixed_trailing_integer_checks=96,
                original_KUnit_functions_executed=0,original_random_generator_executed=0)

def independent_properties():
    counts=Counter();seen=set()
    for case in cases():
        captured,initial=unpack_case(case)
        key=(case["export"],captured,case["want_value"],initial)
        require(key not in seen,"Duplicate complete raw catalog tuple");seen.add(key)
        observed=expected(case);output=bytes.fromhex(observed["output_hex"])
        require(len(output)==len(initial),"Output root shape changed")
        require(type(observed["return_code"]) is int and 0<=observed["return_code"]<=MASK64,"Return is not u64")
        counts["cases"]+=1
        if not observed["original_entries"]:
            require(output==initial and observed["return_code"]==HIA_BAD_SHAPE,"Refusal must preserve complete output")
            counts["whole_output_preserving_refusals"]+=1
            continue
        cursor=int.from_bytes(output[8:16] if case["export"]==MEMPARSE else output[:8],"little")
        require(0<=cursor<=captured.index(0),"Cursor passed the first NUL")
        if case["export"]==GET_OPTION:
            require(output[12:]==initial[12:],"Option tail changed")
            if case["want_value"]==0 or captured[0]==0:
                require(output[8:]==initial[8:],"Absent/empty option value changed")
                counts["optional_value_preserved"]+=1
        nul=captured.index(0)
        if nul+4<=MAX_CAPTURE:
            variant=captured[:nul+1]+b"\xff9K"
            require(model(case["export"],variant,case["want_value"],initial)==observed,
                    "Ignored suffix after first NUL changes semantics")
            counts["ignored_suffix_invariance"]+=1
    require(counts["cases"]<10000,"Excessive catalog")
    require(len(controls())==3,"Wrong incorrect-implementation controls")
    return dict(status="PASS",checks=dict(counts),native_calls=0,compiler_calls=0,
                oracle="Python regex maximal digit token plus one arbitrary-precision int conversion and explicit u64 saturation")
