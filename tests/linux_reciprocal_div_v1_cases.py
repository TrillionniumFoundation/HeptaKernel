# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer models and fixed inputs for the three reciprocal APIs.

The advanced model uses the highest differing bit of the two initial bounds;
it does not reproduce the C/HIA iterative halving loop. All integer arithmetic
is exact, with the original u64 wrap applied before the advanced division.
"""
from collections import Counter
import random

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
BAD_ARGUMENT = MASK64
SOURCE_SHA256 = "a0e97e0360905b87dc3d7e7d50fe3c4194404724f34ad45abaa29f62ebfb7e4a"
VALUE = "native_linux_reciprocal_value_v1"
DIVIDE = "native_linux_reciprocal_divide_v1"
ADVANCED = "native_linux_reciprocal_value_adv_v1"
EXPORTS = (VALUE, DIVIDE, ADVANCED)
ARITIES = {VALUE: 1, DIVIDE: 2, ADVANCED: 2}


def word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("A complete raw u64 integer is required")
    return value


def basic_fields(raw_divisor):
    divisor = word(raw_divisor) & MASK32
    if not divisor:
        return None
    exponent = (divisor - 1).bit_length()
    multiplier = ((1 << 32) * ((1 << exponent) - divisor)) // divisor + 1
    assert 0 <= multiplier <= MASK32
    return multiplier, min(exponent, 1), max(exponent - 1, 0)


def pack_basic(fields):
    multiplier, first, second = fields
    return multiplier | (first << 32) | (second << 40)


def advanced_details(raw_divisor, raw_precision):
    divisor = word(raw_divisor) & MASK32
    precision = word(raw_precision) & 255
    if not 1 <= divisor <= (1 << 31):
        return None
    exponent = (divisor - 1).bit_length()
    power = 32 + exponent
    if precision > power:
        return None
    low = (1 << power) // divisor
    high = (((1 << power) + (1 << (power - precision))) & MASK64) // divisor
    # For ordered distinct integers, bit_length(low ^ high)-1 is the last
    # right shift that preserves their strict inequality.
    shifts = 0 if low >= high else min(exponent, (low ^ high).bit_length() - 1)
    final = high >> shifts
    return dict(divisor=divisor, precision=precision, exponent=exponent,
                low=low, high=high, accepted_halvings=shifts, multiplier=final,
                fields=(final & MASK32, exponent - shifts, exponent, int(final > MASK32)))


def pack_advanced(fields):
    multiplier, shift, exponent, wide = fields
    return multiplier | (shift << 32) | (exponent << 40) | (wide << 48)


def expected(export, arguments):
    if export not in ARITIES or type(arguments) not in (tuple, list):
        raise ValueError("Unknown export or argument collection")
    if len(arguments) != ARITIES[export]:
        raise ValueError("Wrong scalar arity")
    for value in arguments:
        word(value)
    if export == VALUE:
        fields = basic_fields(arguments[0])
        return BAD_ARGUMENT if fields is None else pack_basic(fields)
    if export == ADVANCED:
        details = advanced_details(*arguments)
        return BAD_ARGUMENT if details is None else pack_advanced(details["fields"])
    dividend, descriptor = arguments
    dividend &= MASK32
    multiplier = descriptor & MASK32
    first = (descriptor >> 32) & 255
    second = (descriptor >> 40) & 255
    if descriptor >> 48 or first >= 32 or second >= 32:
        return BAD_ARGUMENT
    top = (dividend * multiplier) >> 32
    # Bounds top<=dividend and result<=dividend make both u32 operations exact.
    assert 0 <= top <= dividend
    return (top + ((dividend - top) >> first)) >> second


def controls():
    descriptor = pack_basic((1431655766, 1, 1))
    return [
        dict(id="control/basic-drop-increment", family="incorrect-witness",
             export=VALUE, arguments=[3], variant="basic-drop-increment",
             wrong_result=pack_basic((1431655765, 1, 1))),
        dict(id="control/divide-drop-correction", family="incorrect-witness",
             export=DIVIDE, arguments=[3, descriptor], variant="divide-drop-correction",
             wrong_result=0),
        dict(id="control/advanced-strict-stop", family="incorrect-witness",
             export=ADVANCED, arguments=[3, 32], variant="advanced-strict-stop",
             wrong_result=pack_advanced((1431655765, 0, 2, 0))),
    ]


def literal_checks():
    samples = [
        (VALUE, [0], BAD_ARGUMENT),
        (VALUE, [1 << 32], BAD_ARGUMENT),
        (VALUE, [1], pack_basic((1, 0, 0))),
        (VALUE, [2], pack_basic((1, 1, 0))),
        (VALUE, [3], pack_basic((1431655766, 1, 1))),
        (VALUE, [5], pack_basic((2576980378, 1, 2))),
        (VALUE, [7], pack_basic((613566757, 1, 2))),
        (VALUE, [1 << 31], pack_basic((1, 1, 30))),
        (VALUE, [MASK32], pack_basic((2, 1, 31))),
        (ADVANCED, [1, 32], pack_advanced((1, 0, 0, 1))),
        (ADVANCED, [1, 0], pack_advanced((0, 0, 0, 1))),
        (ADVANCED, [1, 33], BAD_ARGUMENT),
        (ADVANCED, [3, 32], pack_advanced((2863311531, 1, 2, 0))),
        (ADVANCED, [3, 34], pack_advanced((1431655765, 2, 2, 1))),
        (ADVANCED, [3, 1], pack_advanced((2147483648, 0, 2, 0))),
        (ADVANCED, [14, 32], pack_advanced((613566757, 4, 4, 1))),
        (ADVANCED, [1 << 31, 0], pack_advanced((0, 31, 31, 0))),
        (ADVANCED, [1 << 31, 63], pack_advanced((0, 31, 31, 1))),
        (ADVANCED, [1 << 31, 64], BAD_ARGUMENT),
        (ADVANCED, [(1 << 31) + 1, 32], BAD_ARGUMENT),
        (ADVANCED, [1 << 31, 256], pack_advanced((0, 31, 31, 0))),
        (DIVIDE, [3, pack_basic((1431655766, 1, 1))], 1),
        (DIVIDE, [(1 << 32) + 3, pack_basic((1431655766, 1, 1))], 1),
        (DIVIDE, [MASK32, 0], MASK32),
        (DIVIDE, [MASK32, pack_basic((0, 31, 0))], 1),
        (DIVIDE, [MASK32, pack_basic((MASK32, 31, 31))], 1),
        (DIVIDE, [0, 1 << 48], BAD_ARGUMENT),
        (DIVIDE, [3, pack_basic((1, 32, 0))], BAD_ARGUMENT),
        (DIVIDE, [3, pack_basic((1, 0, 32))], BAD_ARGUMENT),
    ]
    for export, arguments, value in samples:
        assert expected(export, arguments) == value, (export, arguments, value)
    # These valid full-domain descriptors do not carry an unrestricted quotient guarantee.
    extension = advanced_details(3, 34)
    assert (3 * extension["multiplier"]) // (1 << (32 + extension["fields"][1])) == 0
    narrow = advanced_details(3, 1)
    assert (2 * narrow["multiplier"]) // (1 << (32 + narrow["fields"][1])) == 1
    wrap = advanced_details(1 << 31, 0)
    assert wrap["high"] == 0 and wrap["accepted_halvings"] == 0
    # A wrong power-of-two descriptor can still give every quotient correctly:
    # exact descriptor identity must also be compared.
    assert pack_basic((0, 1, 0)) != expected(VALUE, [2])
    for dividend in (0, 1, 2, 3, MASK32):
        assert expected(DIVIDE, [dividend, pack_basic((0, 1, 0))]) == dividend // 2
    for control in controls():
        assert expected(control["export"], control["arguments"]) != control["wrong_result"]
    return dict(exact_packed_or_scalar_literals=len(samples), incorrect_witnesses=3,
                advanced_u64_wrap_preserved=True, extended_precision_not_overclaimed=True,
                descriptor_identity_checked_separately_from_quotient=True)


def cases():
    rows = []
    seen = set()
    counts = Counter()

    def add(export, arguments, family, label=None):
        values = tuple(word(value) for value in arguments)
        key = (export, values)
        if key in seen:
            return
        seen.add(key)
        index = counts[family]
        counts[family] += 1
        rows.append(dict(id=label or family + "/" + str(index), family=family,
                         export=export, arguments=list(values)))

    for control in controls():
        add(control["export"], control["arguments"], control["family"], control["id"])
    boundaries = {0, 1, MASK32}
    for bit in range(33):
        for delta in (-2, -1, 0, 1, 2):
            value = (1 << bit) + delta
            if 0 <= value <= MASK32:
                boundaries.add(value)
    for divisor in range(513):
        add(VALUE, [divisor], "basic-small-exhaustive")
    for divisor in sorted(boundaries):
        add(VALUE, [divisor], "basic-power-boundaries")
    random_source = random.Random(0xB6DE20261228)
    for _ in range(384):
        add(VALUE, [random_source.getrandbits(64)], "basic-random-full-raw")
    for bit in range(32, 64):
        for low in (0, 1, 3, MASK32):
            add(VALUE, [(1 << bit) | low], "basic-every-high-input-bit")

    divisors = set(range(129)) | boundaries
    for divisor in sorted(divisors):
        power = 32 + ((divisor - 1).bit_length() if divisor else 32)
        for precision in (0, 1, 8, 16, 31, 32, power, power + 1, 255):
            add(ADVANCED, [divisor, precision], "advanced-domain-boundaries")
    for divisor in (0, 1, 3, (1 << 30) + 1, 1 << 31, (1 << 31) + 1, MASK32):
        for precision in range(256):
            add(ADVANCED, [divisor, precision], "advanced-every-precision-byte")
    for _ in range(256):
        divisor = random_source.randrange(1, (1 << 31) + 1)
        power = 32 + (divisor - 1).bit_length()
        precision = random_source.randrange(power + 1)
        add(ADVANCED, [divisor | (random_source.getrandbits(32) << 32),
                       precision | (random_source.getrandbits(56) << 8)],
            "advanced-random-defined")
    for _ in range(128):
        add(ADVANCED, [random_source.getrandbits(64), random_source.getrandbits(64)],
            "advanced-random-full-raw")
    for bit in range(32, 64):
        add(ADVANCED, [(1 << bit) | 3, 32], "advanced-every-high-divisor-bit")
    for bit in range(8, 64):
        for low in (0, 32, 34, 35):
            add(ADVANCED, [3, (1 << bit) | low], "advanced-every-high-precision-bit")

    multipliers = (0, 1, 2, 1 << 31, 1431655766, MASK32)
    dividends = (0, 1, 3, 1 << 31, MASK32)
    for multiplier in multipliers:
        for first in (0, 1, 15, 31):
            for second in (0, 1, 15, 31):
                for dividend in dividends:
                    add(DIVIDE, [dividend, pack_basic((multiplier, first, second))],
                        "divide-arbitrary-fields")
    for shift in range(32):
        for multiplier in (0, 1431655766, MASK32):
            for first, second in ((shift, 0), (0, shift)):
                add(DIVIDE, [MASK32, pack_basic((multiplier, first, second))],
                    "divide-every-valid-shift")
    for divisor in sorted(set(range(1, 129)) | (boundaries - {0})):
        descriptor = expected(VALUE, [divisor])
        for dividend in (0, 1, divisor - 1, divisor, min(MASK32, divisor + 1), MASK32):
            add(DIVIDE, [dividend, descriptor], "divide-generated-descriptor-boundaries")
    for _ in range(512):
        descriptor = pack_basic((random_source.getrandbits(32),
                                 random_source.randrange(32), random_source.randrange(32)))
        add(DIVIDE, [random_source.getrandbits(64), descriptor], "divide-random-defined")
    for shift in (32, 33, 63, 64, 127, 128, 254, 255):
        for first, second in ((shift, 0), (0, shift), (shift, shift)):
            add(DIVIDE, [MASK32, pack_basic((MASK32, first, second))], "divide-shift-refusals")
    for bit in range(48, 64):
        for descriptor in (0, expected(VALUE, [3]), (1 << 48) - 1):
            add(DIVIDE, [3, descriptor | (1 << bit)], "divide-every-reserved-bit")
    for bit in range(32, 64):
        for low in (0, 3, MASK32):
            add(DIVIDE, [(1 << bit) | low, expected(VALUE, [3])], "divide-every-high-dividend-bit")
    for export, arguments in (
        (VALUE, [MASK64]), (ADVANCED, [MASK64, MASK64]),
        (DIVIDE, [MASK64, MASK64]), (ADVANCED, [1 << 32, 32]),
        (ADVANCED, [1, MASK64]), (DIVIDE, [MASK64, 0])):
        add(export, arguments, "full-raw-corners")
    assert len({row["id"] for row in rows}) == len(rows)
    return rows


def pipeline_cases():
    rows = []
    seen = set()

    def add(dividend, divisor, family):
        word(dividend)
        word(divisor)
        assert divisor & MASK32
        pair = (dividend, divisor)
        if pair not in seen:
            seen.add(pair)
            rows.append(dict(id="pipeline/" + str(len(rows)), family=family,
                             raw_dividend=dividend, raw_divisor=divisor))

    for divisor in (1, 2, 3, 5, 7, 31, 32, 33, 65535, 65536, 1 << 31, MASK32):
        for dividend in (0, divisor - 1, divisor, MASK32):
            add(dividend, divisor, "actual-builder-to-divide-boundaries")
    random_source = random.Random(0xB6DE6400)
    for _ in range(20):
        divisor = random_source.getrandbits(64)
        if not divisor & MASK32:
            divisor |= 1
        add(random_source.getrandbits(64), divisor, "actual-builder-to-divide-full-raw")
    return rows


def independent_properties(rows=None):
    rows = cases() if rows is None else rows
    basic_quotients = advanced_quotients = advanced_bounds = 0
    for row in rows:
        result = expected(row["export"], row["arguments"])
        if result == BAD_ARGUMENT:
            continue
        if row["export"] == VALUE:
            divisor = row["arguments"][0] & MASK32
            for dividend in set((0, 1, divisor - 1, divisor, MASK32)):
                assert expected(DIVIDE, [dividend, result]) == dividend // divisor
                basic_quotients += 1
        if row["export"] == ADVANCED:
            details = advanced_details(*row["arguments"])
            precision = details["precision"]
            if 1 <= precision <= 32:
                multiplier = details["multiplier"]
                exponent = 32 + details["fields"][1]
                divisor = details["divisor"]
                assert 0 <= multiplier < (1 << 33)
                assert multiplier == details["fields"][0] + (details["fields"][3] << 32)
                power = 1 << exponent
                assert power < multiplier * divisor <= power + (1 << (exponent - precision))
                advanced_bounds += 1
                maximum = (1 << precision) - 1
                for dividend in set((0, min(1, maximum), maximum,
                                     min(divisor - 1, maximum), min(divisor, maximum))):
                    assert (dividend * multiplier) // power == dividend // divisor
                    advanced_quotients += 1
    for row in pipeline_cases():
        descriptor = expected(VALUE, [row["raw_divisor"]])
        assert expected(DIVIDE, [row["raw_dividend"], descriptor]) == (
            (row["raw_dividend"] & MASK32) // (row["raw_divisor"] & MASK32))
    return dict(basic_exact_quotient_checks=basic_quotients,
                advanced_useful_precision_bounds=advanced_bounds,
                advanced_useful_precision_quotient_checks=advanced_quotients,
                pipeline_model_checks=len(pipeline_cases()),
                advanced_oracle="closed form from highest differing bit")
