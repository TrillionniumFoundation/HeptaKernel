# SPDX-License-Identifier: LGPL-2.0-or-later
"""Independent civil-calendar model and future time64_to_tm observations.

This catalog does not execute HIA or C.  A future native driver must record
actual, separately retained owners on both sides.  C padding equality is an
observation required of the selected compiled reference, not a universal C
language guarantee.
"""
from __future__ import annotations

import copy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
BAD = (1 << 64) - 22
MAX_VIEW = (1 << 63) - 1
EXPORTS = {"to_tm": "native_linux_time64_to_tm_v1"}
SCALAR_FIELDS = ("raw_seconds", "raw_offset")
FIELDS = (
    ("tm_sec", 0, 4), ("tm_min", 4, 4), ("tm_hour", 8, 4),
    ("tm_mday", 12, 4), ("tm_mon", 16, 4), ("tm_year", 24, 8),
    ("tm_wday", 32, 4), ("tm_yday", 36, 4),
)


def u64(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("Expected one exact unsigned 64-bit word")
    return value


def signed64(value):
    value = u64(value)
    return value if value < (1 << 63) else value - (1 << 64)


def signed32(value):
    value = u64(value) & U32
    return value if value < (1 << 31) else value - (1 << 32)


def admission(length):
    length = u64(length)
    return 40 <= length <= MAX_VIEW


def civil_days(year, month, day):
    """Days since 1970-01-01, using independent Gregorian 400-year eras."""
    year -= int(month <= 2)
    era, yoe = divmod(year, 400)
    shifted_month = month + (-3 if month > 2 else 9)
    doy = (153 * shifted_month + 2) // 5 + day - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def calendar_fields(seconds, offset):
    """Unbounded integer model, deliberately distinct from Linux's affine maps."""
    if type(seconds) is not int or type(offset) is not int:
        raise ValueError("Calendar model requires exact integers")
    days, remainder = divmod(seconds + offset, 86400)
    era, day_of_era = divmod(days + 719468, 146097)
    year_of_era = (
        day_of_era - day_of_era // 1460
        + day_of_era // 36524 - day_of_era // 146096
    ) // 365
    year = year_of_era + era * 400
    march_day = day_of_era - (
        year_of_era * 365 + year_of_era // 4 - year_of_era // 100
    )
    shifted_month = (5 * march_day + 2) // 153
    day = march_day - (153 * shifted_month + 2) // 5 + 1
    month = shifted_month + (3 if shifted_month < 10 else -9)
    year += int(month <= 2)
    hour, remainder = divmod(remainder, 3600)
    minute, second = divmod(remainder, 60)
    return {
        "tm_sec": second, "tm_min": minute, "tm_hour": hour,
        "tm_mday": day, "tm_mon": month - 1, "tm_year": year - 1900,
        "tm_wday": (days + 4) % 7,
        "tm_yday": days - civil_days(year, 1, 1),
    }


def case(label, seconds=0, offset=0, *, length=40, view_offset=0, tail=11,
         roots_hex=None, caller_updates=None, step=None):
    if type(label) is not str or not label:
        raise ValueError("Case label is required")
    if type(seconds) is not int or type(offset) is not int:
        raise ValueError("Case scalar must be an exact integer")
    if not -(1 << 63) <= seconds <= MASK or not -(1 << 63) <= offset <= MASK:
        raise ValueError("Case scalar outside one raw word")
    if not admission(length) and not (type(length) is int and 0 <= length < 40):
        raise ValueError("Use raw_pointer_cases for nonphysical extent metadata")
    if not (type(view_offset) is int and 0 <= view_offset <= 64 and
            type(tail) is int and 0 <= tail <= 64 and length <= 4096):
        raise ValueError("Catalog allocation budget, not an ABI limit")
    if roots_hex is None:
        roots_hex = [
            bytes((i * 37 + 0xA5) & 255
                  for i in range(view_offset + length + tail)).hex()
        ]
    row = {
        "id": label, "label": label, "operation": "to_tm",
        "entry": EXPORTS["to_tm"], "roots_hex": list(roots_hex),
        "views": [{"root": 0, "offset": view_offset, "length": length}],
        "raw_seconds": seconds & MASK, "raw_offset": offset & MASK,
    }
    if caller_updates is not None:
        row["caller_updates"] = copy.deepcopy(caller_updates)
    if step is not None:
        row["retained_group"] = "timeconv-one-owner-history"
        row["retained_step"] = step
    return row


def updated_roots(roots, updates):
    if type(roots) is not list or len(roots) != 1:
        raise ValueError("Exactly one complete output owner is required")
    result = [bytearray.fromhex(roots[0])]
    for update in updates:
        if set(update) != {"root", "offset", "bytes_hex"} or update["root"] != 0:
            raise ValueError("Invalid caller update")
        offset = update["offset"]
        data = bytes.fromhex(update["bytes_hex"])
        if type(offset) is not int or offset < 0 or offset + len(data) > len(result[0]):
            raise ValueError("Caller update is outside retained owner")
        result[0][offset:offset + len(data)] = data
    return [bytes(result[0]).hex()]


def _store(roots, view_offset, fields):
    result = [bytearray.fromhex(roots[0])]
    for name, offset, size in FIELDS:
        value = fields[name] & ((1 << (8 * size)) - 1)
        result[0][view_offset + offset:view_offset + offset + size] = value.to_bytes(size, "little")
    return [bytes(result[0]).hex()]


def model(row):
    if row["entry"] != EXPORTS["to_tm"] or row["operation"] != "to_tm":
        raise ValueError("Unknown timeconv operation")
    seconds = signed64(row["raw_seconds"])
    offset = signed32(row["raw_offset"])
    if row.get("null_pointer") is True:
        lengths = row["lengths"]
        if len(lengths) != 1 or admission(lengths[0]) or row.get("no_access") is not True:
            raise ValueError("Raw NULL cases must reject before every memory access")
        return {
            "return_u64": BAD, "roots_after_hex": None, "calendar_fields": None,
            "admitted": False, "original_c_admitted": False,
            "original_c_return": None, "original_c_return_type": "void",
            "original_c_scalar_args": None, "original_c_roots_after_hex": None,
        }
    if len(row["roots_hex"]) != 1 or len(row["views"]) != 1:
        raise ValueError("Exactly one actual owner and one captured view are required")
    view = row["views"][0]
    owner = bytes.fromhex(row["roots_hex"][0])
    if (set(view) != {"root", "offset", "length"} or type(view["root"]) is not int or
            view["root"] != 0 or type(view["offset"]) is not int or
            type(view["length"]) is not int or view["offset"] < 0 or
            view["length"] < 0 or view["offset"] + view["length"] > len(owner)):
        raise ValueError("Captured view is outside the actual owner")
    accepted = admission(view["length"])
    fields = calendar_fields(seconds, offset) if accepted else None
    after = _store(row["roots_hex"], view["offset"], fields) if accepted else list(row["roots_hex"])
    return {
        "return_u64": 0 if accepted else BAD, "roots_after_hex": after,
        "calendar_fields": fields, "admitted": accepted,
        "original_c_admitted": accepted, "original_c_return": None,
        "original_c_return_type": "void",
        "original_c_scalar_args": [seconds, offset] if accepted else None,
        "original_c_roots_after_hex": list(after),
    }


def cases():
    seconds_edges = (
        -(1 << 63), -(1 << 63) + 1, -(1 << 63) + 86400,
        -(1 << 48), -(1 << 40), -(1 << 32) - 1, -(1 << 32),
        -2208988801, -2208988800, -2147483649, -2147483648,
        -25 * 86400, -18 * 86400, -11 * 86400, -8 * 86400,
        -7 * 86400, -4 * 86400, -86401, -86400, -86399, -3601,
        -60, -1, 0, 1, 59, 60, 86399, 86400, 86401, 951782400,
        2147483647, 2147483648, (1 << 32) - 1, 1 << 32,
        1 << 40, 1 << 48, (1 << 63) - 86401,
        (1 << 63) - 2, (1 << 63) - 1,
    )
    offsets = (
        -(1 << 31), -86401, -86400, -86399, -3600, -60, -1,
        0, 1, 59, 60, 3600, 86399, 86400, 86401, (1 << 31) - 1,
        (1 << 32) | 1, 0xFFFFFFFF00000000, 0xFFFFFFFF00000001,
        0x80000000FFFFFFFF, MASK,
    )
    for i, seconds in enumerate(seconds_edges):
        for j, offset in enumerate(offsets):
            yield case("raw-edges-%02d-%02d" % (i, j), seconds, offset,
                       length=40 + (i % 3) * 4, view_offset=(i + j) % 8)
    for year in range(1600, 2000):
        leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        month_lengths = (31, 28 + leap, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
        for month, last_day in enumerate(month_lengths, 1):
            for day in (1, last_day):
                yield case("cycle400-%04d-%02d-%02d" % (year, month, day),
                           civil_days(year, month, day) * 86400,
                           length=48, view_offset=(year + month + day) % 8)
    years = (
        -400, -100, -1, 0, 1, 4, 99, 100, 101, 399, 400, 401,
        1582, 1600, 1700, 1800, 1900, 1969, 1970, 1999, 2000,
        2001, 2100, 2400, (1 << 31) + 1900, 1899 - (1 << 31),
    )
    for index, year in enumerate(years):
        for month, day in ((1, 1), (2, 28), (3, 1), (12, 31)):
            yield case("calendar-boundary-%02d-%02d-%02d" % (index, month, day),
                       civil_days(year, month, day) * 86400,
                       view_offset=index % 8)
        if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0):
            yield case("calendar-leap-%02d" % index,
                       civil_days(year, 2, 29) * 86400, view_offset=index % 8)
    for i, low in enumerate((0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)):
        for j, high in enumerate((1, 0x80000000, 0xFFFFFFFF)):
            yield case("offset-high32-%d-%d" % (i, j), -86401, (high << 32) | low,
                       view_offset=(i + j) % 8)
    for length in range(49):
        yield case("capture-length-%02d" % length, -(1 << 63), -(1 << 31),
                   length=length, view_offset=length % 8)
    state = 0x8F36A2B9C4D571E0
    for i in range(256):
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        seconds = state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        yield case("raw-pair-%03d" % i, seconds, state, view_offset=i % 8)


def protected_cases():
    for i, seconds in enumerate((-(1 << 63), -11 * 86400, -86400, -1, 0, 1, (1 << 63) - 1)):
        for length in (0, 1, 39, 40, 48):
            row = case("guard-%d-%02d" % (i, length), seconds,
                       (-(1 << 31), 0, (1 << 31) - 1)[i % 3],
                       length=length, tail=0)
            row["protected"] = True
            yield row


def raw_pointer_cases():
    for i, length in enumerate((0, 1, 7, 39, 1 << 63, (1 << 63) + 1, MASK - 1, MASK)):
        for j, (seconds, offset) in enumerate((
                (0, 0), (1 << 63, 0x80000000), ((1 << 63) - 1, MASK))):
            yield {
                "id": "raw-null-%d-%d" % (i, j), "label": "raw-null-%d-%d" % (i, j),
                "operation": "to_tm", "entry": EXPORTS["to_tm"],
                "raw_seconds": seconds, "raw_offset": offset,
                "lengths": [length], "null_pointer": True, "no_access": True,
            }


def raw_result(row):
    return model(row)["return_u64"]


def persistent_cases():
    choices = (
        (0, 0, 48), (-1, 0, 48), (-(1 << 63), (1 << 31) - 1, 48),
        ((1 << 63) - 1, -(1 << 31), 48), (1, 0, 39),
        (civil_days(1900, 3, 1) * 86400, 0, 48),
        (civil_days(2000, 3, 1) * 86400, 0, 48),
        (86400, -1, 48), (0, (1 << 32) | 1, 48), (-1, 0, 0),
        (civil_days(2400, 2, 29) * 86400, 86399, 48),
        (-86401, -1, 48),
    )
    previous = [bytes((i * 19 + 0x53) & 255 for i in range(64)).hex()]
    for step, (seconds, offset, length) in enumerate(choices):
        updates = []
        if step in (2, 6, 10):
            updates = [
                {"root": 0, "offset": 23, "bytes_hex": bytes((0xC0 + step, 3, 0xA7, step)).hex()},
                {"root": 0, "offset": 63, "bytes_hex": bytes((step,)).hex()},
            ]
        before = updated_roots(previous, updates)
        row = case("retained-%02d" % step, seconds, offset,
                   length=length, view_offset=3, tail=0, roots_hex=before,
                   caller_updates=updates, step=step)
        yield row
        # This creates the catalog only.  The native driver must continue each
        # side from its own observed complete owner, never copy this prediction
        # over the C or HIA state before an observation.
        previous = model(row)["roots_after_hex"]


def source_paths():
    return sorted({
        Path(__file__).resolve(),
        ROOT / "src/linux_timeconv_v1.hepta",
        ROOT / "compatibility/native-linux-timeconv-v1-abi.json",
        ROOT / "tools/author_linux_timeconv_v1.py",
        ROOT / "tests/test_linux_timeconv_v1_cases.py",
        ROOT / "tests/linux_timeconv_v1_text.py",
    })


def _control_specs():
    public = EXPORTS["to_tm"]
    yield (
        "offset-unsigned", "timeconv_sign_extend32_v1",
        '  high_mask:u64 = const() {"value":18446744069414584320}',
        '  high_mask:u64 = const() {"value":0}',
        case("wrong-offset-unsigned", 0, -1),
    )
    yield (
        "offset-not-low32", "timeconv_sign_extend32_v1",
        '  low_mask:u64 = const() {"value":4294967295}',
        '  low_mask:u64 = const() {"value":18446744073709551615}',
        case("wrong-offset-not-low32", 0, (1 << 32) | 1),
    )
    yield (
        "year-narrow-u32", public,
        '  _ = call(p_output,at_year,tm_year) {"function":"timeconv_store_le64_v1"}',
        '  year_wrong_mask:u64 = const() {"value":4294967295}\n'
        '  year_wrong_value:u64 = bit.and(tm_year,year_wrong_mask)\n'
        '  _ = call(p_output,at_year,year_wrong_value) {"function":"timeconv_store_le64_v1"}',
        case("wrong-year-narrow-u32", (1 << 63) - 1, 0),
    )
    yield (
        "zero-based-mday", public,
        '  day_one:u64 = const() {"value":1}',
        '  day_one:u64 = const() {"value":0}',
        case("wrong-zero-based-mday", 0, 0),
    )
    yield (
        "weekday-bias", "timeconv_weekday_v1",
        '  thursday:u64 = const() {"value":4}',
        '  thursday:u64 = const() {"value":3}',
        case("wrong-weekday-bias", 0, 0),
    )
    yield (
        "no-1900-base", public,
        '  tm_year_base:u64 = const() {"value":1900}',
        '  tm_year_base:u64 = const() {"value":0}',
        case("wrong-no-1900-base", 0, 0),
    )
    yield (
        "yday-zero", public,
        '  _ = call(p_output,at_yday,p_yday) {"function":"timeconv_store_le32_v1"}',
        '  yday_wrong_zero:u64 = const() {"value":0}\n'
        '  _ = call(p_output,at_yday,yday_wrong_zero) {"function":"timeconv_store_le32_v1"}',
        case("wrong-yday-zero", 86400, 0),
    )
    yield (
        "clears-padding", public,
        '  success:u64 = const() {"value":0}',
        '  padding_wrong_at:usize = const() {"value":20}\n'
        '  padding_wrong_zero:u64 = const() {"value":0}\n'
        '  _ = call(p_output,padding_wrong_at,padding_wrong_zero) {"function":"timeconv_store_le32_v1"}\n'
        '  success:u64 = const() {"value":0}',
        case("wrong-clears-padding", 0, 0),
    )
    yield (
        "rejects-exact40", public,
        '  minimum:usize = const() {"value":40}',
        '  minimum:usize = const() {"value":41}',
        case("wrong-rejects-exact40", 0, 0, length=40),
    )
    yield (
        "status-plus-u32", public,
        '  success:u64 = const() {"value":0}',
        '  success:u64 = const() {"value":4294967296}',
        case("wrong-status-plus-u32", 0, 0),
    )
    yield (
        "strict-january-boundary", public,
        '  january_boundary:u64 = const() {"value":306}',
        '  january_boundary:u64 = const() {"value":307}',
        case("wrong-strict-january-boundary", 0, 0),
    )


def _mutate_function(source, name, old, new):
    start = source.index("fn " + name + "(")
    end = source.index("\nend\n", start) + len("\nend\n")
    body = source[start:end]
    if body.count(old) != 1 or old == new:
        raise ValueError("Returning control anchor is not exact and unique")
    return source[:start] + body.replace(old, new, 1) + source[end:]


def variants(source):
    for name, function, old, new, witness in _control_specs():
        yield name, _mutate_function(source, function, old, new), witness


def incorrect_outcome(name, witness):
    """Exact selected HIA witness only; all original-C expectations stay correct."""
    specs = {row[0]: row for row in _control_specs()}
    if name not in specs or witness != specs[name][4]:
        raise ValueError("Incorrect outcome is defined only for the exact retained witness")
    result = copy.deepcopy(model(witness))
    fields = copy.deepcopy(result["calendar_fields"])
    if name == "offset-unsigned":
        fields = calendar_fields(signed64(witness["raw_seconds"]), witness["raw_offset"] & U32)
    elif name == "offset-not-low32":
        selected = witness["raw_offset"]
        selected = selected | 0xFFFFFFFF00000000 if selected >= (1 << 31) else selected
        fields = calendar_fields(signed64(witness["raw_seconds"]), signed64(selected))
    elif name == "year-narrow-u32":
        fields["tm_year"] &= U32
    elif name == "zero-based-mday":
        fields["tm_mday"] -= 1
    elif name == "weekday-bias":
        fields["tm_wday"] = (fields["tm_wday"] + 6) % 7
    elif name == "no-1900-base":
        fields["tm_year"] += 1900
    elif name == "yday-zero":
        fields["tm_yday"] = 0
    elif name == "rejects-exact40":
        result.update(return_u64=BAD, admitted=False, calendar_fields=None,
                      roots_after_hex=list(witness["roots_hex"]))
        return result
    elif name == "status-plus-u32":
        result["return_u64"] = 1 << 32
    elif name == "strict-january-boundary":
        fields.update(tm_year=69, tm_mon=12, tm_yday=365)
    elif name != "clears-padding":
        raise ValueError("Unhandled incorrect implementation")
    result["calendar_fields"] = fields
    result["roots_after_hex"] = _store(witness["roots_hex"], witness["views"][0]["offset"], fields)
    if name == "clears-padding":
        roots = [bytearray.fromhex(result["roots_after_hex"][0])]
        start = witness["views"][0]["offset"] + 20
        roots[0][start:start + 4] = bytes(4)
        result["roots_after_hex"] = [bytes(roots[0]).hex()]
    return result
