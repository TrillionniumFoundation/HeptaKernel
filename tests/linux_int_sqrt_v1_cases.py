"""Deterministic raw-word corpus; duplicate stimuli and all labels are retained."""
from __future__ import annotations

from linux_int_sqrt_v1_reference import EXPORTS, MASK64

ROOT_BOUNDARIES = tuple(range(256)) + (65535, 65536, 65537, 3037000499, 4294967294, 4294967295)
UPPER_WORDS = (0, 1 << 32, 1 << 63, ((1 << 32) - 1) << 32)
LITERAL_WORDS = (
    ("zero", 0),
    ("one", 1),
    ("two", 2),
    ("three", 3),
    ("four", 4),
    ("eight", 8),
    ("nine", 9),
    ("ten", 10),
    ("fifteen", 15),
    ("sixteen", 16),
    ("seventeen", 17),
    ("twenty_four", 24),
    ("twenty_five", 25),
    ("twenty_six", 26),
    ("byte_max", 255),
    ("byte_square", 256),
    ("byte_square_plus", 257),
    ("word16_max", 65535),
    ("word16_square", 65536),
    ("word16_square_plus", 65537),
    ("root65535_square_minus", 4294836224),
    ("root65535_square", 4294836225),
    ("root65535_square_plus", 4294836226),
    ("word32_max_minus", 4294967294),
    ("word32_max", 4294967295),
    ("word32_next", 4294967296),
    ("word32_next_plus", 4294967297),
    ("root65537_square_minus", 4295098368),
    ("root65537_square", 4295098369),
    ("root65537_square_plus", 4295098370),
    ("bit48_minus", 281474976710655),
    ("bit48", 281474976710656),
    ("bit48_plus", 281474976710657),
    ("bit63_minus", 9223372036854775807),
    ("bit63", 9223372036854775808),
    ("bit63_plus", 9223372036854775809),
    ("root3037000499_square_minus", 9223372030926249000),
    ("root3037000499_square", 9223372030926249001),
    ("root3037000499_square_plus", 9223372030926249002),
    ("root_u32max_square_minus", 18446744065119617024),
    ("root_u32max_square", 18446744065119617025),
    ("root_u32max_square_plus", 18446744065119617026),
    ("word64_max_minus2", 18446744073709551613),
    ("word64_max_minus1", 18446744073709551614),
    ("word64_max", 18446744073709551615),
    ("alternating_a", 12297829382473034410),
    ("alternating_5", 6148914691236517205),
    ("signbit_low32max", 9223372041149743103),
)


def selected_cases():
    rows = []
    for entry in EXPORTS:
        def add(label, value):
            if type(value) is not int or not 0 <= value <= MASK64:
                raise ValueError("corpus raw word")
            rows.append({"label": entry + "/" + label, "entry": entry, "arguments": (value,)})
        for label, value in LITERAL_WORDS:
            add("literal/" + label, value)
        for value in range(4096):
            add("exhaustive-low12/" + str(value), value)
        for bit in range(64):
            for delta in (-1, 0, 1):
                value = (1 << bit) + delta
                if 0 <= value <= MASK64:
                    add("bit/" + str(bit) + "/" + str(delta), value)
        for root in ROOT_BOUNDARIES:
            for delta in (-1, 0, 1):
                value = root * root + delta
                if 0 <= value <= MASK64:
                    add("square/" + str(root) + "/" + str(delta), value)
        state = 0xD1B54A32D192ED03
        for index in range(2048):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            add("raw-lcg/" + str(index), state)
        for low in range(128):
            for index, upper in enumerate(UPPER_WORDS):
                add("upper-alias/" + str(low) + "/" + str(index), upper | low)
    return rows
