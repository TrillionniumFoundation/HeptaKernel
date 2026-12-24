"""Deterministic full raw-word pairs; all labels and duplicate stimuli remain."""
from __future__ import annotations

from linux_reciprocal_scale_v1_reference import EXPORTS, MASK32, MASK64

BOUNDARIES = (0, 1, 2, 3, 255, 256, 257, 65535, 65536, 65537,
              2147483646, 2147483647, 2147483648, 2147483649, 4294967294, 4294967295)
ENDPOINTS = (2, 3, 7, 10, 255, 256, 65535, 65536, 65537,
             2147483647, 2147483648, 2147483649, 4294967294, 4294967295)
ALIAS_LOW = (0, 1, 2, 65535, 65536, 2147483648, 4294967294, 4294967295)
UPPER_WORDS = (0, 1 << 32, 1 << 63, MASK32 << 32)


def threshold_cases():
    rows = []
    for endpoint in ENDPOINTS:
        levels = sorted({0, 1, (endpoint - 1) // 2, endpoint // 2, endpoint - 2, endpoint - 1})
        for level in levels:
            if not 0 <= level < endpoint:
                continue
            boundary = (level * (1 << 32) + endpoint - 1) // endpoint
            for delta in (-1, 0, 1):
                value = boundary + delta
                if 0 <= value <= MASK32:
                    rows.append((endpoint, level, boundary, delta, value))
    return rows


def selected_cases():
    rows = []
    entry = EXPORTS[0]
    def add(label, left, right):
        if any(type(value) is not int or not 0 <= value <= MASK64 for value in (left, right)):
            raise ValueError("corpus raw word")
        rows.append({"label": entry + "/" + label, "entry": entry, "arguments": (left, right)})
    for left in BOUNDARIES:
        for right in BOUNDARIES:
            add("boundary/" + str(left) + "/" + str(right), left, right)
    for left in range(64):
        for right in range(64):
            add("high6-cartesian/" + str(left) + "/" + str(right), left << 26, right << 26)
    for bit in range(32):
        for delta in (-1, 0, 1):
            left = (1 << bit) + delta
            if 0 <= left <= MASK32:
                for right in (0, 1, 2, 2147483649, MASK32):
                    add("power/" + str(bit) + "/" + str(delta) + "/" + str(right), left, right)
    for endpoint, level, boundary, delta, value in threshold_cases():
        add("threshold/" + str(endpoint) + "/" + str(level) + "/" + str(delta), value, endpoint)
    left_state, right_state = 0xD1B54A32D192ED03, 0x94D049BB133111EB
    for index in range(2048):
        left_state = (left_state * 6364136223846793005 + 1442695040888963407) & MASK64
        right_state = (right_state * 2862933555777941757 + 3037000493) & MASK64
        left = (left_state & (MASK64 - 1)) | ((index >> 1) & 1)
        right = (right_state & (MASK64 - 1)) | (index & 1)
        add("raw-pairs/" + str(index), left, right)
    for left in ALIAS_LOW:
        for right in ALIAS_LOW:
            for left_index, left_upper in enumerate(UPPER_WORDS):
                for right_index, right_upper in enumerate(UPPER_WORDS):
                    add("paired-alias/" + str(left) + "/" + str(right) + "/" +
                        str(left_index) + "/" + str(right_index), left_upper | left, right_upper | right)
    return rows
