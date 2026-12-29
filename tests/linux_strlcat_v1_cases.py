# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-buffer expectations for checked Linux strlcat."""
import random
MASK = (1 << 64) - 1
INVALID = (-256) & MASK

def model(source, destination, count):
    start = destination.find(b'\0', 0, min(count, len(destination)))
    length = source.find(b'\0')
    if count == 0 or count > len(destination) or start < 0 or length < 0:
        return INVALID, destination
    copied = min(length, count - start - 1)
    return start + length, destination[:start] + source[:copied] + b'\0' + destination[start + copied + 1:]

def cases():
    for source_length in range(13):
        source = bytes(65 + i % 26 for i in range(source_length)) + b'\0UNREAD'
        for destination_length in range(9):
            for spare in (0, 1, 2, 5, 13):
                destination = b'd' * destination_length + b'\0' + b'Z' * spare
                for count in sorted({0, destination_length, destination_length + 1, len(destination), len(destination) + 1}):
                    yield source, destination, count
    for byte in range(1, 256):
        for count in (1, 2, 3, 5):
            yield bytes([byte]) * 3 + b'\0', b'\0zzzz', count
    for source, destination in ((b'', b'\0'), (b'a', b'\0xx'), (b'a\0', b''),
                                (b'a\0', b'xxx'), (b'a', b'xxx'), (b'\0', b'\0')):
        for count in (0, 1, len(destination), len(destination) + 1, 1 << 32, 1 << 63, MASK):
            yield source, destination, count
    rng = random.Random(0x5354524c434154)
    for _ in range(512):
        source = bytes(rng.randrange(1, 256) for _ in range(rng.randrange(80))) + b'\0'
        destination = bytes(rng.randrange(1, 256) for _ in range(rng.randrange(32))) + b'\0' + rng.randbytes(rng.randrange(80))
        yield source, destination, rng.randrange(len(destination) + 3)
    for length in (255, 256, 4095, 4096, 65535):
        source = b'x' * length + b'\0'
        for count in (1, 2, 17, length, length + 1):
            yield source, b'\0' + b'\x91' * length, count

def protected_cases():
    for length in (0, 1, 2, 7, 31, 63, 255, 4095):
        source = b'q' * length + b'\0'
        for destination in (b'\0', b'a\0', b'a\0zzzz', b'x' * length + b'\0'):
            for count in sorted({0, len(destination), max(1, len(destination) - 1), len(destination) + 1}):
                yield source, destination, count
        yield b'x' * length, b'\0zz', 3
        yield source, b'xxxx', 4

def pointer_cases():
    for source_extent, destination_extent, count in (
        (0, 0, 0), (0, 0, 1), (0, 1, 0), (1, 0, 0),
        (MASK, 1, 1), (1, MASK, 1), (1 << 63, 1, 1), (1, 1 << 63, 1),
        (0, 1, 1 << 32), (1, 1, 1 << 63), (1, 1, MASK)):
        yield source_extent, destination_extent, count, INVALID

CONTROLS = (
    ('copied_length_return', 'ret(b8_total)', 'ret(b8_copied)'),
    ('nonzero_terminator', 'b8_nul:u8 = const() {"value":0}', 'b8_nul:u8 = const() {"value":255}'),
    ('one_less_capacity', 'b5_one:u64 = const() {"value":1}', 'b5_one:u64 = const() {"value":2}'),
    ('wrong_destination_position', 'int.add.wrap(b7_start,b7_index)', 'int.add.wrap(b7_index,b7_index)'),
)
CONTROL_CASE = (b'abcdef\0', b'Q\0zzzz', 4)

def control_model(name):
    if name == 'copied_length_return': return 2, b'Qab\0zz'
    if name == 'nonzero_terminator': return 7, b'Qab\xffzz'
    if name == 'one_less_capacity': return 7, b'Qa\0zzz'
    if name == 'wrong_destination_position': return 7, b'a\0b\0zz'
    raise ValueError(name)
