# SPDX-License-Identifier: GPL-2.0-only
"""Input bytes for a real multi-argument/environment exec of the same ELF."""
import struct

ARGV = 0x600e00
ENVP = 0x600e30
ARGS = (b'alpha', b'L' * 80, b'', b'alpha')
ENV = (b'LANG=C', b'HEPTA=hia')


def input_assembly():
    page = bytearray(256)
    # Repeated argv[0]/argv[3] pointers test source-string aliasing explicitly.
    pointers = (0x600e50, 0x600e60, 0x600ec0, 0x600e50)
    for i, pointer in enumerate(pointers):
        struct.pack_into('<Q', page, i * 8, pointer)
    for i, pointer in enumerate((0x600ed0, 0x600ee0)):
        struct.pack_into('<Q', page, 0x30 + i * 8, pointer)
    for at, value in ((0x50, ARGS[0]), (0x60, ARGS[1]), (0xc0, ARGS[2]),
                      (0xd0, ENV[0]), (0xe0, ENV[1])):
        page[at:at + len(value) + 1] = value + b'\0'
    lines = []
    for at in range(0, len(page), 8):
        value = int.from_bytes(page[at:at + 8], 'little')
        lines.extend((f'    movabsq ${value}, %rax', f'    movq %rax, {ARGV + at}'))
    return lines


def metadata():
    return {'argv': ARGV, 'envp': ENVP, 'args_hex': [value.hex() for value in ARGS],
            'env_hex': [value.hex() for value in ENV], 'source_argv_aliases': [[0, 3]]}
