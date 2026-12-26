#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce an observed concurrent AP terminal logging boundary."""
import lzma
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_smp_user_lapic import (
    AP_WORDS, HEADER_WORDS, LOCAL, STOP, compare, digest, model, require, terminal_order,
)

RAW = '65c0ab2956af5e5629617085642668a52099fdd6cc468da8bd68e0d8419182f2'
LOG = '1949194ae776aba843b1b5aa4bb983224630916449703c1fa9423cb167dde4f4'


def test_interleaved_terminal():
    fixture = LOCAL/'overlap.bin.xz'
    require(fixture.is_file() and not fixture.is_symlink(), 'interleaved fixture path')
    decoder = lzma.LZMADecompressor(memlimit=64 << 20)
    data = decoder.decompress(fixture.read_bytes(), max_length=1 << 20)
    require(decoder.eof and not decoder.unused_data, 'interleaved fixture framing')
    size = (HEADER_WORDS+2*AP_WORDS)*8
    raw, log = data[:size], data[size:]
    require(digest(raw) == RAW and digest(log) == LOG, 'unaltered MTTCG bytes')
    normal = terminal_order(log)
    require(normal != log and terminal_order(normal) == normal, 'terminal interleaving path')
    expected, stats = model(normal, True)
    compare(raw, expected)
    prefix, first, last = normal.split(STOP)
    require(b': v=06' in first and b': v=06' in last, 'terminal separator')
    for at in (0, first.index(b' env->regs'), first.index(b'\n'), first.index(b'RAX='), first.index(b'R12='),
               first.index(b'GDT='), first.index(b'EFER='), len(first)):
        interleaved = prefix+STOP+first[:at]+STOP+first[at:]+last
        require(terminal_order(interleaved) == normal and model(interleaved, True) == (expected, stats),
                'permitted terminal interleaving')
    require(model(log, True) == (expected, stats), 'original observation')
    eax = first.index(b'\n')
    middle = first.index(b'R15=')+8
    late = last.index(b'RAX=')
    early = prefix.rindex(b'RAX=')
    crowded = prefix.rindex(b'RAX=', 0, early)
    # The preceding IRQ on AP1 cannot overlap its own terminal marker.
    require(b'R15=0000000000000102' in prefix[early:], 'predecessor owner')
    changes = [
        log.replace(STOP, b'', 1), STOP+log, log.replace(STOP, STOP[:-1], 1),
        prefix+STOP+first[:eax-1]+STOP+first[eax-1:]+last,
        prefix+STOP+first[:eax]+STOP+b' '+first[eax:]+last,
        prefix+STOP+first[:middle]+STOP+first[middle:]+last,
        prefix+STOP+first+last[:late]+STOP+last[late:],
        prefix[:early]+STOP+prefix[early:]+first+STOP+last,
        prefix[:crowded]+STOP+prefix[crowded:]+first+STOP+last,
        log.replace(b' 129: v=06', b' 128: v=06', 1),
        log.replace(b'0xffffffff new 0x6', b'0xffffffff new 0x7', 1),
        prefix+STOP+first+STOP+last.replace(b'R15=0000000000000201', b'R15=0000000000000101'),
        prefix+STOP+first+STOP+last.replace(b'CR3=0000000000521000', b'CR3=0000000000501000'),
        prefix+STOP+first+STOP+last.replace(b'RAX=0000000000000000', b'RAX=0000000000000001'),
        prefix+STOP+first+STOP+first,
        prefix+STOP+last+STOP+first,
    ]
    for i, bad in enumerate(changes):
        require(bad != log and bad != normal, 'negative fixture construction')
        try:
            compare(raw, model(bad, True)[0])
        except ValueError:
            continue
        raise ValueError(f'bad terminal record accepted {i}')


if __name__ == '__main__':
    test_interleaved_terminal()
    print('Original paired terminal dump, eight legal boundaries and 16 refusals verified')
