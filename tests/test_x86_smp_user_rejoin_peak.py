#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare post-user slots across previous high-water mark combinations."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_smp_user_rejoin as rejoin
from test_x86_smp_stack_pool import require


def run():
    peaks = (0, 56, 64, 616, 968, 16256)
    cases = 0
    for first in peaks:
        for second in peaks:
            before = bytearray(rejoin.START)
            after = bytearray()
            for index, (offset, current) in enumerate(((2632, first), (2640, second))):
                slot = index+2
                page = bytearray(32768)
                # The other CPU's peak is live too. A slot-wide update is wrong.
                struct.pack_into('<2Q', page, 2632, 808, 424)
                struct.pack_into('<Q', page, offset, current)
                for word in (0, 56+8*slot):
                    struct.pack_into('<Q', page, word, (19 << 24)+(slot << 8)+128)
                at = 154432+index*32768
                before[at:at+32768] = page
                for word in (0, 56+8*slot):
                    struct.pack_into('<Q', page, word, (20 << 24)+(slot << 8)+128)
                if current < 64:
                    struct.pack_into('<Q', page, offset, 64)
                after.extend(page)
            snapshot = bytes(before)
            actual = rejoin.rejoin_capture(before)
            require(before == snapshot and actual[768:] == after, 'post-user slots or input drift')
            cases += 1
    print(cases, 'paired high-water mark cases passed')


if __name__ == '__main__':
    run()
