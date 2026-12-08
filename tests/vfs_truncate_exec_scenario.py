#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent actual-exec trace for canonical native ftruncate."""
import guest_file_exec_scenario as initial
import vfs_fcntl_exec_scenario as setter

PROGRAM = 'tests/fixtures/vfs_truncate_exec_program.S'
HIGH = 0xaabbccdd00000000
prefix = setter.prefix


def suffix():
    def row(kind, nr, a=0, b=0, c=0, d=0, result=0, payload=b''):
        return kind, nr, a, b, c, d, result, payload
    return [
      row('truncate', 77, 2, 1),
      row('seek', 8, 2, 0, 1, result=2),
      row('seek', 8, 4, 0, 1, result=3),
      row('pread', 17, 2, 0x600800, 8, result=1, payload=b'U'),
      row('truncate', 77, 2, 9),
      row('pread', 17, 4, 0x600800, 9, result=9, payload=b'U' + bytes(8)),
      row('truncate', 77, 4, 0, result=-22),
      row('truncate', 77, 6, 0, result=-22),
      row('truncate', 77, 8, -1, result=-22),
      row('truncate', 77, 8, 0, result=-9),
      row('truncate', 77, HIGH | 2, 6),
      row('seek', 8, 2, 0, 1, result=2),
      row('truncate', 77, 2, 6),
      row('open', 257, -100, initial.BETA, 1026, result=0),
      row('truncate', 77, 0, 2),
      row('close', 3, 0),
      row('open', 257, -100, initial.BETA, 2, result=0),
      row('truncate', 77, 0, 0),
      row('truncate', 77, 0, 8),
      row('pread', 17, 2, 0x600800, 8, result=8, payload=bytes(8)),
      row('seek', 8, 2, 0, 1, result=2),
      row('open', 257, -100, initial.PATH, 1, result=-26),
      row('pread', 17, 6, 0x600800, 4, result=4, payload=b'\x7fELF'),
      row('truncate', 77, 0, -1, result=-22),
      row('truncate', 77, 0, 1),
      row('exit', 60, 0),
    ]


def advance(model, case):
    setter.advance(model, case)


def sequence(image):
    return prefix(image) + [('exec', 59, initial.PATH, initial.ARGV, 0, 0, 0, b'')] + suffix()


def history(image):
    model = initial.Model(); generation = 1; active = 0; rows = []
    for phase, case in enumerate(sequence(image)):
        before = initial.encode(model, generation, active)
        if case[1] == 59 and case[6] == 0:
            initial.close_exec(model); generation += 1; active = 1
        else:
            advance(model, case)
        after = initial.encode(model, generation, active)
        rows.append(dict(phase=phase, case=case, before=before, after=after))
    assert len(rows) == 64 and sum(row['case'][1] == 77 for row in rows) == 14
    return rows


def expected_state(image):
    return history(image)[-1]['after']
