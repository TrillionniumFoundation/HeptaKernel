#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent state history for the cross-object actual-exec I/O workload."""
from __future__ import annotations

import guest_file_exec_scenario as initial
import vfs_exec_pio_scenario as positional
import vfs_exec_io_v2_scenario as sequential

PROGRAM = 'tests/fixtures/vfs_exec_pio_program.S'
PREFIX_CALLS = 38
CONTROL_END = {'swap-providers': 47, 'suppress-sequential-result': 57}
BETA_FINAL = positional.BETA_FINAL


def suffix():
    rows = positional.suffix()
    # Replace an already separately-qualified EOF probe with a nonzero write.
    # The byte remains Y; publishing cursor 4 -> 5 is observable in the final
    # entire-state comparison. The payload remains a bounded single-page ELF.
    assert rows[30] == ('pread', 17, 6, 0x600800, 1, 4096, 0, b'')
    rows[30] = ('write', 1, 2, 0x600800, 1, 0, 1, b'Y')
    return rows


def sequence(image):
    return positional.prefix(image) + [('exec', 59, initial.PATH, initial.ARGV, 0, 0, 0, b'')] + suffix()


def history(image, control=None):
    model = initial.Model()
    generation, active = 1, 0
    result = []
    stop = CONTROL_END.get(control, len(sequence(image)) - 1)
    for phase, row in enumerate(sequence(image)):
        if phase > stop:
            break
        before = initial.encode(model, generation, active)
        nr, wanted, read_bytes = row[1], row[6], b''
        if control == 'swap-providers' and phase == stop:
            assert nr == 17 and wanted == 4
            # The unchanged sequential provider rejects positional syscall 17.
            actual = -38
        elif nr == 59 and wanted == 0:
            initial.close_exec(model)
            generation, active, actual = 2, 1, 0
        elif nr in (17, 18):
            actual, read_bytes = positional.positional(model, row)
        elif nr in (0, 1):
            actual, user = sequential.io_result(model, row)
            read_bytes = user[:actual] if nr == 0 and actual > 0 else b''
        elif nr == 8:
            actual, _ = model.operate(7, row[2], row[3], row[4])
        else:
            positional.setter.advance(model, row)
            actual = wanted
        if control == 'suppress-sequential-result' and phase == stop:
            assert nr == 0 and actual == 2
            # The real provider has already copied and published its cursor.
            actual = 0
        elif control != 'swap-providers' or phase != stop:
            assert actual == wanted, (phase, row, actual)
        modified = row[:6] + (actual,) + row[7:]
        result.append(dict(phase=phase, case=modified, before=before,
                           after=initial.encode(model, generation, active), read_bytes=read_bytes))
    if control is None:
        assert len(result) == 71
        assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == BETA_FINAL
        assert model.ofds[model.fds[2][1]][2] == 5
        assert {row['case'][1] for row in result if row['case'][1] in (0, 1, 17, 18)} == {0, 1, 17, 18}
    return result


def expected_state(image):
    return history(image)[-1]['after']
