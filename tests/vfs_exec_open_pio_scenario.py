#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent shared-object history for the existing openat/PIO exec ELF."""
from __future__ import annotations
import guest_file_exec_scenario as initial
import vfs_exec_pio_scenario as positional
import vfs_fcntl_exec_scenario as setter

PROGRAM = positional.PROGRAM
CONTROL_END = {
    'open-drop-append': (63, 59),
    'pio-ignore-append': (63, 60),
}


def history(image, case='ok', program_table=None):
    if case == 'ok':
        return positional.history(image)
    if case == 'pio-ignore-append':
        return positional.history(image, 'ignore-append-publication', program_table)
    assert case == 'open-drop-append'
    model = initial.Model()
    generation, active = 1, 0
    rows = []
    terminal, first_disagreement = CONTROL_END[case]
    for phase, call in enumerate(positional.sequence(image)):
        if phase > terminal:
            break
        before = initial.encode(model, generation, active)
        kind, nr, a, b, c, d, wanted, payload = call
        actual, read_bytes = wanted, b''
        if nr == 59 and wanted == 0:
            initial.close_exec(model)
            generation, active = 2, 1
        elif nr == 257 and c & 1024:
            # The independent model removes only the newly opened OFD's
            # append flag; no FD identity, cursor, pin or inode data changes.
            assert phase == first_disagreement and b == initial.BETA and wanted == 0
            actual, _ = model.operate(0, 2, (c & 3) + 1, c & 512, int(bool(c & initial.CLO)))
        elif nr in (17, 18):
            actual, read_bytes = positional.positional(model, call)
        elif nr in (0, 1):
            actual, user = model.operate(nr + 3, a, c, user=payload if nr else bytes(c))
            if nr == 0 and actual > 0:
                read_bytes = user[:actual]
        elif nr == 8:
            actual, _ = model.operate(7, a, b, c)
        else:
            setter.advance(model, call)
        changed_call = call[:6] + (actual,) + call[7:]
        rows.append(dict(phase=phase, case=changed_call, before=before,
                         after=initial.encode(model, generation, active), read_bytes=read_bytes))
    assert len(rows) == terminal + 1
    assert rows[terminal]['case'][1] == 17
    assert rows[terminal]['case'][6] == 2 and rows[terminal]['read_bytes'] == b'GO'
    normal = positional.history(image)
    differences = [r['phase'] for r, n in zip(rows, normal)
                   if (r['case'], r['before'], r['after'], r['read_bytes']) !=
                      (n['case'], n['before'], n['after'], n['read_bytes'])]
    assert differences[0] == first_disagreement
    return rows
