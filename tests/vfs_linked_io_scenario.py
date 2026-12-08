#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-state history for linked sequential and positional I/O."""
from __future__ import annotations
import struct
import guest_file_exec_scenario as initial
import vfs_fcntl_exec_scenario as setter
import vfs_exec_pio_scenario as positional

BASE = 0x600000
HIGH_FD = 0xAABBCCDD00000000
U64 = (1 << 64) - 1
MAX_OFFSET = (1 << 63) - 1
USER_PTR_MAX = (1 << 47) - 4096
PROGRAM = 'tests/fixtures/vfs_linked_io_program.S'
BETA_FINAL = b'UVWXZZO!\0\0xy'
FIRST_PIO = 47
FIRST_SEQUENTIAL = 57
NUMBERS = (0, 1, 17, 18)
UNSUPPORTED = (4095, (1 << 32) | 17)
FAULTS = ('bad-pin', 'active-writer', 'seq-bad-pin', 'seq-active-writer')
CONTROL_END = {
    'route-swap': (47, 47),
    'pio-keep-fd-high-bits': (55, 55),
    'seq-keep-fd-high-bits': (57, 57),
    'use-rcx-instead-of-r10': (47, 47),
    'store-shared-ofd-cursor': (56, 55),
    'ignore-append-publication': (63, 60),
}
prefix = setter.prefix


def suffix(*, fault=None, high_number=False):
    rows = list(positional.suffix())
    number = UNSUPPORTED[1 if high_number else 0]
    rows[13] = ('unsupported', number, 6, BASE+0x800, 1, 1, -38, b'')
    rows[17] = ('pwrite', 18, HIGH_FD|2, BASE+0x800, 2, 5, 2, b'GO')
    rows[19] = ('read', 0, HIGH_FD|2, BASE+0x800, 2, 0, 2, b'WX')
    rows[30] = ('write', 1, 2, BASE+0x800, 2, 0, 2, b'ZZ')
    rows[31] = ('pread', 17, 4, BASE+0x800, 2, 4, 2, b'ZZ')
    if fault == 'bad-pin':
        rows[9] = ('pread', 17, 6, BASE+0x800, 4, 1, -5, b'ELF\x02')
    elif fault == 'active-writer':
        rows[9] = ('pwrite', 18, 6, BASE+0x800, 1, 1, -5, b'\0')
    elif fault in ('seq-bad-pin', 'seq-active-writer'):
        rows[19] = rows[19][:6] + (-5,) + rows[19][7:]
    return rows


def sequence(image, *, fault=None, high_number=False):
    return prefix(image) + [('exec', 59, initial.PATH, initial.ARGV, 0, 0, 0, b'')] + suffix(
        fault=fault, high_number=high_number)


def io(model, row, *, control=None, return_rip=0):
    """Use independent graph operations and explicit Linux/profile precedence."""
    kind, nr, rawfd, address, count, offset, wanted, payload = row
    if control == 'route-swap':
        return -38, b''
    if nr in (17, 18):
        if control == 'pio-keep-fd-high-bits' and rawfd & U64 > 0xffffffff:
            return (-22 if offset & U64 > MAX_OFFSET else -9), b''
        return positional.positional(model, row, control=control, return_rip=return_rip)
    assert nr in (0, 1)
    fd = rawfd & 0xffffffff
    if control == 'seq-keep-fd-high-bits' and rawfd & U64 > 0xffffffff:
        return -9, b''
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, b''
    obj = model.fds[fd][1]
    ofd = model.ofds[obj]
    if not ofd[3] & (1 if nr == 0 else 2):
        return -9, b''
    if address > USER_PTR_MAX or count > USER_PTR_MAX-address:
        return -14, b''
    if count > 4096 or count > MAX_OFFSET-ofd[2]:
        return -22, b''
    if count and (address < BASE or address > BASE+4096-count):
        return -14, b''
    value, output = model.operate(nr+3, fd, count, user=payload if nr else bytes(count))
    return value, output[:value] if nr == 0 and value > 0 else b''


def history(image, *, fault=None, control=None, program_table=None, high_number=False):
    model = initial.Model()
    generation, active = 1, 0
    pin = initial.encode(model, generation, active)[8992:]
    cases = sequence(image, fault=fault, high_number=high_number)
    old_calls = len(prefix(image)) + 1
    assert old_calls == 38 and len(cases) == 71
    fault_phase = FIRST_SEQUENTIAL if fault and fault.startswith('seq-') else FIRST_PIO
    stop = (old_calls if fault == 'bad-canary' else fault_phase if fault in FAULTS
            else CONTROL_END[control][0] if control in CONTROL_END else len(cases)-1)
    rows = []
    for phase, case in enumerate(cases[:stop+1]):
        if fault in FAULTS and phase == fault_phase:
            if fault.endswith('bad-pin'):
                pin = pin[:24] + struct.pack('<Q', struct.unpack_from('<Q', pin, 24)[0] ^ 1)
            else:
                model.ofds[model.fds[6][1]][3] = 3
        # Preserve the actual pin bytes after an injected active-file write:
        # re-encoding its version from the model would hide a forbidden mutation.
        before = model.encode() + pin
        kind, nr, a, b, c, d, wanted, payload = case
        actual, read_bytes = wanted, b''
        if nr == 59 and wanted == 0:
            initial.close_exec(model)
            generation += 1
            active = 1
            pin = initial.encode(model, generation, active)[8992:]
        elif nr in NUMBERS:
            selected = control if phase >= old_calls else None
            injected = fault in FAULTS and phase == fault_phase
            if injected and not selected:
                actual = -5
            else:
                rip = program_table['exec_return_'+str(phase-old_calls)] if selected else 0
                actual, read_bytes = io(model, case, control=selected, return_rip=rip)
        elif nr in UNSUPPORTED:
            actual = -38
        elif nr == 8:
            actual, _ = model.operate(7, a, b, c)
        else:
            setter.advance(model, case)
        if not control:
            assert actual == wanted, (phase, case, actual)
            if nr in (0, 17) and actual > 0:
                assert read_bytes == payload, (phase, read_bytes, payload)
        modified = case[:6] + (actual,) + case[7:]
        rows.append(dict(phase=phase, case=modified, before=before,
                         after=model.encode()+pin, read_bytes=read_bytes))
    if not fault and not control:
        assert len(rows) == 71
        assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == BETA_FINAL
        assert model.ofds[model.fds[2][1]][2] == 6
        assert model.ofds[model.fds[4][1]][2] == 3
    if control:
        last, original = rows[-1], cases[stop]
        assert last['case'][6] != original[6] or (
            original[1] in (0, 17) and last['read_bytes'] != original[7])
    return rows


def expected_state(image, *, high_number=False):
    return history(image, high_number=high_number)[-1]['after']
