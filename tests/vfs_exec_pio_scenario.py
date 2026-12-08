#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent file-backed exec and positional-I/O state history."""
from __future__ import annotations

import guest_file_exec_scenario as initial
import vfs_fcntl_exec_scenario as setter

BASE = 0x600000
MAX_OFFSET = (1 << 63) - 1
USER_PTR_MAX = (1 << 47) - 4096
U64 = (1 << 64) - 1
PROGRAM = 'tests/fixtures/vfs_exec_pio_program.S'
BETA_FINAL = b'UVWXYGO!\0\0xy'
prefix = setter.prefix
FIRST_POST_EXEC_PIO = 47
# Exact terminal call and first state/user disagreement, for independently
# compiled controls selected only after actual file-backed exec.
CONTROL_END = {
    'use-rcx-instead-of-r10': (47, 47),
    'publish-at-zero': (47, 47),
    'store-shared-ofd-cursor': (56, 55),
    'ignore-append-publication': (63, 60),
}


def suffix():
    def row(kind, nr, a=0, b=0, c=0, d=0, result=0, payload=b''):
        return kind, nr, a, b, c, d, result, payload
    return [
        row('fcntl',72,1,1,result=-9), row('fcntl',72,3,1,result=-9), row('fcntl',72,5,1,result=-9),
        row('fcntl',72,2,1), row('fcntl',72,4,1), row('fcntl',72,6,1),
        row('seek',8,2,0,1,result=2), row('seek',8,4,0,1,result=3), row('seek',8,6,0,1),
        row('pread',17,6,BASE+0x800,4,1,4,b'ELF\x02'),
        row('seek',8,6,0,1),
        row('pwrite',18,6,BASE+0x800,1,1,-9),
        row('pread',17,-1,BASE+0x800,1,-1,-22),
        row('pread',17,-1,BASE+0x800,1,MAX_OFFSET,-9),
        row('pread',17,6,BASE+0x800,1,MAX_OFFSET,-22),
        row('pread',17,6,0,0,MAX_OFFSET),
        row('pread',17,6,1<<47,1,MAX_OFFSET,-14),
        row('pwrite',18,2,BASE+0x800,2,5,2,b'GO'),
        row('seek',8,2,0,1,result=2),
        row('read',0,2,BASE+0x800,2,result=2,payload=b'WX'),
        row('pread',17,2,BASE+0x800,7,0,7,b'UVWXYGO'),
        row('open',257,-100,initial.BETA,1026,result=0),
        row('pwrite',18,0,BASE+0x800,1,1,1,b'!'),
        row('seek',8,0,0,1), row('dup',32,0,result=1),
        row('pread',17,1,BASE+0x800,3,5,3,b'GO!'), row('close',3,1),
        row('pwrite',18,2,BASE+0x800,2,10,2,b'xy'),
        row('pread',17,2,BASE+0x800,5,7,5,b'!\0\0xy'),
        row('seek',8,2,0,1,result=4),
        row('pread',17,6,BASE+0x800,1,4096),
        row('pwrite',18,2,0,0,MAX_OFFSET), row('exit',60),
    ]


def sequence(image):
    return prefix(image) + [('exec',59,initial.PATH,initial.ARGV,0,0,0,b'')] + suffix()


def positional(model, row, *, control=None, return_rip=0):
    kind,nr,rawfd,address,count,offset,wanted,payload = row
    offset &= U64
    if control == 'use-rcx-instead-of-r10':
        offset = return_rip
    if offset > MAX_OFFSET:
        return -22, b''
    fd = rawfd & 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, b''
    obj = model.fds[fd][1]
    ofd = model.ofds[obj]
    if not ofd[3] & (1 if nr == 17 else 2):
        return -9, b''
    if address > USER_PTR_MAX or count > USER_PTR_MAX - address:
        return -14, b''
    if count > 4096 or count > MAX_OFFSET - offset:
        return -22, b''
    if count and (address < BASE or address > BASE + 4096 - count):
        return -14, b''
    flags = ofd[4]
    if control == 'publish-at-zero':
        offset = 0
    if nr == 18 and control == 'ignore-append-publication':
        ofd[4] = 0
    value, output = model.operate(nr - 12, fd, count, offset,
                                  user=payload if nr == 18 else bytes(count))
    ofd[4] = flags
    if nr == 18 and value > 0 and control == 'store-shared-ofd-cursor':
        # The compiled control writes the actual shared beta description's
        # cursor (OFD 1) after its first successful post-exec positional write.
        assert obj == 1
        model.ofds[1][2] = offset + value
    return value, output[:value] if nr == 17 and value > 0 else b''


def advance(model, case):
    kind,nr,a,b,c,d,wanted,payload = case
    if nr in (17,18):
        result, read_bytes = positional(model,case)
        assert result == wanted,(case,result)
        if nr == 17 and wanted > 0:
            assert read_bytes == payload
    elif nr in (0,1):
        result, user = model.operate(nr+3,a,c,user=payload if nr else bytes(c))
        assert result == wanted
        if nr == 0 and wanted > 0:
            assert user[:wanted] == payload
    else:
        setter.advance(model,case)


def history(image, control=None, program_table=None):
    model = initial.Model()
    generation, active = 1, 0
    rows = []
    old_calls = len(prefix(image)) + 1
    stop = CONTROL_END[control][0] if control else len(sequence(image)) - 1
    for phase, case in enumerate(sequence(image)):
        if phase > stop:
            break
        before = initial.encode(model,generation,active)
        kind,nr,a,b,c,d,wanted,payload = case
        actual, read_bytes = wanted, b''
        if nr == 59 and wanted == 0:
            initial.close_exec(model); generation += 1; active = 1
        elif nr in (17,18):
            selected = control if phase >= old_calls else None
            rip = program_table['exec_return_'+str(phase-old_calls)] if selected else 0
            actual, read_bytes = positional(model,case,control=selected,return_rip=rip)
        elif nr in (0,1):
            actual, user = model.operate(nr+3,a,c,user=payload if nr else bytes(c))
            read_bytes = user[:actual] if nr == 0 and actual > 0 else b''
        elif nr == 8:
            actual, _ = model.operate(7,a,b,c)
        else:
            setter.advance(model,case)
        if not control:
            assert actual == wanted,(phase,case,actual)
            if nr in (0,17) and actual > 0:
                assert read_bytes == payload,(phase,read_bytes,payload)
        modified = case[:6] + (actual,) + case[7:]
        rows.append(dict(phase=phase,case=modified,before=before,
            after=initial.encode(model,generation,active),read_bytes=read_bytes))
    if not control:
        assert len(rows)==71
        assert sum(r['case'][1] in (17,18) for r in rows)==18
        assert bytes(model.inodes[1][2][:model.inodes[1][1]])==BETA_FINAL
    else:
        last=rows[-1]
        original=sequence(image)[stop]
        assert len(rows)==stop+1
        assert last['case'][6]!=original[6] or (
            original[1] in (0,17) and last['read_bytes']!=original[7])
    return rows


def expected_state(image):
    return history(image)[-1]['after']
