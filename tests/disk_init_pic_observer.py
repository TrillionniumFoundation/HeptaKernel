# SPDX-License-Identifier: GPL-2.0-only
"""Strict independent IMR observations from actual QEMU HMP ``info pic``.

PC and Q35 print the legacy controllers in different orders, with the IOAPIC
block before or after them. Match complete legacy-PIC records on individual
logical lines. A malformed extra legacy record must not disappear behind a
valid one. The native owner's return value is deliberately not an input.
"""
from __future__ import annotations

from hashlib import sha256
import re


_CANDIDATE = re.compile(r'[ \t]*pic(?=[0-9 \t:]|$)', re.IGNORECASE)
_RECORD = re.compile(
    r'[ \t]*pic(?P<index>[01]):[ \t]+'
    r'irr=(?P<irr>[0-9a-f]{2})[ \t]+'
    r'imr=(?P<imr>[0-9a-f]{2})[ \t]+'
    r'isr=(?P<isr>[0-9a-f]{2})[ \t]+'
    r'hprio=(?P<hprio>[0-7])[ \t]+'
    r'irq_base=(?P<irq_base>[0-9a-f]{2})[ \t]+'
    r'rr_sel=(?P<rr_sel>[01])[ \t]+'
    r'elcr=(?P<elcr>[0-9a-f]{2})[ \t]+'
    r'fnm=(?P<fnm>[01])[ \t]*', re.IGNORECASE)


def observe_pic(text, *, timer_started=False):
    """Require two real PIC records and the exact mask for the boot phase.

    ``text`` is the original, unnormalized HMP string. The caller should save
    that string with ``write_bytes(text.encode('utf-8'))`` before invoking this
    function so rejected snapshots also survive. Successful results retain
    the complete raw snapshot and its exact byte identity.

    Before the timer starts, both IMRs must be 255. The active timer profile
    admits only IRQ0: master IMR 254, slave IMR 255, vector bases 32 and 40.
    Other printed register values are parsed, but are not expected to remain
    constant: masking a line does not drain or freeze pending IRQ state.
    ValueError means missing, duplicate, malformed or incorrectly masked PIC
    observations. These checks remain active under Python optimization.
    """
    if not isinstance(text, str):
        raise TypeError('PIC observation requires the raw HMP string')
    if type(timer_started) is not bool:
        raise TypeError('PIC timer phase must be an explicit boolean')
    records = {}
    for ordinal, line in enumerate(text.splitlines(), 1):
        if not _CANDIDATE.match(line):
            continue
        matched = _RECORD.fullmatch(line)
        if matched is None:
            raise ValueError(f'Malformed legacy PIC record on line {ordinal}: {line!r}')
        values = {name: int(value, 16) for name, value in matched.groupdict().items()}
        name = 'pic' + str(values.pop('index'))
        if name in records:
            raise ValueError(f'Duplicate legacy PIC record: {name}')
        records[name] = dict(values, raw_line=line, line_number=ordinal)
    if set(records) != {'pic0', 'pic1'}:
        raise ValueError('Expected exactly one pic0 and one pic1 hardware record')
    masks = {'pic0': 254 if timer_started else 255, 'pic1': 255}
    for name, expected in masks.items():
        if records[name]['imr'] != expected:
            raise ValueError(f'{name} IMR is {records[name]["imr"]:#04x}, expected {expected:#04x}')
    if timer_started:
        for name, expected in (('pic0', 32), ('pic1', 40)):
            if records[name]['irq_base'] != expected:
                raise ValueError(f'{name} vector base is {records[name]["irq_base"]:#04x}, expected {expected:#04x}')
    raw = text.encode('utf-8')
    return dict(status='PASS', hardware_source='QEMU HMP info pic',
                master_imr=records['pic0']['imr'], slave_imr=records['pic1']['imr'],
                required_mask=None if timer_started else 255, required_masks=masks,
                timer_started=timer_started, timer_vector_bases_compared=timer_started,
                exactly_two_legacy_pic_records=True,
                records=records, raw_snapshot=text, raw_snapshot_bytes=len(raw),
                raw_snapshot_sha256=sha256(raw).hexdigest(),
                native_result_used=False, pending_irq_state_frozen_or_compared=False,
                irq_delivery_qualified=False)
