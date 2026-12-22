#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add IRQ capture and scheduling to the unchanged v2 TLS task authority.

The two new ordinary exports preserve the old authority root and all old
functions. Actual TLS restoration and return admission remain separate steps.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_default_task_tls_authority_v2 as prior

SOURCE = ROOT / 'src/default_task_tls_authority_pit_v3.hepta'
ABI = ROOT / 'compatibility/default-task-tls-authority-pit-v3-abi.json'
CAPTURE = 'native_default_task_pit_capture_tls_v3'
SCHEDULE = 'native_default_task_pit_schedule_tls_v3'
EXPORTS = (*prior.EXPORTS, CAPTURE, SCHEDULE)
HARDWARE = 'dtls_pit_hardware_valid_v3'
MASK = (1 << 64) - 1
sha = lambda raw: hashlib.sha256(raw).hexdigest()


class Text(prior.Text):
    def mutread(self, root, at):
        return self.call('u64', 'dtls_mut_read', root,
                         self.c(at, 'usize') if isinstance(at, int) else at)


def hardware():
    t = Text()
    t.fn(HARDWARE, 'raw:readbuf,hardware:readbuf,authority:mutbuf', result='bool')
    slot = t.mutread('authority', 24)
    parent = t.eq(slot, 0)
    root = t.op('u64', 'select', parent, t.mutread('authority', 240),
                t.mutread('authority', 304))
    top = t.op('u64', 'select', parent, t.mutread('authority', 128),
               t.mutread('authority', 136))
    irq = t.mutread('authority', 1336)
    checks = [
        t.eq(t.read('hardware', 0), 1), t.eq(t.read('hardware', 8), 2),
        t.same(t.read('hardware', 16), root),
        t.same(t.read('hardware', 24), irq),
        t.same(t.read('hardware', 32), t.mutread('authority', 1352)),
        t.eq(t.read('hardware', 40), 32),
        t.same(t.read('hardware', 48), t.mutread('authority', 1304)),
        t.same(t.read('hardware', 72), t.op('u64', 'int.sub.wrap', irq, t.c(160))),
        t.same(t.read('hardware', 80), t.op('u64', 'int.sub.wrap', irq, t.c(168))),
        t.eq(t.read('hardware', 96), 0), t.eq(t.read('hardware', 104), 0),
    ]
    flags = t.read('hardware', 88)
    checks.extend((
        t.eq(t.op('u64', 'bit.and', flags, t.c(1536)), 0),
        t.eq(t.op('u64', 'bit.and', flags, t.c(2)), 2),
        t.call('bool', 'dtls_frame_check', 'raw', top, t.c(False, 'bool')),
        t.call('bool', 'dtx_owner_valid', 'hardware', 'authority'),
    ))
    t.ret(t.all(*checks))
    t.line('end')
    return t.bytes()


def schedule():
    t = Text()
    t.fn(SCHEDULE, 'authority:mutbuf', effects='read,write,trap')
    t.shape((('authority', 1408),), 'check(authority)')
    t.line('block check(a:mutbuf)')
    status = t.call('u64', 'dtls_authority_check', 'a')
    t.line('  branch ' + t.eq(status, 0) + ' captured(a) refused(' + status + ')')
    t.line('block captured(a:mutbuf)')
    selected, phase = t.mutread('a', 24), t.mutread('a', 56)
    good = t.all(t.cmp('lt', selected, 2), t.eq(phase, 6))
    t.line('  branch ' + good + ' choose(a,' + selected + ') stale()')
    t.line('block choose(a:mutbuf,current:u64)')
    other = t.op('u64', 'int.sub.wrap', t.c(1), 'current')
    state = t.op('u64', 'select', t.eq(other, 0), t.mutread('a', 232),
                 t.mutread('a', 296))
    destination = t.op('u64', 'select', t.eq(state, 2), other, 'current')
    t.ret(t.call('u64', 'dtls_select', 'a', destination))
    t.line('block refused(status:u64)')
    t.ret('status')
    t.result('stale', -5)
    t.result('invalid', -22)
    t.line('end')
    return t.bytes()


def compose():
    old, old_spec = prior.compose()
    assert prior.SOURCE.read_bytes() == old
    assert prior.ABI.read_bytes() == (json.dumps(old_spec, indent=2, sort_keys=True) + '\n').encode()
    old_functions = prior.functions(old)
    assert len(old_functions) == 46
    capture_before = old_functions['native_default_task_capture_tls_v2']
    capture = capture_before.replace(b'native_default_task_capture_tls_v2', CAPTURE.encode())
    assert capture.count(b'"function":"dtls_hardware_valid"') == 1
    capture = capture.replace(b'"function":"dtls_hardware_valid"',
                              ('"function":"' + HARDWARE + '"').encode())
    header = ('exports(' + ','.join(EXPORTS) + ')\n').encode()
    source, count = re.subn(rb'^exports\([^\n]+\)\n', header, old, count=1, flags=re.M)
    assert count == 1
    source += hardware() + capture + schedule()
    complete = prior.functions(source)
    assert len(complete) == 49 and set(complete) - set(old_functions) == {HARDWARE, CAPTURE, SCHEDULE}
    assert all(complete[name] == body for name, body in old_functions.items())
    assert not any(token in source for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.', b'atomic.'))
    assert re.findall(rb'^import ([A-Za-z0-9_]+)\(', source, re.M) == [
        name.encode() for name in prior.original.IMPORTS]
    spec = dict(
        schema='heptakernel.default-task-tls-authority-pit-v3-abi.v1', version=3,
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        profile='hepta.hia.program.disjoint.v1', authority_magic=prior.MAGIC,
        authority_version=2, authority_bytes=1408, config_bytes=256,
        exports=[*old_spec['exports'],
                 dict(name=CAPTURE, parameters=[6, 6, 7], root_bytes=[160, 1520, 1408], result=1, effects=14),
                 dict(name=SCHEDULE, parameters=[7], root_bytes=[1408], result=1, effects=14)],
        imports=old_spec['imports'],
        preserved_v2=dict(source=str(prior.SOURCE.relative_to(ROOT)), source_sha256=sha(old),
                          abi_sha256=sha(prior.ABI.read_bytes()), functions={
                              name: sha(body) for name, body in old_functions.items()},
                          function_count=46, exports=list(prior.EXPORTS)),
        added_functions=[HARDWARE, CAPTURE, SCHEDULE],
        capture_derivation=dict(original_function='native_default_task_capture_tls_v2',
            original_sha256=sha(capture_before), derived_sha256=sha(capture),
            changes=['export name only', 'call separate IRQ hardware validator only']),
        hardware_witness=dict(bytes=1520, actual_hardware=[0, 112], full_current_owner=[112, 1280],
            protected_transfer_config=[1392, 128], kind=2,
            raw_frame_address='irq_stack_top -160', callback_rsp='irq_stack_top -168',
            interrupted_rcx_r11_unrestricted=True, full_v2_owner_cache_binding_required=True),
        capture=dict(result=0, phase_before='selected slot 0 or 1', phase_after=6,
            selected_unchanged=True, serial_increment=1, serial_wrap_refused=-75,
            saved_frame_bytes=160, refusal_preserves_every_root_byte=True),
        schedule=dict(result='selected slot 0 or 1', phase_before=6,
            phase_after='selected slot 0 or 1', serial_increment=0,
            rule='other only if RUNNABLE(2), otherwise current',
            return_gate='unchanged native_default_task_selected_frame_tls_v2',
            duplicate_schedule_refused=-5, refusal_preserves_every_root_byte=True),
        integration=dict(switch_requires_actual_irq_transfer_observe_restore_cr3_activate=True,
            stay_current_skips_transfer_and_uses_existing_ACTIVE_gate=True,
            original_syscall_entries_and_protocol_unchanged=True,
            fixed_wrapper_binds_capture_and_schedule_operation=True,
            privileged_operations_in_this_source=0, host_success_authenticates_hardware=False,
            default_runtime_connected=False, full_linux_acceptance='HOLD'),
    )
    return source, spec


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true')
    args = p.parse_args()
    raw, spec = compose()
    outputs = {SOURCE: raw, ABI: (json.dumps(spec, indent=2, sort_keys=True) + '\n').encode()}
    for path, data in outputs.items():
        if args.check:
            assert path.read_bytes() == data, path
        else:
            assert not path.exists(), path
            path.write_bytes(data)
    print(json.dumps(dict(status='CHECKED' if args.check else 'AUTHORED',
        files={str(path.relative_to(ROOT)): dict(bytes=len(data), sha256=sha(data))
               for path, data in outputs.items()}, preserved_v2_functions=46,
        host_subject_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
