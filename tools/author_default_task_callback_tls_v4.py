#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author additive post-bridge completion and gated TLS syscall return."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_default_task_tls_authority_pit_v3 as authority
import disk_init_callback_finish_build_support as finish

SOURCE = ROOT / 'src/default_task_callback_tls_v4.hepta'
ABI = ROOT / 'compatibility/default-task-callback-tls-v4-abi.json'
COMPLETE = 'native_default_task_callback_complete_tls_v4'
RETURN = 'native_default_task_callback_return_tls_v4'
EXPORTS = (COMPLETE, RETURN)
MAGIC = int.from_bytes(b'DTCBRC04', 'little')
MASK = (1 << 64) - 1
IMPORTS = (
    ('native_default_task_legacy_finish_tls_v2', 'readbuf,mutbuf,u32', 'read,write,trap'),
    ('native_default_task_cleanup_finish_tls_v2', 'readbuf,mutbuf,u32', 'read,write,trap'),
    ('native_default_task_wake_tls_v2', 'mutbuf,mutbuf', 'read,write,trap'),
    ('native_default_task_selected_frame_tls_v2', 'mutbuf,readbuf', 'read,trap'),
    ('native_disk_init_callback_finish', 'readbuf,mutbuf,u64', 'read,write,trap'),
)
sha = lambda value: hashlib.sha256(value).hexdigest()


class Text(authority.Text):
    def read(self, root, at):
        return self.call('u64', 'cb4_read', root, self.c(at, 'usize') if isinstance(at, int) else at)

    def mutread(self, root, at):
        return self.call('u64', 'cb4_mut_read', root, self.c(at, 'usize') if isinstance(at, int) else at)


def exit_frame_equal(t):
    t.fn('cb4_exit_frame_equal', 'receipt:readbuf,authority:mutbuf', result='bool')
    offset = t.op('usize', 'select', t.eq(t.mutread('authority', 24), 0), t.c(320, 'usize'), t.c(480, 'usize'))
    t.line('  jump loop(receipt,authority,' + offset + ',' + t.c(0, 'usize') + ')')
    t.line('block loop(r:readbuf,a:mutbuf,base:usize,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', t.c(160, 'usize'))
    t.line('  branch ' + more + ' word(r,a,base,index) yes()')
    t.line('block word(r:readbuf,a:mutbuf,base:usize,index:usize)')
    left = t.op('usize', 'int.add.wrap', t.c(64, 'usize'), 'index')
    right = t.op('usize', 'int.add.wrap', 'base', 'index')
    equal = t.same(t.read('r', left), t.mutread('a', right))
    following = t.op('usize', 'int.add.wrap', 'index', t.c(8, 'usize'))
    t.line('  branch ' + equal + ' loop(r,a,base,' + following + ') no()')
    t.line('block yes()'); t.ret(t.c(True, 'bool'))
    t.line('block no()'); t.ret(t.c(False, 'bool')); t.line('end')


def complete(t):
    t.fn(COMPLETE, 'receipt:readbuf,authority:mutbuf,page:mutbuf', effects='read,write,trap')
    t.shape((('receipt', 256), ('authority', 1408), ('page', 4096)), 'binding(receipt,authority,page)')
    t.line('block binding(r:readbuf,a:mutbuf,p:mutbuf)')
    slot, serial, phase = t.mutread('a', 24), t.mutread('a', 16), t.mutread('a', 56)
    valid = t.all(t.eq(t.read('r', 0), MAGIC), t.eq(t.read('r', 8), 4),
                  t.cmp('gt', serial, 0), t.cmp('lt', slot, 2),
                  t.same(t.read('r', 16), serial), t.same(t.read('r', 24), slot),
                  t.eq(t.read('r', 56), 0), t.either(t.eq(phase, 8), t.eq(phase, 3)))
    t.line('  branch ' + valid + ' tls(r,a,p) stale()')
    t.line('block tls(r:readbuf,a:mutbuf,p:mutbuf)')
    status = t.read('r', 40)
    t.line('  branch ' + t.eq(status, 0) + ' nonblock(r,a,p) refused(' + status + ')')
    t.line('block nonblock(r:readbuf,a:mutbuf,p:mutbuf)')
    status = t.read('r', 48)
    t.line('  branch ' + t.eq(status, 0) + ' bridge_width(r,a,p) refused(' + status + ')')
    t.line('block bridge_width(r:readbuf,a:mutbuf,p:mutbuf)')
    bridge = t.read('r', 32)
    t.line('  branch ' + t.cmp('le', bridge, 0xffffffff) + ' classify(r,a,p,' + bridge + ') protocol()')
    t.line('block classify(r:readbuf,a:mutbuf,p:mutbuf,bridge:u64)')
    phase = t.mutread('a', 56)
    expected = t.op('u64', 'select', t.eq(phase, 8), t.c(0), t.c(16))
    t.line('  branch ' + t.same('bridge', expected) + ' route(r,a,p,' + phase + ') bridge_error(bridge)')
    t.line('block bridge_error(status:u64)')
    t.line('  branch ' + t.eq('status', 0) + ' protocol() refused(status)')
    t.line('block route(r:readbuf,a:mutbuf,p:mutbuf,phase:u64)')
    t.line('  branch ' + t.eq('phase', 8) + ' legacy(r,a) exit_frame(r,a,p)')
    t.line('block legacy(r:readbuf,a:mutbuf)')
    raw = t.slice('r', 64, 160)
    status = t.call('u64', IMPORTS[0][0], raw, 'a', t.c(0, 'u32'))
    t.end(raw); t.ret(status)
    t.line('block exit_frame(r:readbuf,a:mutbuf,p:mutbuf)')
    t.line('  branch ' + t.call('bool', 'cb4_exit_frame_equal', 'r', 'a') + ' cleanup(r,a,p) stale()')
    t.line('block cleanup(r:readbuf,a:mutbuf,p:mutbuf)')
    process = t.slice('r', 224, 32)
    status = t.call('u64', IMPORTS[1][0], process, 'a', t.c(16, 'u32'))
    t.end(process)
    t.line('  branch ' + t.eq(status, 0) + ' published(a,p) refused(' + status + ')')
    t.line('block published(a:mutbuf,p:mutbuf)')
    phase = t.mutread('a', 56)
    t.line('  branch ' + t.eq(phase, 4) + ' wake(a,p) stopped(' + phase + ')')
    t.line('block wake(a:mutbuf,p:mutbuf)')
    t.ret(t.call('u64', IMPORTS[2][0], 'a', 'p'))
    t.line('block stopped(phase:u64)')
    t.line('  branch ' + t.eq('phase', 2) + ' okay() stale()')
    t.result('okay', 0)
    t.line('block refused(status:u64)'); t.ret('status')
    t.result('protocol', -71); t.result('stale', -5); t.result('invalid', -22)
    t.line('end')


def returned(t):
    t.fn(RETURN, 'authority:mutbuf,transfer:readbuf,runtime:mutbuf', effects='read,write,trap')
    t.shape((('authority', 1408), ('transfer', 3584), ('runtime', 512)), 'gate(authority,transfer,runtime)')
    t.line('block gate(a:mutbuf,x:readbuf,r:mutbuf)')
    address = t.call('u64', IMPORTS[3][0], 'a', 'x')
    valid = t.all(t.cmp('ge', address, 4096), t.cmp('lt', address, 67108864))
    t.line('  branch ' + valid + ' selected(a,r,' + address + ') refused(' + address + ')')
    t.line('block selected(a:mutbuf,r:mutbuf,address:u64)')
    slot = t.mutread('a', 24)
    t.line('  branch ' + t.cmp('lt', slot, 2) + ' binding(a,r,address,' + slot + ') stale()')
    t.line('block binding(a:mutbuf,r:mutbuf,address:u64,slot:u64)')
    offset = t.op('u64', 'select', t.eq('slot', 0), t.c(320), t.c(480))
    expected = t.op('u64', 'int.add.wrap', t.mutread('a', 1280), offset)
    t.line('  branch ' + t.same('address', expected) + ' pending(a,r,address,slot) stale()')
    t.line('block pending(a:mutbuf,r:mutbuf,address:u64,slot:u64)')
    next_count = t.op('u64', 'int.add.wrap', t.mutread('r', 40), t.c(1))
    pending = t.all(t.eq(t.mutread('r', 16), 12), t.same(t.mutread('r', 32), next_count))
    t.line('  branch ' + pending + ' finish(a,r,address,slot) stale()')
    t.line('block finish(a:mutbuf,r:mutbuf,address:u64,slot:u64)')
    offset = t.op('usize', 'select', t.eq('slot', 0), t.c(320, 'usize'), t.c(480, 'usize'))
    frame = t.op('readbuf', 'borrow.read_range', 'a', offset, t.c(160, 'usize'))
    status = t.call('u64', IMPORTS[4][0], frame, 'r', 'address')
    t.end(frame)
    t.line('  branch ' + t.eq(status, 0) + ' okay(address) refused(' + status + ')')
    t.line('block okay(address:u64)'); t.ret('address')
    t.line('block refused(status:u64)'); t.ret('status')
    t.result('stale', -5); t.result('invalid', -22); t.line('end')


def compose():
    parent, parent_abi = authority.compose()
    assert authority.SOURCE.read_bytes() == parent
    finish_binding = finish.source_binding()
    for name in ('source', 'abi'):
        finish_binding[name]['path'] = str(Path(finish_binding[name]['path']).relative_to(ROOT))
    original = authority.prior.functions(parent)
    mapping = {'dtls_read': 'cb4_read', 'dtls_mut_read': 'cb4_mut_read'}
    helpers, derivations = b'', {}
    for name in mapping:
        before = original[name]
        after = re.sub(rb'\b(?:dtls_read|dtls_mut_read)\b',
            lambda found: mapping[found.group().decode()].encode(), before)
        helpers += after
        derivations[name] = dict(renamed=mapping[name], original_sha256=sha(before), derived_sha256=sha(after))
    text = Text(); exit_frame_equal(text); complete(text); returned(text)
    header = 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + ','.join(EXPORTS) + ')\n'
    header += ''.join('import ' + name + '(' + params + ') -> (u64) effects(' + effects + ')\n' for name, params, effects in IMPORTS)
    source = header.encode() + helpers + text.bytes()
    assert len(authority.prior.functions(source)) == 5
    assert not any(token in source for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.', b'atomic.'))
    contract = dict(schema='heptakernel.default-task-callback-tls-v4-abi.v1', version=4,
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source), profile='hepta.hia.program.disjoint.v1',
        exports=[dict(name=COMPLETE, parameters=[6, 7, 7], root_bytes=[256, 1408, 4096], result=1, effects=14),
                 dict(name=RETURN, parameters=[7, 6, 7], root_bytes=[1408, 3584, 512], result=1, effects=14)],
        imports=[dict(name=name, parameters=params.split(','), effects=effects.split(','), result='u64') for name, params, effects in IMPORTS],
        receipt=dict(bytes=256, magic=MAGIC, version=4, fields=dict(magic=0, version=8, capture_serial=16,
            interrupted_slot=24, bridge_full_return=32, tls_completion_return=40, nonblock_end_return=48,
            reserved_zero=56), raw_frame=[64,160], original_process_record=[224,32]),
        roots=dict(authority=1408, parent_status_supervisor_alias=4096, retained_tls_transfer=3584, selected_runtime=512),
        preserved_authority=dict(source=str(authority.SOURCE.relative_to(ROOT)), source_sha256=sha(parent),
            abi_sha256=sha(authority.ABI.read_bytes()), full_function_count=len(original), old_exports=parent_abi['exports']),
        preserved_callback_finish=finish_binding, helper_derivations=derivations,
        complete_contract=dict(shape_error=-22, stale_receipt_or_phase=-5, noncanonical_bridge_or_zero_exit_bridge=-71,
            tls_and_nonblock_statuses_preserved_full_u64=True, bridge_result_declared_u32=True,
            fixed_wrapper_zero_extends_actual_bridge_u32=True, old_callback_dispatch_low32_classification_unchanged=True,
            accepted_bridge_values=dict(delegate=0, cleanup=16), captured_serial_and_slot_exact=True,
            tls_and_nonblock_finish_must_be_zero=True, legacy_non_rax_frame_bytes_checked_by_original_provider=152,
            cleanup_raw_frame_bytes_checked=160, cleanup_original_process_bytes_checked=32,
            child_cleanup_calls_original_wake=True, successful_parent_cleanup_leaves_halt_action=2,
            result_zero_is_status_not_action_or_frame=True, serial_not_incremented=True,
            successful_completion_is_not_repeatable_in_stable_authority_phase=True),
        return_contract=dict(active_transfer_gate_first=True, complete_selected_frame_used=True,
            frame_address_range=[4096,67108864], authority_binding_address_checked=True,
            original_finish_called_once_only_after_gate=True, runtime_only_named_original_fields_change=True,
            result_is_original_gated_frame_address=True, no_actual_hardware_restore_in_this_source=True,
            only_selected_pending_syscall_completion=True, not_for_pit_iret_or_initial_task_launch=True,
            pending_runtime_phase=12, completed_runtime_phase=11,
            observed_count_offset=32, completed_count_offset=40,
            observed_count_equals_completed_plus_one_modulo_u64=True,
            repeated_return_refused_before_original_finish=True,
            refused_pending_runtime_status=-5, pending_guard_before_runtime_mutation=True,
            gate_does_not_consume_serial=True, counter_wrap_preserves_original_provider_semantics=True),
        required_bridge=dict(export='native_disk_init_usercopy_frame', parameters=['mutbuf','mutbuf','mutbuf'],
            machine_argument_words=6, root_bytes=[160,4096,122880], original_process_offset=79280,
            full_bridge_and_original_fd_cleanup_must_execute_before_receipt=True,
            original_tls_completion_and_nonblock_end_precede_this_owner=True,
            no_replacement_provider_or_shortened_bridge=True),
        scope=dict(ordinary_receipt_authenticates_origin=False, actual_root_pointer_binding_required=True,
            actual_selected_runtime_root_binding_required=True, original_callback_finish_not_called_earlier=True,
            failed_cleanup_or_wake_requires_fail_stop_without_retry_or_reuse=True,
            full_bridge_execution_not_qualified_by_host=True, privileged_provider_calls=0,
            default_runtime_connected=False, full_linux_acceptance='HOLD'))
    return source, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    raw, contract = compose()
    outputs = {SOURCE: raw, ABI: (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()}
    for path, value in outputs.items():
        if args.check: assert path.read_bytes() == value, path
        else:
            assert not path.exists(), path
            path.write_bytes(value)
    print(json.dumps(dict(status='CHECKED' if args.check else 'AUTHORED',
        files={str(p.relative_to(ROOT)): dict(bytes=len(b), sha256=sha(b)) for p, b in outputs.items()},
        new_host_subject_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__': main()
