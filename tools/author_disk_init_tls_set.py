#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the HIA TLS SET coordinator; native producers emit every instruction."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

import author_disk_init_tls_owner as owner

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_tls_set.hepta'
ABI = ROOT / 'compatibility/disk-init-tls-set-abi.json'
EXPORTS = ('native_disk_init_tls_set_initialize', 'native_disk_init_tls_set')
IMPORTS = {
    'native_x86_tls_snapshot': ([7], 1, 28, 1),
    'native_disk_init_arch_prctl_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_tls_initialize': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_tls_begin': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_tls_validate': ([6, 6, 6], 1, 10, 1),
    'native_x86_tls_set_commit': ([6, 7, 3, 1], 1, 62, 1),
    'native_disk_init_tls_complete': ([6, 6, 7], 1, 14, 1),
}
SLICES = {'binding': (0, 64), 'request': (64, 16), 'snapshot': (80, 32),
          'plan': (112, 160), 'material': (64, 208), 'owner': (272, 320),
          'receipt': (592, 128), 'evidence': (720, 200),
          'evidence_binding': (720, 64), 'evidence_receipt': (784, 128)}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Text(owner.Text):
    def read(self, root, at):
        return self.call('u64', 'ts_read', root, self.c(at, 'usize') if isinstance(at, int) else at)

    def write(self, root, at, value):
        return self.call('u32', 'ts_write', root,
                         self.c(at, 'usize') if isinstance(at, int) else at, value)

    def slice(self, root, name, writable=False):
        at, size = SLICES[name]
        return self.op('mutbuf' if writable else 'readbuf',
                       'borrow.mut_range' if writable else 'borrow.read_range',
                       root, self.c(at, 'usize'), self.c(size, 'usize'))


def initialize(t):
    t.fn(EXPORTS[0], 'root:mutbuf', effects='privilege,read,write,trap')
    t.shape((('root', 1024),), 'snapshot(root)')
    t.line('block snapshot(sr:mutbuf)')
    status = t.call('u64', 'ts_snapshot', 'sr')
    t.line('  branch ' + t.eq(status, 0) + ' initialize(sr) finish(sr,' + status + ')')
    t.line('block initialize(ir:mutbuf)')
    status = t.call('u64', 'ts_initialize', 'ir')
    t.line('  jump finish(ir,' + status + ')')
    t.line('block finish(fr:mutbuf,fs:u64)')
    t.ret(t.call('u64', 'ts_finish', 'fr', 'fs'))
    t.result('invalid', -22)
    t.line('end')


def set_coordinator(t):
    t.fn(EXPORTS[1], 'root:mutbuf', effects='privilege,atomic,read,write,trap')
    t.shape((('root', 1024),), 'snapshot(root)')
    stages = [('snapshot', 'ts_snapshot', 'plan'), ('plan', 'ts_plan', 'begin'),
              ('begin', 'ts_begin', 'advance'), ('validate', 'ts_validate', 'hardware')]
    for label, helper, following in stages:
        name = label + '_root'
        t.line(f'block {label}({name}:mutbuf)')
        status = t.call('u64', helper, name)
        t.line('  branch ' + t.eq(status, 0) + f' {following}({name}) finish({name},{status})')
    t.line('block advance(ar:mutbuf)')
    # The ordinary owner has already advanced this exact generation without wrapping.
    view = t.op('readbuf', 'borrow.read', 'ar')
    generation = t.read(view, 320)
    t.end(view)
    t.write('ar', 40, generation)
    t.line('  jump validate(ar)')
    t.line('block hardware(hr:mutbuf)')
    returned = t.call('u64', 'ts_hardware', 'hr')
    t.call('u32', 'ts_evidence', 'hr', returned)
    completed = t.call('u64', 'ts_complete', 'hr')
    t.line('  jump finish(hr,' + completed + ')')
    t.line('block finish(fr:mutbuf,fs:u64)')
    t.ret(t.call('u64', 'ts_finish', 'fr', 'fs'))
    t.result('invalid', -22)
    t.line('end')


def imported_helper(t, helper, target, slices, effects='read,write,trap'):
    t.fn(helper, 'root:mutbuf', effects=effects)
    views = [t.slice('root', name, writable) for name, writable in slices]
    result = t.call('u64', target, *views)
    t.end(*reversed(views))
    t.ret(result)
    t.line('end')


def hardware(t):
    t.fn('ts_hardware', 'root:mutbuf', effects='privilege,atomic,read,write,trap')
    request = t.slice('root', 'request')
    raw_option = t.read(request, 0)
    desired = t.read(request, 8)
    option = t.value('u32', 'int.cast(' + raw_option + ') {"mode":"wrap"}')
    t.end(request)
    expected = t.slice('root', 'snapshot')
    receipt = t.slice('root', 'receipt', True)
    returned = t.call('u64', 'native_x86_tls_set_commit', expected, receipt, option, desired)
    t.end(receipt, expected)
    t.ret(returned)
    t.line('end')


def evidence(t):
    t.fn('ts_evidence', 'root:mutbuf,returned:u64', result='u32', effects='read,write,trap')
    for source_name, target_name in (('binding', 'evidence_binding'), ('receipt', 'evidence_receipt')):
        source = t.slice('root', source_name)
        target = t.slice('root', target_name, True)
        t.call('u32', 'ts_copy', source, target)
        t.end(target, source)
    t.write('root', 912, 'returned')
    t.ret(t.c(0, 'u32'))
    t.line('end')


def helpers(t):
    t.fn('ts_finish', 'root:mutbuf,status:u64', effects='write,trap')
    t.write('root', 920, 'status')
    t.ret('status')
    t.line('end')
    t.fn('ts_copy', 'source:readbuf,target:mutbuf', result='u32', effects='read,write,trap')
    t.line('  jump loop(source,target,' + t.c(0, 'usize') + ')')
    t.line('block loop(ls:readbuf,lt:mutbuf,li:usize)')
    more = t.op('bool', 'compare.lt', 'li', t.op('usize', 'buffer.len', 'ls'))
    t.line('  branch ' + more + ' word(ls,lt,li) done()')
    t.line('block word(ws:readbuf,wt:mutbuf,wi:usize)')
    t.write('wt', 'wi', t.read('ws', 'wi'))
    following = t.op('usize', 'int.add.wrap', 'wi', t.c(8, 'usize'))
    t.line('  jump loop(ws,wt,' + following + ')')
    t.line('block done()')
    t.ret(t.c(0, 'u32'))
    t.line('end')


def compose():
    t = Text()
    t.line('hia-asm.v1 hepta.hia.program.tlscall.v1 selfhost_elf')
    t.line('exports(' + ','.join(EXPORTS) + ')')
    types = {1: 'u64', 3: 'u32', 6: 'readbuf', 7: 'mutbuf'}
    for name, (parameters, _, effects, _) in IMPORTS.items():
        declaration = []
        for bit, effect in ((16, 'privilege'), (32, 'atomic'), (2, 'read'), (4, 'write'), (8, 'trap')):
            if effects & bit:
                declaration.append(effect)
        t.line('import ' + name + '(' + ','.join(types[p] for p in parameters) +
               ') -> (u64) effects(' + ','.join(declaration) + ')')
    initialize(t)
    set_coordinator(t)
    imported_helper(t, 'ts_snapshot', 'native_x86_tls_snapshot', [('snapshot', True)], 'privilege,write,trap')
    imported_helper(t, 'ts_initialize', 'native_disk_init_tls_initialize',
                    [('binding', False), ('snapshot', False), ('owner', True)])
    imported_helper(t, 'ts_plan', 'native_disk_init_arch_prctl_plan',
                    [('request', False), ('snapshot', False), ('plan', True)])
    imported_helper(t, 'ts_begin', 'native_disk_init_tls_begin',
                    [('binding', False), ('material', False), ('owner', True)])
    imported_helper(t, 'ts_validate', 'native_disk_init_tls_validate',
                    [('binding', False), ('material', False), ('owner', False)], 'read,trap')
    imported_helper(t, 'ts_complete', 'native_disk_init_tls_complete',
                    [('evidence', False), ('material', False), ('owner', True)])
    hardware(t)
    evidence(t)
    helpers(t)
    original = owner.PLANNER.read_bytes()
    assert sha(original) == owner.PLANNER_SHA
    private = {name.decode(): body for body, name in re.findall(
        rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', original, re.M | re.S)}
    raw = t.bytes()
    retained = {}
    for before, after in (('ap_read', 'ts_read'), ('ap_write', 'ts_write')):
        body = private[before]
        raw += body.replace(before.encode(), after.encode())
        retained[after] = dict(original=before, original_bytes=len(body), original_sha256=sha(body),
                              only_private_name_changed=True)
    contract = dict(schema='heptakernel.disk-init-tls-set-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(raw),
        profile='hepta.hia.program.tlscall.v1', metadata_contract=9,
        root_bytes=1024, exports={EXPORTS[0]: dict(parameters=['mutbuf'], result='u64', effects=30),
                                 EXPORTS[1]: dict(parameters=['mutbuf'], result='u64', effects=62)},
        imports={name: dict(parameters=params, result=result, effects=effects, call_sites=calls)
                 for name, (params, result, effects, calls) in IMPORTS.items()},
        intervals={name: list(interval) for name, interval in SLICES.items()},
        provider_return_offset=912, result_offset=920, preserved_tail=[928, 96],
        graph=dict(objects=5, abi_records=18, external_relocations=8, native_gate_capacity=24),
        ordering=['original_hardware_snapshot', 'original_canonical_plan', 'owner_begin',
                  'copy_actual_pending_generation_to_binding', 'owner_validate',
                  'original_hardware_SET', 'copy_current_binding_receipt_and_full_return',
                  'owner_complete', 'publish_full_status'],
        retained_helpers=retained,
        original_sources={name: dict(path='src/' + name + '.hepta', sha256=sha((ROOT / 'src' / (name + '.hepta')).read_bytes()))
                          for name in ('disk_init_tls_owner', 'disk_init_arch_prctl_plan',
                                       'x86_tls_snapshot', 'x86_tls_set_commit')},
        rules=dict(shape_refusal_preserves_entire_root=True, current_provider_return_not_narrowed=True,
                   raw_request_option_preserved=True, successful_begin_updates_binding_generation=True,
                   owner_never_reset=True, terminal_receipt_unchanged_by_coordinator=True,
                   canonical_plan_pending_words_preserved=True),
        external_preconditions=[
            'CPL0, kernel GS active, and original snapshot/SET terminal preconditions hold.',
            'The root is resident, exclusive, fully allocated and disjoint from code, stacks and other live objects.',
            'Binding task/incarnation/CPU/epoch/active-GS identities are authenticated by the caller.',
            'One authority excludes scheduling, migration, conflicting updates and asynchronous observers for the full call.',
            'A hardware snapshot must match the cached owner snapshot before SET; external hardware changes require separate recovery.',
            'Any failed completion prevents architectural return until hardware/task consistency is established.'
        ],
        scope=dict(default_syscall_158=False, physical_task_identity_proved=False,
                   asynchronous_entry_qualified=False, GET_copyout=False,
                   production_runtime_qualified=False, full_linux_acceptance='HOLD'))
    return raw, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    source, contract = compose()
    abi = (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        SOURCE.write_bytes(source)
        ABI.write_bytes(abi)
    else:
        assert SOURCE.read_bytes() == source and ABI.read_bytes() == abi
    print(json.dumps(dict(source_bytes=len(source), source_sha256=sha(source),
                          exports=EXPORTS, mode='written' if args.write else 'verified')))


if __name__ == '__main__':
    main()
