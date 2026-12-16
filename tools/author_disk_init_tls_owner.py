#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary, exclusive-owner TLS transaction state machine in HIA."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_tls_owner.hepta'
ABI = ROOT / 'compatibility/disk-init-tls-owner-abi.json'
PLANNER = ROOT / 'src/disk_init_arch_prctl_plan.hepta'
PLANNER_SHA = 'bb76c87937f7f7d1238c7ffadae50fa614c6f6cfc0c782f746614cb85d882b62'
PROVIDER = 'native_disk_init_arch_prctl_validate'
EXPORTS = tuple('native_disk_init_tls_' + name for name in
                ('initialize', 'begin', 'validate', 'complete'))
MASK = (1 << 64) - 1
PHASES = {'IDLE': 0, 'PENDING': 1, 'COMPLETE': 2, 'FAILED': 3}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Text:
    def __init__(self):
        self.lines = []
        self.serial = 0

    def line(self, value):
        self.lines.append(value)

    def value(self, kind, expression):
        self.serial += 1
        name = 'tls_v' + str(self.serial)
        self.line(f'  {name}:{kind} = {expression}')
        return name

    def c(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def op(self, kind, name, *args):
        return self.value(kind, name + '(' + ','.join(args) + ')')

    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') {"function":"' + name + '"}')

    def read(self, root, at):
        return self.call('u64', 'tls_read', root, self.c(at, 'usize') if isinstance(at, int) else at)

    def write(self, root, at, value):
        return self.call('u32', 'tls_write', root,
                         self.c(at, 'usize') if isinstance(at, int) else at, value)

    def eq(self, value, number):
        return self.op('bool', 'compare.eq', value, self.c(number))

    def all(self, *values):
        result = values[0]
        for value in values[1:]:
            result = self.op('bool', 'bool.and', result, value)
        return result

    def either(self, left, right):
        return self.op('bool', 'bool.or', left, right)

    def ret(self, value):
        self.line('  ret(' + value + ')')

    def result(self, label, number):
        self.line('block ' + label + '()')
        self.ret(self.c(number & MASK))

    def fn(self, name, args, result='u64', effects='read,trap'):
        self.line(f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)')
        self.line(f'block start({args})')

    def shape(self, roots, accepted):
        checks = [self.op('bool', 'compare.eq', self.op('usize', 'buffer.len', name),
                          self.c(size, 'usize')) for name, size in roots]
        self.line('  branch ' + self.all(*checks) + ' ' + accepted + ' invalid()')

    def view(self, root, at, size):
        return self.op('readbuf', 'borrow.read_range', root,
                       self.c(at, 'usize'), self.c(size, 'usize'))

    def end(self, *views):
        for view in views:
            self.line('  _ = loan.end(' + view + ')')

    def bytes(self):
        return ('\n'.join(self.lines) + '\n').encode()


def initialize(t):
    t.fn(EXPORTS[0], 'binding:readbuf,snapshot:readbuf,owner:mutbuf', effects='read,write,trap')
    t.shape((('binding', 64), ('snapshot', 32), ('owner', 320)), 'check(binding,snapshot,owner)')
    t.line('block check(cb:readbuf,cs:readbuf,co:mutbuf)')
    valid = t.call('bool', 'tls_binding_valid', 'cb')
    generation = t.eq(t.read('cb', 40), 0)
    selectors = [t.op('bool', 'compare.le', t.read('cs', at), t.c(65535)) for at in (16, 24)]
    t.line('  branch ' + t.all(valid, generation, *selectors) + ' empty(cb,cs,co) invalid()')
    t.line('block empty(eb:readbuf,es:readbuf,eo:mutbuf)')
    view = t.op('readbuf', 'borrow.read', 'eo')
    empty = t.call('bool', 'tls_zero', view)
    t.end(view)
    t.line('  branch ' + empty + ' publish(eb,es,eo) busy()')
    t.line('block publish(pb:readbuf,ps:readbuf,po:mutbuf)')
    for src, dst in ((8, 16), (16, 24), (24, 32), (32, 40), (48, 56)):
        t.write('po', dst, t.read('pb', src))
    for index in range(4):
        t.write('po', 64 + 8 * index, t.read('ps', 8 * index))
    t.write('po', 0, t.c(1))
    t.ret(t.c(0))
    t.result('invalid', -22)
    t.result('busy', -16)
    t.line('end')


def begin(t):
    t.fn(EXPORTS[1], 'binding:readbuf,material:readbuf,owner:mutbuf', effects='read,write,trap')
    t.shape((('binding', 64), ('material', 208), ('owner', 320)), 'check(binding,material,owner)')
    t.line('block check(cb:readbuf,cm:readbuf,co:mutbuf)')
    view = t.op('readbuf', 'borrow.read', 'co')
    status = t.call('u64', 'tls_begin_check', 'cb', 'cm', view)
    t.end(view)
    t.line('  branch ' + t.eq(status, 0) + ' publish(cb,cm,co) refused(' + status + ')')
    t.line('block publish(pb:readbuf,pm:readbuf,po:mutbuf)')
    generation = t.op('u64', 'int.add.wrap', t.read('pb', 40), t.c(1))
    t.call('u32', 'tls_material_copy', 'pm', 'po')
    t.write('po', 304, t.c(MASK - 114))  # -EINPROGRESS, separate from the canonical plan.
    t.write('po', 48, generation)
    t.write('po', 8, t.c(PHASES['PENDING']))
    t.ret(t.c(0))
    t.line('block refused(refused_status:u64)')
    t.ret('refused_status')
    t.result('invalid', -22)
    t.line('end')


def validate(t):
    t.fn(EXPORTS[2], 'binding:readbuf,material:readbuf,owner:readbuf')
    t.shape((('binding', 64), ('material', 208), ('owner', 320)), 'check(binding,material,owner)')
    t.line('block check(cb:readbuf,cm:readbuf,co:readbuf)')
    t.ret(t.call('u64', 'tls_pending_check', 'cb', 'cm', 'co'))
    t.result('invalid', -22)
    t.line('end')


def complete(t):
    t.fn(EXPORTS[3], 'evidence:readbuf,material:readbuf,owner:mutbuf', effects='read,write,trap')
    t.shape((('evidence', 200), ('material', 208), ('owner', 320)), 'check(evidence,material,owner)')
    t.line('block check(ce:readbuf,cm:readbuf,co:mutbuf)')
    binding = t.view('ce', 0, 64)
    owner = t.op('readbuf', 'borrow.read', 'co')
    status = t.call('u64', 'tls_pending_check', binding, 'cm', owner)
    t.end(owner, binding)
    t.line('  branch ' + t.eq(status, 0) + ' result(ce,cm,co) refused(' + status + ')')
    t.line('block result(re:readbuf,rm:readbuf,ro:mutbuf)')
    returned = t.read('re', 192)
    t.line('  branch ' + t.eq(returned, 0) + ' receipt(re,rm,ro) failed(ro,' + returned + ')')
    t.line('block receipt(pe:readbuf,pm:readbuf,po:mutbuf)')
    valid = t.call('bool', 'tls_receipt_matches', 'pe', 'pm')
    mismatch = t.c(MASK - 4)
    t.line('  branch ' + valid + ' commit(pm,po) failed(po,' + mismatch + ')')
    t.line('block commit(fm:readbuf,fo:mutbuf)')
    for index in range(4):
        t.write('fo', 64 + 8 * index, t.read('fm', 128 + 8 * index))
    t.write('fo', 304, t.c(0))
    t.write('fo', 8, t.c(PHASES['COMPLETE']))
    t.ret(t.c(0))
    t.line('block failed(failed_owner:mutbuf,failed_result:u64)')
    t.write('failed_owner', 304, 'failed_result')
    t.write('failed_owner', 8, t.c(PHASES['FAILED']))
    t.ret('failed_result')
    t.line('block refused(refused_status:u64)')
    t.ret('refused_status')
    t.result('invalid', -22)
    t.line('end')


def binding_valid(t):
    t.fn('tls_binding_valid', 'binding:readbuf', result='bool')
    checks = [t.eq(t.read('binding', 0), 1), t.eq(t.read('binding', 56), 0)]
    for at in (8, 16, 32):
        checks.append(t.op('bool', 'compare.gt', t.read('binding', at), t.c(0)))
    t.ret(t.all(*checks))
    t.line('end')


def identity(t):
    t.fn('tls_identity', 'binding:readbuf,owner:readbuf')
    checks = [t.call('bool', 'tls_binding_valid', 'binding'),
              t.eq(t.read('owner', 0), 1), t.eq(t.read('owner', 312), 0)]
    for at in (80, 88):
        checks.append(t.op('bool', 'compare.le', t.read('owner', at), t.c(65535)))
    t.line('  branch ' + t.all(*checks) + ' match(binding,owner) invalid()')
    t.line('block match(mb:readbuf,mo:readbuf)')
    checks = [t.op('bool', 'compare.eq', t.read('mb', src), t.read('mo', dst))
              for src, dst in ((8, 16), (16, 24), (24, 32), (32, 40), (40, 48), (48, 56))]
    t.line('  branch ' + t.all(*checks) + ' matched() stale()')
    t.result('matched', 0)
    t.result('invalid', -22)
    t.result('stale', -116)
    t.line('end')


def material_check(t):
    t.fn('tls_material_check', 'material:readbuf')
    request = t.view('material', 0, 16)
    snapshot = t.view('material', 16, 32)
    plan = t.view('material', 48, 160)
    result = t.call('u64', PROVIDER, request, snapshot, plan)
    t.end(plan, snapshot, request)
    t.line('  branch ' + t.eq(result, 0) + ' set_check(material) refused(' + result + ')')
    t.line('block set_check(sm:readbuf)')
    action = t.read('sm', 64)
    is_set = t.either(t.eq(action, 1), t.eq(action, 2))
    t.line('  branch ' + is_set + ' admitted(sm) unsupported()')
    t.line('block admitted(am:readbuf)')
    planned = t.read('am', 72)
    t.line('  branch ' + t.eq(planned, 0) + ' pending(am) refused(' + planned + ')')
    t.line('block pending(pm:readbuf)')
    pending = t.all(t.eq(t.read('pm', 192), 1), t.eq(t.read('pm', 200), 0))
    t.line('  branch ' + pending + ' okay() stale()')
    t.result('okay', 0)
    t.result('unsupported', -95)
    t.result('stale', -116)
    t.line('block refused(refused_status:u64)')
    t.ret('refused_status')
    t.line('end')


def cache_matches(t):
    t.fn('tls_cache_matches', 'material:readbuf,owner:readbuf', result='bool')
    checks = [t.op('bool', 'compare.eq', t.read('material', 16 + 8 * i),
                   t.read('owner', 64 + 8 * i)) for i in range(4)]
    t.ret(t.all(*checks))
    t.line('end')


def begin_check(t):
    t.fn('tls_begin_check', 'binding:readbuf,material:readbuf,owner:readbuf')
    identity_status = t.call('u64', 'tls_identity', 'binding', 'owner')
    t.line('  branch ' + t.eq(identity_status, 0) +
           ' phase(binding,material,owner) refused(' + identity_status + ')')
    t.line('block phase(pb:readbuf,pm:readbuf,po:readbuf)')
    phase = t.read('po', 8)
    t.line('  branch ' + t.eq(phase, PHASES['PENDING']) + ' busy() failed_check(pb,pm,po,' + phase + ')')
    t.line('block failed_check(fb:readbuf,fm:readbuf,fo:readbuf,fp:u64)')
    t.line('  branch ' + t.eq('fp', PHASES['FAILED']) + ' failed() state(fb,fm,fo,fp)')
    t.line('block state(sb:readbuf,sm:readbuf,so:readbuf,sp:u64)')
    idle = t.all(t.eq('sp', PHASES['IDLE']), t.eq(t.read('so', 48), 0))
    complete = t.all(t.eq('sp', PHASES['COMPLETE']),
                     t.op('bool', 'compare.gt', t.read('so', 48), t.c(0)))
    allowed = t.all(t.either(idle, complete), t.eq(t.read('so', 304), 0))
    t.line('  branch ' + allowed + ' generation(sb,sm,so) invalid()')
    t.line('block generation(gb:readbuf,gm:readbuf,go:readbuf)')
    exhausted = t.eq(t.read('gb', 40), MASK)
    t.line('  branch ' + exhausted + ' overflow() plan(gm,go)')
    t.line('block plan(qm:readbuf,qo:readbuf)')
    planned = t.call('u64', 'tls_material_check', 'qm')
    t.line('  branch ' + t.eq(planned, 0) + ' cache(qm,qo) refused(' + planned + ')')
    t.line('block cache(cm:readbuf,co:readbuf)')
    cache = t.call('bool', 'tls_cache_matches', 'cm', 'co')
    t.line('  branch ' + cache + ' okay() stale()')
    for label, value in (('okay', 0), ('busy', -16), ('failed', -5),
                         ('invalid', -22), ('overflow', -75), ('stale', -116)):
        t.result(label, value)
    t.line('block refused(refused_status:u64)')
    t.ret('refused_status')
    t.line('end')


def pending_check(t):
    t.fn('tls_pending_check', 'binding:readbuf,material:readbuf,owner:readbuf')
    identity_status = t.call('u64', 'tls_identity', 'binding', 'owner')
    t.line('  branch ' + t.eq(identity_status, 0) +
           ' phase(material,owner) refused(' + identity_status + ')')
    t.line('block phase(pm:readbuf,po:readbuf)')
    pending = t.all(t.eq(t.read('po', 8), PHASES['PENDING']),
                    t.op('bool', 'compare.gt', t.read('po', 48), t.c(0)),
                    t.eq(t.read('po', 304), MASK - 114))
    t.line('  branch ' + pending + ' plan(pm,po) stale()')
    t.line('block plan(qm:readbuf,qo:readbuf)')
    checked = t.call('u64', 'tls_material_check', 'qm')
    t.line('  branch ' + t.eq(checked, 0) + ' frozen(qm,qo) refused(' + checked + ')')
    t.line('block frozen(fm:readbuf,fo:readbuf)')
    stored = t.view('fo', 96, 208)
    equal = t.call('bool', 'tls_equal', 'fm', stored)
    t.end(stored)
    cache = t.call('bool', 'tls_cache_matches', 'fm', 'fo')
    t.line('  branch ' + t.all(equal, cache) + ' okay() stale()')
    t.result('okay', 0)
    t.result('stale', -116)
    t.line('block refused(refused_status:u64)')
    t.ret('refused_status')
    t.line('end')


def receipt_matches(t):
    t.fn('tls_receipt_matches', 'evidence:readbuf,material:readbuf', result='bool')
    checks = []
    # Every word of the current receipt is checked, including both active-GS observations.
    for i, origin in enumerate((('literal', 1), ('literal', 2), ('material', 56),
                                ('material', 184), ('material', 8),
                                ('material', 16), ('material', 24),
                                ('material', 32), ('material', 40),
                                ('evidence', 48), ('material', 128),
                                ('material', 136), ('material', 144),
                                ('material', 152), ('evidence', 48), ('literal', 0))):
        kind, value = origin
        expected = t.c(value) if kind == 'literal' else t.read(kind, value)
        checks.append(t.op('bool', 'compare.eq', t.read('evidence', 64 + 8 * i), expected))
    t.ret(t.all(*checks))
    t.line('end')


def memory_helpers(t):
    t.fn('tls_zero', 'root:readbuf', result='bool')
    t.line('  jump loop(root,' + t.c(0, 'usize') + ')')
    t.line('block loop(lr:readbuf,li:usize)')
    more = t.op('bool', 'compare.lt', 'li', t.op('usize', 'buffer.len', 'lr'))
    t.line('  branch ' + more + ' word(lr,li) yes()')
    t.line('block word(wr:readbuf,wi:usize)')
    zero = t.eq(t.read('wr', 'wi'), 0)
    following = t.op('usize', 'int.add.wrap', 'wi', t.c(8, 'usize'))
    t.line('  branch ' + zero + ' loop(wr,' + following + ') no()')
    t.line('block yes()'); t.ret(t.c(True, 'bool'))
    t.line('block no()'); t.ret(t.c(False, 'bool'))
    t.line('end')

    t.fn('tls_equal', 'left:readbuf,right:readbuf', result='bool')
    t.line('  jump loop(left,right,' + t.c(0, 'usize') + ')')
    t.line('block loop(ll:readbuf,lr:readbuf,li:usize)')
    more = t.op('bool', 'compare.lt', 'li', t.c(208, 'usize'))
    t.line('  branch ' + more + ' word(ll,lr,li) yes()')
    t.line('block word(wl:readbuf,wr:readbuf,wi:usize)')
    equal = t.op('bool', 'compare.eq', t.read('wl', 'wi'), t.read('wr', 'wi'))
    following = t.op('usize', 'int.add.wrap', 'wi', t.c(8, 'usize'))
    t.line('  branch ' + equal + ' loop(wl,wr,' + following + ') no()')
    t.line('block yes()'); t.ret(t.c(True, 'bool'))
    t.line('block no()'); t.ret(t.c(False, 'bool'))
    t.line('end')

    t.fn('tls_material_copy', 'material:readbuf,owner:mutbuf', result='u32', effects='read,write,trap')
    t.line('  jump loop(material,owner,' + t.c(0, 'usize') + ')')
    t.line('block loop(lm:readbuf,lo:mutbuf,li:usize)')
    more = t.op('bool', 'compare.lt', 'li', t.c(208, 'usize'))
    t.line('  branch ' + more + ' word(lm,lo,li) done()')
    t.line('block word(wm:readbuf,wo:mutbuf,wi:usize)')
    at = t.op('usize', 'int.add.wrap', 'wi', t.c(96, 'usize'))
    t.write('wo', at, t.read('wm', 'wi'))
    following = t.op('usize', 'int.add.wrap', 'wi', t.c(8, 'usize'))
    t.line('  jump loop(wm,wo,' + following + ')')
    t.line('block done()'); t.ret(t.c(0, 'u32'))
    t.line('end')


def compose():
    original = PLANNER.read_bytes()
    assert sha(original) == PLANNER_SHA
    helpers = {name.decode(): body for body, name in re.findall(
        rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', original, re.M | re.S)}
    t = Text()
    t.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    t.line('exports(' + ','.join(EXPORTS) + ')')
    t.line('import ' + PROVIDER + '(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)')
    for generate in (initialize, begin, validate, complete, binding_valid, identity,
                     material_check, cache_matches, begin_check, pending_check,
                     receipt_matches, memory_helpers):
        generate(t)
    source = t.bytes()
    retained = {}
    for before, after in (('ap_read', 'tls_read'), ('ap_write', 'tls_write')):
        body = helpers[before]
        source += body.replace(before.encode(), after.encode())
        retained[after] = {'source_function': before, 'bytes': len(body), 'sha256': sha(body),
                           'only_function_name_renamed': True}
    contract = {
        'schema': 'heptakernel.disk-init-tls-owner-abi.v1',
        'source': str(SOURCE.relative_to(ROOT)), 'source_sha256': sha(source),
        'profile': 'hepta.hia.program.disjoint.v1', 'word_bytes': 8,
        'byte_order': 'little-endian', 'exports': [
            {'name': name, 'parameters': ['readbuf', 'readbuf', 'readbuf' if i == 2 else 'mutbuf'],
             'root_bytes': sizes, 'result': 'u64', 'effect_bits': 10 if i == 2 else 14}
            for i, (name, sizes) in enumerate(zip(EXPORTS, ([64, 32, 320], [64, 208, 320],
                                                          [64, 208, 320], [200, 208, 320])))],
        'imports': [{'name': PROVIDER, 'parameters': ['readbuf'] * 3,
                     'root_bytes': [16, 32, 160], 'result': 'u64', 'effect_bits': 10}],
        'binding_words': ['version', 'task', 'incarnation', 'cpu', 'ownership_epoch',
                          'expected_generation', 'active_kernel_gs', 'reserved_zero'],
        'material': {'bytes': 208, 'request': [0, 16], 'snapshot': [16, 32], 'plan': [48, 160]},
        'owner': {'bytes': 320, 'fields': {'version': 0, 'phase': 8, 'task': 16,
                  'incarnation': 24, 'cpu': 32, 'ownership_epoch': 40, 'generation': 48,
                  'active_kernel_gs': 56, 'cached_snapshot': [64, 32],
                  'frozen_material': [96, 208], 'last_status': 304, 'reserved_zero': 312},
                  'phases': PHASES, 'generation_wrap_allowed': False},
        'completion_evidence': {'bytes': 200, 'binding': [0, 64], 'receipt': [64, 128],
                                'full_u64_provider_return': 192},
        'statuses': {'success': 0, 'invalid_shape_or_format': -22, 'busy': -16,
                     'stale_identity_material_or_phase': -116, 'generation_exhausted': -75,
                     'unsupported_GET': -95, 'SET_base_denied': -1,
                     'failed_owner_or_receipt_mismatch': -5,
                     'pending_last_status': -115, 'unsupported_original_option': 1},
        'original_planner': {'source': str(PLANNER.relative_to(ROOT)), 'sha256': PLANNER_SHA,
                             'complete_provider_object_preserved': True,
                             'canonical_plan_mutated': False},
        'retained_helpers': retained,
        'graph': {'objects': 2, 'ordinary_contract': 1, 'abi_records': 7,
                  'external_relocations': 1, 'native_gate_capacity': 24},
        'rules': {'initialize_requires_entire_zero_owner': True,
                  'begin_requires_snapshot_equal_cached_authoritative_snapshot': True,
                  'begin_checks_original_validator': True,
                  'every_complete_receipt_word_checked': True,
                  'full_u64_zero_provider_return_required': True,
                  'nonzero_provider_result_ignores_old_receipt': True,
                  'complete_or_failed_consumes_generation_once': True,
                  'failed_owner_requires_external_recovery': True,
                  'canonical_plan_pending_words_immutable': True},
        'external_preconditions': [
            'The three declared roots are fully allocated, pairwise disjoint and exclusively owned.',
            'The caller authenticates the current task/incarnation/CPU/ownership epoch and active kernel GS.',
            'Initialization uses an authoritative complete hardware snapshot, including hidden selector bases.',
            'One owner excludes migration, scheduling, reentrancy and conflicting updates for the full transaction.',
            'The validated material remains immutable from begin through the actual provider and completion.',
            'Completion receives the actual current invocation return and receipt, not caller-invented evidence.',
            'No asynchronous or partial-store observers are admitted; publication is bytewise ordinary HIA.',
            'Any failed completion prevents runtime return until separate recovery proves hardware/task consistency.'
        ],
        'scope': {'ordinary_data_only': True, 'SET_FS_and_SET_GS': True,
                  'physical_task_authentication': False, 'hardware_access': False,
                  'GET_copyout': False, 'concurrent_atomic_ownership': False,
                  'fault_recovery': False, 'default_syscall_158': False,
                  'runtime_qualified': False, 'full_linux_acceptance': 'HOLD'}
    }
    return source, contract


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
        assert SOURCE.read_bytes() == source
        assert ABI.read_bytes() == abi
    print(json.dumps({'source_bytes': len(source), 'source_sha256': sha(source),
                      'exports': EXPORTS, 'mode': 'written' if args.write else 'verified'}))


if __name__ == '__main__':
    main()
