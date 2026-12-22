#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary, one-shot domain/context/image bootstrap coordinator.

The existing owner, paging and VM state implementations remain the providers.
This module constructs private ordinary bytes; it grants no physical pages and
never activates a table.  A real boot caller must bind every serialized address
to the actual allocation and preserve the complete validated pair provenance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/default_task_domain_bootstrap_v1.hepta'
ABI = ROOT / 'compatibility/default-task-domain-bootstrap-v1-abi.json'
EXPORT = 'native_default_task_domain_bootstrap_v1'
PROFILE = 'hepta.hia.program.disjoint.v1'
MASK = (1 << 64) - 1
BUNDLE_BYTES = 163840
CONTEXT_BYTES = 122880
IMAGE_AT, IMAGE_BYTES = 122880, 24704
RECEIPT_AT, RECEIPT_BYTES = 147584, 128
COPY_AT, GUARD_AT = 151552, 159744
MAGIC = int.from_bytes(b'DBBOOT01', 'little')
PENDING = (-115) & MASK
IMPORTS = (
    ('native_default_task_domain_owner_init', 'readbuf,mutbuf', 'read,write,trap'),
    ('native_default_task_domain_paging_init', 'readbuf,readbuf,mutbuf', 'read,write,trap'),
    ('native_default_task_domain_paging_check', 'readbuf,readbuf,readbuf', 'read,trap'),
    ('native_default_task_domain_vm_state_init', 'readbuf,readbuf,mutbuf', 'read,write,trap'),
    ('native_default_task_domain_vm_state_check', 'readbuf,readbuf', 'read,trap'),
)
PINS = {
    'src/default_task_pool_pair.hepta': 'b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2',
    'compatibility/default-task-pool-pair-abi.json': '72f140c0e877446f1b47ff16a37c369fd7c7f20cd5084778b7b1fae8f8168027',
    'src/default_task_domain_owner.hepta': '7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415',
    'compatibility/default-task-domain-owner-abi.json': 'cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971',
    'src/default_task_domain_owner_v2.hepta': '393f2ec0923032c30679b03d4ed69e4aff86f5eeab73721b116f532066d4b18a',
    'compatibility/default-task-domain-owner-v2-abi.json': '8d70a02b18e9a5b53288d94de9fe867960b551b298c66336cb322be838dcefdb',
    'src/default_task_domain_paging.hepta': '4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f',
    'compatibility/default-task-domain-paging-abi.json': '1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854',
    'src/default_task_domain_vm_state.hepta': '087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e',
    'compatibility/default-task-domain-vm-state-abi.json': 'ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def inputs():
    result = {}
    for name, pin in PINS.items():
        raw = (ROOT / name).read_bytes()
        if pin is not None:
            assert sha(raw) == pin, name
        result[name] = dict(bytes=len(raw), sha256=sha(raw))
    return result


class Text:
    def __init__(self):
        self.lines, self.serial = [], 0

    def line(self, text):
        self.lines.append(text)

    def value(self, kind, expression):
        self.serial += 1
        name = 'dbv' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name

    def const(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def op(self, kind, name, *args):
        return self.value(kind, name + '(' + ','.join(args) + ')')

    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') {"function":"' + name + '"}')

    def read(self, root, at):
        return self.call('u64', 'db1_word', root, self.const(at))

    def put(self, root, at, value):
        return self.call('u64', 'db1_put', root, self.const(at), value)

    def record(self, root, at, value):
        return self.put(root, RECEIPT_AT + at, value)

    def combine(self, rows):
        assert rows
        result = rows[0]
        for row in rows[1:]:
            result = self.op('bool', 'bool.and', result, row)
        return result

    def loan(self, kind, root, at, count):
        return self.op(kind, 'borrow.' + ('mut_range' if kind == 'mutbuf' else 'read_range'),
                       root, self.const(at, 'usize'), self.const(count, 'usize'))

    def end(self, value):
        self.line('  _ = loan.end(' + value + ')')

    def text(self):
        return ('\n'.join(self.lines) + '\n').encode()


def scalar_helpers():
    prior = (ROOT / 'src/default_task_domain_owner.hepta').read_bytes()
    bodies = {}
    for old, new in (('do_word', 'db1_word'), ('do_put', 'db1_put')):
        match = re.search(rb'(?m)^fn ' + old.encode() + rb'\([^\n]*\n[\s\S]*?^end\n', prior)
        assert match is not None, old
        before = match[0]
        after = before.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode(), 1)
        assert after.replace(('fn ' + new + '(').encode(), ('fn ' + old + '(').encode(), 1) == before
        assert b'"function"' not in after
        bodies[new] = (before, after)
    return bodies


def shape():
    t = Text()
    t.line('fn db1_shape(config:readbuf,domain:readbuf,bundle:mutbuf) -> (bool) effects() entry(start)')
    t.line('block start(config:readbuf,domain:readbuf,bundle:mutbuf)')
    checks = [t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', name), t.const(n, 'usize'))
              for name, n in (('config', 64), ('domain', 16384), ('bundle', BUNDLE_BYTES))]
    t.line('  ret(' + t.combine(checks) + ')')
    t.line('end')
    return t.text()


def configuration():
    t = Text()
    t.line('fn db1_config(config:readbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(config:readbuf)')
    w = [t.read('config', at) for at in range(0, 64, 8)]
    zero, page, first, limit = (t.const(v) for v in (0, 4095, 1048576, 6156288))
    end = t.op('u64', 'int.add.wrap', w[6], t.const(BUNDLE_BYTES))
    checks = [t.op('bool', 'compare.eq', w[0], t.const(1)),
              t.op('bool', 'compare.eq', w[1], first),
              t.op('bool', 'compare.gt', w[2], first),
              t.op('bool', 'compare.le', w[2], limit),
              t.op('bool', 'compare.eq', t.op('u64', 'bit.and', w[2], page), zero),
              t.op('bool', 'compare.ge', w[6], first),
              t.op('bool', 'compare.eq', t.op('u64', 'bit.and', w[6], page), zero),
              t.op('bool', 'compare.gt', end, w[6]),
              t.op('bool', 'compare.le', end, w[2]),
              t.op('bool', 'compare.le', w[7], t.const(1))]
    for word, offset in ((3, IMAGE_AT), (4, COPY_AT), (5, GUARD_AT)):
        checks.append(t.op('bool', 'compare.eq', w[word], t.op('u64', 'int.add.wrap', w[6], t.const(offset))))
    t.line('  ret(' + t.combine(checks) + ')')
    t.line('end')
    return t.text()


def byte_helpers():
    return b'''fn db1_empty(bundle:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(bundle:mutbuf)
  first:usize = const() {"value":0}
  jump scan(bundle,first)
block scan(scan_bundle:mutbuf,index:usize)
  limit:usize = const() {"value":163840}
  more:bool = compare.lt(index,limit)
  branch more byte(scan_bundle,index) yes()
block byte(byte_bundle:mutbuf,at:usize)
  value:u8 = buffer.load(byte_bundle,at)
  zero:u8 = const() {"value":0}
  clear:bool = compare.eq(value,zero)
  branch clear advance(byte_bundle,at) no()
block advance(next_bundle:mutbuf,old:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(old,one)
  jump scan(next_bundle,next)
block yes()
  yes_value:bool = const() {"value":true}
  ret(yes_value)
block no()
  no_value:bool = const() {"value":false}
  ret(no_value)
end
fn db1_copy_domain(domain:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(domain:readbuf,bundle:mutbuf)
  first:usize = const() {"value":0}
  jump copy(domain,bundle,first)
block copy(copy_domain:readbuf,copy_bundle:mutbuf,index:usize)
  count:usize = const() {"value":16384}
  more:bool = compare.lt(index,count)
  branch more byte(copy_domain,copy_bundle,index) done()
block byte(byte_domain:readbuf,byte_bundle:mutbuf,at:usize)
  value:u8 = buffer.load(byte_domain,at)
  base:usize = const() {"value":40960}
  to:usize = int.add.wrap(base,at)
  _ = buffer.store(byte_bundle,to,value)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(at,one)
  jump copy(byte_domain,byte_bundle,next)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
'''


def receipt():
    t = Text()
    t.line('fn db1_receipt(config:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,bundle:mutbuf)')
    for at, value in ((8, 1), (16, BUNDLE_BYTES), (24, 1), *[(n, PENDING) for n in range(32, 80, 8)]):
        t.record('bundle', at, t.const(value))
    for at, source in ((80, 56), (88, 48), (96, 24), (104, 32), (112, 40), (120, 16)):
        t.record('bundle', at, t.read('config', source))
    t.record('bundle', 0, t.const(MAGIC))
    t.line('  ret(' + t.const(0) + ')')
    t.line('end')
    t.line('fn db1_result(bundle:mutbuf,at:u64,phase:u64,status:u64) -> (bool) effects(write,trap) entry(start)')
    t.line('block start(bundle:mutbuf,at:u64,phase:u64,status:u64)')
    offset = t.op('u64', 'int.add.wrap', t.const(RECEIPT_AT), 'at')
    t.call('u64', 'db1_put', 'bundle', offset, 'status')
    ok = t.op('bool', 'compare.eq', 'status', t.const(0))
    t.line('  branch ' + ok + ' success(bundle,phase) refused(bundle,status)')
    t.line('block success(ok_bundle:mutbuf,ok_phase:u64)')
    t.record('ok_bundle', 24, 'ok_phase')
    t.line('  ret(' + t.const(True, 'bool') + ')')
    t.line('block refused(bad_bundle:mutbuf,bad_status:u64)')
    t.record('bad_bundle', 72, 'bad_status')
    t.record('bad_bundle', 24, t.const(7))
    t.line('  ret(' + t.const(False, 'bool') + ')')
    t.line('end')
    return t.text()


def calls():
    t = Text()
    for index, (target, _, _) in enumerate(IMPORTS):
        first = 'domain' if index == 0 else 'config'
        t.line('fn db1_call_' + str(index) + '(' + first + ':readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
        t.line('block start(' + first + ':readbuf,bundle:mutbuf)')
        loans = []
        if index == 0:
            loans = [t.loan('mutbuf', 'bundle', 4096, 4640)]
        elif index in (1, 2):
            loans = [t.loan('readbuf', 'bundle', 0, 65600),
                     t.loan('mutbuf' if index == 1 else 'readbuf', 'bundle', IMAGE_AT, IMAGE_BYTES)]
        elif index == 3:
            loans = [t.loan('readbuf', 'bundle', IMAGE_AT, IMAGE_BYTES),
                     t.loan('mutbuf', 'bundle', 0, CONTEXT_BYTES)]
        else:
            loans = [t.loan('readbuf', 'bundle', 0, CONTEXT_BYTES)]
        value = t.call('u64', target, first, *loans)
        for loan in reversed(loans):
            t.end(loan)
        t.line('  ret(' + value + ')')
        t.line('end')
    return t.text()


def preflight():
    t = Text()
    t.line('fn db1_preflight(config:readbuf,domain:readbuf,bundle:mutbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(config:readbuf,domain:readbuf,bundle:mutbuf)')
    value = t.call('bool', 'db1_shape', 'config', 'domain', 'bundle')
    t.line('  branch ' + value + ' config_ok(config,domain,bundle) invalid()')
    t.line('block config_ok(c:readbuf,d:readbuf,b:mutbuf)')
    valid = t.call('bool', 'db1_config', 'c')
    t.line('  branch ' + valid + ' slot(c,d,b) invalid()')
    t.line('block slot(slot_config:readbuf,slot_domain:readbuf,slot_bundle:mutbuf)')
    match = t.op('bool', 'compare.eq', t.read('slot_config', 56), t.read('slot_domain', 16))
    t.line('  branch ' + match + ' empty(slot_config,slot_domain,slot_bundle) scope()')
    t.line('block empty(empty_config:readbuf,empty_domain:readbuf,empty_bundle:mutbuf)')
    clear = t.call('bool', 'db1_empty', 'empty_bundle')
    t.line('  branch ' + clear + ' success() busy()')
    t.line('block success()')
    t.line('  ret(' + t.const(0) + ')')
    for name, status in (('invalid', -22), ('scope', -95), ('busy', -16)):
        t.line('block ' + name + '()')
        t.line('  ret(' + t.const(status & MASK) + ')')
    t.line('end')
    return t.text()


def entry():
    t = Text()
    t.line('fn ' + EXPORT + '(config:readbuf,domain:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,domain:readbuf,bundle:mutbuf)')
    value = t.call('u64', 'db1_preflight', 'config', 'domain', 'bundle')
    admitted = t.op('bool', 'compare.eq', value, t.const(0))
    t.line('  branch ' + admitted + ' begin(config,domain,bundle) refused(' + value + ')')
    t.line('block begin(begin_config:readbuf,begin_domain:readbuf,begin_bundle:mutbuf)')
    t.call('u64', 'db1_receipt', 'begin_config', 'begin_bundle')
    value = t.call('u64', 'db1_call_0', 'begin_domain', 'begin_bundle')
    ok = t.call('bool', 'db1_result', 'begin_bundle', t.const(32), t.const(2), value)
    t.line('  branch ' + ok + ' copy(begin_config,begin_domain,begin_bundle) refused(' + value + ')')
    t.line('block copy(copy_config:readbuf,copy_domain:readbuf,copy_bundle:mutbuf)')
    t.call('u64', 'db1_copy_domain', 'copy_domain', 'copy_bundle')
    t.line('  jump step1(copy_config,copy_bundle)')
    for index in range(1, 5):
        c, b = 'c' + str(index), 'b' + str(index)
        t.line('block step' + str(index) + '(' + c + ':readbuf,' + b + ':mutbuf)')
        value = t.call('u64', 'db1_call_' + str(index), c, b)
        ok = t.call('bool', 'db1_result', b, t.const(32 + 8 * index), t.const(min(2 + index, 5)), value)
        destination = ('step' + str(index + 1) + '(' + c + ',' + b + ')') if index < 4 else ('done(' + b + ')')
        t.line('  branch ' + ok + ' ' + destination + ' refused(' + value + ')')
    t.line('block done(done_bundle:mutbuf)')
    t.record('done_bundle', 72, t.const(0))
    t.record('done_bundle', 24, t.const(6))
    t.line('  ret(' + t.const(0) + ')')
    t.line('block refused(status:u64)')
    t.line('  ret(status)')
    t.line('end')
    return t.text()


def compose():
    inputs()
    header = 'hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n'
    header += ''.join('import ' + name + '(' + params + ') -> (u64) effects(' + effects + ')\n'
                      for name, params, effects in IMPORTS)
    content = (header.encode() + entry() + preflight() + shape() + configuration() + byte_helpers()
               + receipt() + calls() + b''.join(after for _, after in scalar_helpers().values()))
    assert not re.search(rb'\b(?:privilege|atomic)\b|\bx86\.|buffer\.address|borrow\.address', content)
    names = re.findall(rb'(?m)^fn (\w+)\(', content)
    assert len(names) == len(set(names))
    for name, _, _ in IMPORTS:
        assert content.count(('"function":"' + name + '"').encode()) == 1
    return content


def contract():
    content = compose()
    return dict(schema='heptakernel.default-task-domain-bootstrap-abi.v1',
        source=dict(path=SOURCE.relative_to(ROOT).as_posix(), bytes=len(content), sha256=sha(content)),
        profile=PROFILE, export=EXPORT, parameters=['readbuf', 'readbuf', 'mutbuf'], result='u64',
        effects=['read', 'write', 'trap'], machine_argument_words=6, root_bytes=[64, 16384, BUNDLE_BYTES],
        pinned_inputs=inputs(),
        provider_selection=dict(owner='explicit complete owner v2 object',
            paging='complete original initial paging object', vm='complete original VM-state object',
            original_v1_owner_reference_preserved=True, owner_v1_contract_not_reissued_for_v2=True,
            owner_v2_exports_equal_v1=True, caller_paging_vm_sources_not_rewritten=True),
        imports=[dict(name=n, parameters=p.split(','), effects=e.split(','), calls=1) for n, p, e in IMPORTS],
        bundle=dict(bytes=BUNDLE_BYTES, context=[0, CONTEXT_BYTES], owner=[4096, 4640],
            domain=[40960, 16384], paging_image=[IMAGE_AT, IMAGE_BYTES], receipt=[RECEIPT_AT, RECEIPT_BYTES],
            padding=[RECEIPT_AT + RECEIPT_BYTES, COPY_AT - RECEIPT_AT - RECEIPT_BYTES],
            copy=[COPY_AT, 8192], guard=[GUARD_AT, 4096],
            copy_guard_padding_and_vfs_tail_remain_zero=True),
        config=dict(bytes=64, original_paging_config_retained=True, version=1, resident_start=1048576,
            resident_end_max=6156288, whole_bundle_inside_resident=True, aligned_bundle_base=True,
            relative_physical_fields={'context': 0, 'image': IMAGE_AT, 'copy': COPY_AT, 'guard': GUARD_AT},
            exact_selected_slot_equality=True, scalar_addresses_are_not_pointer_authentication=True),
        preflight_order=['all exact shapes', 'complete config and whole-bundle extents',
            'config slot equals domain slot', 'all163840 private bytes zero'],
        ordinary_call_order=[n for n, _, _ in IMPORTS],
        after_owner_success='copy all16384 exact domain bytes to context+40960',
        receipt=dict(magic_ascii='DBBOOT01', version=1, offset=RECEIPT_AT, bytes=RECEIPT_BYTES,
            fields={'magic': 0, 'version': 8, 'bundle_bytes': 16, 'phase': 24, 'owner_return': 32,
                'paging_init_return': 40, 'paging_check_return': 48, 'vm_init_return': 56,
                'vm_check_return': 64, 'final_return': 72, 'slot': 80, 'context_base': 88,
                'image_base': 96, 'copy_base': 104, 'guard_base': 112, 'resident_end': 120},
            phases={'owner_pending': 1, 'owner_initialized': 2, 'paging_initialized': 3,
                'paging_checked': 4, 'vm_initialized': 5, 'ready': 6, 'failed': 7},
            uncalled_status=-115, all_provider_statuses_full_u64=True,
            final_zero_written_before_ready_phase=True, successful_receipt_not_physical_authority=True),
        refusal=dict(shape_or_config=-22, slot=-95, nonzero_bundle=-16,
            provider='complete original u64 unchanged', first_three_admissions_write_nothing=True,
            provider_refusal_keeps_exact_private_partial_effects=True, retry_failed_or_ready_bundle=-16),
        derived_helpers={name: dict(original_function={'db1_word':'do_word','db1_put':'do_put'}[name],
            original_bytes=len(before), original_sha256=sha(before), derived_bytes=len(after),
            derived_sha256=sha(after), only_definition_renamed=True)
            for name, (before, after) in scalar_helpers().items()},
        scope=dict(ordinary_metadata_and_table_bytes_only=True, complete_pair_validation_external=True,
            original_genuine_boot_provenance_external=True, cross_task_disjointness_external=True,
            actual_bundle_pointer_binding_external=True, single_BSP_exclusion_external=True,
            old_HKUSR001_and_legacy_context_unchanged=True, physical_page_reads=0, physical_page_writes=0,
            hardware_table_activations=0, physical_ownership_grants=0, full_linux_acceptance='HOLD'),
        stack_policy=dict(bytes=65536, multiplier=3, reserve=4096, complete_graph_required=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    content, abi = compose(), encoded(contract())
    if args.write:
        SOURCE.write_bytes(content)
        ABI.write_bytes(abi)
    else:
        assert SOURCE.read_bytes() == content
        assert ABI.read_bytes() == abi
    print(json.dumps(dict(status='AUTHORED' if args.write else 'CHECKED',
        source_bytes=len(content), source_sha256=sha(content), abi_sha256=sha(abi))))


if __name__ == '__main__':
    main()
