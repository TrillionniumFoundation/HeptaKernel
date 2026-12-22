#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the complete User-view bridge and bracket it with original NONBLOCK.

This additive caller keeps all original function bodies and imports unchanged.
The old entry becomes local by changing only the export list.  Two ordinary
imports bracket its complete six-word call; no privileged import is invented.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_usercopy_nonblock_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-usercopy-nonblock-v1-abi.json'
PROFILE = 'hepta.hia.program.userviews.v1'
EXPORT = 'native_disk_init_usercopy_nonblock_v1'
PREDECESSOR = 'native_disk_init_usercopy_frame'
BEGIN = 'native_disk_init_nonblock_begin'
END = 'native_disk_init_nonblock_end'
RECORD_AT, RECORD_BYTES = 122816, 64
U64 = (1 << 64) - 1
MAGIC = int.from_bytes(b'UCNBTR01', 'little')
PINS = {
    'src/disk_init_usercopy_frame.hepta': 'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e',
    'compatibility/disk-init-usercopy-frame-abi.json': 'b03ee44342ff27c70595e7bcf9756e733812b7257193ce77eb3e40c0edc19661',
    'src/disk_init_nonblock.hepta': 'bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6',
    'compatibility/disk-init-nonblock-abi.json': '5e65550d4eae3c6b394558433082858f8be172ba2b99f0c124575e7c130333ac',
    'arch/x86_64/disk_init_callback_dispatch_boot.S': '06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8',
    'arch/x86_64/disk_init_boot.ld': '3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf',
    'tools/userviews_contract.py': '69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f',
    'tools/hia_user_views_overlay.py': '1ee46a5e374760c123cf7de04ca92aba83de92b309b112d2f4eff235da998037',
}
EXTRA_IMPORTS = (
    'import ' + BEGIN + '(mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
    'import ' + END + '(mutbuf,mutbuf,u32) -> (u64) effects(read,write,trap)\n'
).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def inputs():
    result = {}
    for name, expected in PINS.items():
        content = (ROOT / name).read_bytes()
        require(sha(content) == expected, 'Pinned predecessor changed: ' + name)
        result[name] = dict(bytes=len(content), sha256=expected)
    return result


class Text:
    def __init__(self):
        self.lines, self.serial = [], 0

    def line(self, value):
        self.lines.append(value)

    def value(self, kind, expression):
        self.serial += 1
        name = 'transport_v' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name

    def const(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def op(self, kind, name, *args):
        return self.value(kind, name + '(' + ','.join(args) + ')')

    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') ' +
                          json.dumps({'function': name}, separators=(',', ':')))

    def read(self, root, at):
        return self.call('u64', 'uc_frame_read_frame', root, self.const(at, 'usize'))

    def write(self, root, at, value):
        return self.call('u32', 'uc_frame_write_word', root, self.const(at, 'usize'), value)

    def record(self, root, at, value):
        return self.write(root, RECORD_AT + at, value)

    def text(self):
        return ('\n'.join(self.lines) + '\n').encode()


def wrapper_body():
    t = Text()
    t.line('fn ' + EXPORT + '(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u64) '
           'effects(privilege,read,write,trap) entry(start)')
    t.line('block start(raw:mutbuf,user:mutbuf,context:mutbuf)')
    checks = [t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', name),
                   t.const(length, 'usize'))
              for name, length in (('raw', 160), ('user', 4096), ('context', 122880))]
    valid = t.op('bool', 'bool.and', t.op('bool', 'bool.and', checks[0], checks[1]), checks[2])
    t.line('  branch ' + valid + ' initialize(raw,user,context) invalid()')
    t.line('block initialize(init_raw:mutbuf,init_user:mutbuf,init_context:mutbuf)')
    t.record('init_context', 0, t.const(MAGIC))
    t.record('init_context', 8, t.const(1))
    t.record('init_context', 16, t.const(0))
    t.record('init_context', 24, t.read('init_raw', 112))
    pending = t.const((-115) & U64)
    for at in (32, 40, 48, 56):
        t.record('init_context', at, pending)
    begin = t.call('u64', BEGIN, 'init_raw', 'init_context')
    t.record('init_context', 32, begin)
    admitted = t.op('bool', 'compare.eq', begin, t.const(0))
    t.line('  branch ' + admitted + ' delegate(init_raw,init_user,init_context) '
           'refused(init_context,' + begin + ')')
    t.line('block delegate(bridge_raw:mutbuf,bridge_user:mutbuf,bridge_context:mutbuf)')
    t.record('bridge_context', 16, t.const(2))
    bridge = t.call('u32', PREDECESSOR, 'bridge_raw', 'bridge_user', 'bridge_context')
    wide = t.value('u64', 'int.cast(' + bridge + ') {"mode":"wrap"}')
    t.record('bridge_context', 40, wide)
    end = t.call('u64', END, 'bridge_raw', 'bridge_context', bridge)
    t.record('bridge_context', 48, end)
    t.record('bridge_context', 56, end)
    t.record('bridge_context', 16, t.const(3))
    t.line('  ret(' + end + ')')
    t.line('block refused(refused_context:mutbuf,refused_status:u64)')
    t.record('refused_context', 56, 'refused_status')
    t.record('refused_context', 16, t.const(1))
    t.line('  ret(refused_status)')
    t.line('block invalid()')
    t.line('  ret(' + t.const((-22) & U64) + ')')
    t.line('end')
    return t.text()


def functions(content):
    rows = re.findall(rb'(^fn (\w+)\([^\n]*\n.*?^end\n)', content, re.M | re.S)
    result = {name.decode(): body for body, name in rows}
    require(len(rows) == len(result) == len(re.findall(rb'^fn ', content, re.M)),
            'Function inventory is incomplete or duplicated')
    return result


def import_contract(content):
    types = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
    effects = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
    result = {}
    for name, parameters, returned, names in re.findall(
            r'^import (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\)$', content.decode(), re.M):
        require(name not in result, 'Duplicate import: ' + name)
        result[name] = dict(parameters=[types[value] for value in parameters.split(',')],
                            result=types[returned], effects=sum(effects[value] for value in names.split(',')),
                            calls=content.count(('"function":"' + name + '"').encode()))
    return result


def compose():
    inputs()
    prior = (ROOT / 'src/disk_init_usercopy_frame.hepta').read_bytes()
    old = ('exports(' + PREDECESSOR + ')\n').encode()
    new = ('exports(' + EXPORT + ')\n').encode() + EXTRA_IMPORTS
    require(prior.count(old) == 1, 'Original export inventory differs')
    retained = prior.replace(old, new, 1)
    require(retained.replace(new, old, 1) == prior, 'Complete retained prefix inverse differs')
    result = retained + wrapper_body()
    before, after = functions(prior), functions(result)
    require(len(before) == 28 and set(after) == set(before) | {EXPORT}, 'Function inventory differs')
    require(all(after[name] == body for name, body in before.items()), 'Original function body changed')
    old_imports, imports = import_contract(prior), import_contract(result)
    require(len(old_imports) == 19 and sum(row['calls'] for row in old_imports.values()) == 35,
            'Original imports differ')
    require(set(imports) == set(old_imports) | {BEGIN, END}, 'New import inventory differs')
    require(all(imports[name] == row for name, row in old_imports.items()), 'Original import changed')
    require(set(after).isdisjoint(imports), 'Internal and imported function names collide')
    calls = set(re.findall(rb'"function":"(\w+)"', result))
    require(calls <= {name.encode() for name in (*after, *imports)}, 'Unresolved local call')
    require(not any(token in result for token in (b'x86.', b'buffer.address', b'borrow.address')),
            'Caller acquired a raw privileged or address operation')
    return result


def contract():
    content = compose()
    prior = (ROOT / 'src/disk_init_usercopy_frame.hepta').read_bytes()
    return dict(
        schema='heptakernel.disk-init-usercopy-nonblock-abi.v1', profile=PROFILE, export=EXPORT,
        source=dict(path=SOURCE.relative_to(ROOT).as_posix(), bytes=len(content), sha256=sha(content)),
        parameters=['mutbuf', 'mutbuf', 'mutbuf'], result='u64', machine_argument_words=6,
        effects=['privilege', 'read', 'write', 'trap'], root_bytes=[160, 4096, 122880],
        pinned_inputs=inputs(), external_imports=import_contract(content),
        predecessor=dict(source='src/disk_init_usercopy_frame.hepta', public_export=PREDECESSOR,
                         retained_local_entry=PREDECESSOR, all_28_function_bodies_byte_exact=True,
                         body_identities={name: dict(bytes=len(body), sha256=sha(body))
                                          for name, body in functions(prior).items()},
                         only_export_list_changed_and_ordinary_imports_added=True,
                         original_privileged_import_whitelist_unchanged=True,
                         original_full_public_object_must_remain_linked=True),
        call_order=[BEGIN, PREDECESSOR, END],
        shape_refusal=dict(status=-22, before_reads_writes_or_provider_calls=True),
        begin_refusal=dict(status='full u64 original begin return', bridge_called=False,
                           end_called=False, observation_record_written=True),
        bridge=dict(result_type='u32', original_full_six_word_call=True,
                    exact_context_bytes=122880, no_substitute_syscall_router=True,
                    receipt_zero_extended_from_actual_u32=True),
        completion=dict(result='full u64 original end return',
                        success_result_equals_zero_extended_bridge=True,
                        normal_bridge_and_end_status=0, exit_bridge_and_end_status=16,
                        error_not_normalized=True, no_added_callback_finish=True,
                        original_default_callback_dispatch_required_exactly_once=True,
                        callback_complete_tls_v4_exit_receipt_incompatible=True,
                        complete_tls_v5_or_later_required_for_future_pair=True),
        observation=dict(offset=RECORD_AT, bytes=RECORD_BYTES, magic_ascii='UCNBTR01', version=1,
                         fields=dict(magic=0, version=8, stage=16, original_syscall_number=24,
                                     begin_return=32, bridge_return=40, end_return=48, final_return=56),
                         stages=dict(initialized=0, begin_refused=1, delegation_started=2,
                                     end_returned=3), uncalled_status=-115,
                         does_not_establish_physical_authority=True,
                         complete_record_written_only_after_exact_shape=True),
        context=dict(original_highest_owned_end=119032, nonblock_interval=[119040, 119200],
                     new_observation_interval=[RECORD_AT, RECORD_AT + RECORD_BYTES],
                     roots_not_resized=True, new_physical_storage_bytes=0,
                     disjoint_reserved_tail_requires_actual_image_binding=True),
        scope=dict(single_default_runtime=True, original_101_objects_retained=True,
                   new_whole_objects=2, intended_total_objects=103,
                   original_default_runtime_root_identity_must_be_bound=True,
                   exclusive_callback_ownership_required=True,
                   no_post_delegate_tls_gate_invented=True, task_pair_roots_bound=False,
                   task_pair_complete_return_integrated=False,
                   host_privileged_calls=0, source_only_runtime_qualified=False,
                   unified_mixed_profile_prelink_claimed=False, full_linux_acceptance='HOLD'))


def check():
    content = compose()
    result = contract()
    require(SOURCE.read_bytes() == content, 'HIA source differs from complete derivation')
    require(ABI.read_bytes() == encoded(result), 'ABI differs from complete derivation')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    content, result = compose(), contract()
    if args.check:
        check()
    else:
        SOURCE.write_bytes(content)
        ABI.write_bytes(encoded(result))
    print(json.dumps(dict(status='PASS', source_sha256=sha(content), source_bytes=len(content),
                          abi_sha256=sha(encoded(result)), preserved_functions=28,
                          new_functions=1, imports=21, external_calls=37)))


if __name__ == '__main__':
    main()
