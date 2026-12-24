#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the HIA whole-call directory dispatcher without machine-code emission.

All complete functions of the original whole-call module are retained.  The
new entry supplies its former transport loop and borrows two disjoint views
of one context, so its three-root interface still occupies six registers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Whole-call dispatcher author requires assertions')

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/ext2_dir_whole_call_dispatch_v1.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-whole-call-dispatch-v1-abi.json'
BASE = ROOT / 'src/ext2_dir_whole_call.hepta'
BASE_ABI = ROOT / 'compatibility/native-ext2-dir-whole-call-abi.json'
ENUMERATION = ROOT / 'src/ext2_dir_owned_enumeration.hepta'
PROFILE = 'hepta.hia.program.userviews.v1'
EXPORTS = ('native_ext2_dir_whole_call_dispatch_v1',)
SYSTEM_BYTES, RAW_BYTES, OWNER_BYTES = 122880, 160, 1336192
CONTEXT_BYTES = SYSTEM_BYTES + RAW_BYTES
MAX_PROBES = 1024
U64 = (1 << 64) - 1
PINS = {
    'src/ext2_dir_whole_call.hepta':
        (138316, 'b399ae8ee997ced67d84bfba4313dbe42b188cb4c4d15618ea19bee8eba9c8e4'),
    'compatibility/native-ext2-dir-whole-call-abi.json':
        (5164, '42d47ed27616c7317860dac5cab97bbd3999719b6804d8d80e8ba19490b17ade'),
    'src/ext2_dir_owned_enumeration.hepta':
        (50207, '30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc'),
}
IMPORTS = {
    'native_ext2_dir_owned_field_plan_v2': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_usercopy_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_usercopy': ([6, 6, 7], 1, 30, 1),
    'native_ext2_dir_owned_probe': ([6, 7, 7], 1, 14, 1),
    'native_ext2_dir_owned_replay': ([6, 7, 7], 1, 14, 1),
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def functions(source):
    matches = list(re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', source, re.M | re.S))
    result = {match.group(1): match.group(0) for match in matches}
    if len(result) != len(matches):
        raise ValueError('Duplicate HIA function')
    return result


class Text:
    """Small deterministic source writer; names are function-wide SSA values."""

    def __init__(self):
        self.lines = []
        self.serial = 0

    def block(self, name, fields=''):
        fields = fields.split(',') if fields else []
        names = [name + '_' + field.split(':')[0] for field in fields]
        self.lines.append('block ' + name + '(' + ','.join(
            value + ':' + field.split(':')[1] for value, field in zip(names, fields)) + ')')
        return names

    def function(self, name, fields, effects='privilege,read,write,trap'):
        self.serial = 0
        self.lines.append('fn ' + name + '(' + ','.join(
            'start_' + field for field in fields.split(',')) +
            ') -> (u64) effects(' + effects + ') entry(start)')
        return self.block('start', fields)

    def op(self, kind, expression):
        name = 'v' + str(self.serial)
        self.serial += 1
        self.lines.append('  ' + name + ':' + kind + ' = ' + expression)
        return name

    def const(self, value, kind='u64'):
        return self.op(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def calc(self, operation, arguments, kind='u64'):
        return self.op(kind, operation + '(' + ','.join(arguments) + ')')

    def call(self, name, arguments):
        return self.op('u64', 'call(' + ','.join(arguments) + ') {"function":"' + name + '"}')

    def compare(self, operation, left, right):
        return self.calc('compare.' + operation, [left, right], 'bool')

    def branch(self, condition, yes, yes_args, no, no_args):
        self.lines.append('  branch ' + condition + ' ' + yes + '(' + ','.join(yes_args) +
                          ') ' + no + '(' + ','.join(no_args) + ')')

    def jump(self, name, arguments):
        self.lines.append('  jump ' + name + '(' + ','.join(arguments) + ')')

    def ret(self, value):
        self.lines.append('  ret(' + value + ')')

    def end(self):
        self.lines.append('end')

    def loan(self, root, offset, size):
        return self.calc('borrow.mut_range', [root, self.const(offset, 'usize'),
                        self.const(size, 'usize')], 'mutbuf')

    def endloans(self, *loans):
        for loan in reversed(loans):
            self.lines.append('  _ = loan.end(' + loan + ')')


def helpers(h):
    # Static siblings, [0,122880) and [122880,123040), have no overlap.  The
    # context is not passed alongside either active child.  Every loan is ended
    # before return; no loan or pointer escapes these four internal functions.
    for suffix, target in (('begin', 'native_ext2_dir_whole_call_begin'),
                           ('copy', 'native_ext2_dir_whole_call_copy')):
        context, owner = h.function('whole_dispatch_v1_' + suffix,
                                    'context:mutbuf,owner:mutbuf')
        system = h.loan(context, 0, SYSTEM_BYTES)
        raw = h.loan(context, SYSTEM_BYTES, RAW_BYTES)
        result = h.call(target, [raw, system, owner])
        h.endloans(system, raw)
        h.ret(result)
        h.end()
    for suffix, target in (('probe', 'native_ext2_dir_owned_probe'),
                           ('replay', 'native_ext2_dir_owned_replay')):
        image, context, owner = h.function('whole_dispatch_v1_' + suffix,
            'image:readbuf,context:mutbuf,owner:mutbuf', 'read,write,trap')
        system = h.loan(context, 0, SYSTEM_BYTES)
        result = h.call(target, [image, owner, system])
        h.endloans(system)
        h.ret(result)
        h.end()


def dispatch(h):
    roots = 'image:readbuf,context:mutbuf,owner:mutbuf'
    counted = roots + ',probes:u64'
    status_roots = counted + ',status:u64'
    image, context, owner = h.function(EXPORTS[0], roots)
    cn = h.calc('buffer.len', [context], 'usize')
    on = h.calc('buffer.len', [owner], 'usize')
    shape = h.calc('bool.and', [
        h.compare('eq', cn, h.const(CONTEXT_BYTES, 'usize')),
        h.compare('eq', on, h.const(OWNER_BYTES, 'usize'))], 'bool')
    h.branch(shape, 'begin', [image, context, owner], 'invalid', [])

    image, context, owner = h.block('begin', roots)
    result = h.call('whole_dispatch_v1_begin', [context, owner])
    ready = h.compare('eq', result, h.const(1))
    zero = h.const(0)
    h.branch(ready, 'next', [image, context, owner, zero], 'begin_refused', [result])

    status, = h.block('begin_refused', 'status:u64')
    negative = h.compare('ge', status, h.const(1 << 63))
    h.branch(negative, 'returned', [status], 'protocol_error', [])

    image, context, owner, probes = h.block('next', counted)
    allowed = h.compare('lt', probes, h.const(MAX_PROBES))
    h.branch(allowed, 'probe', [image, context, owner, probes], 'exhausted', [])

    image, context, owner, probes = h.block('probe', counted)
    result = h.call('whole_dispatch_v1_probe', [image, context, owner])
    admitted = h.compare('le', result, h.const(1))
    advanced = h.calc('int.add.wrap', [probes, h.const(1)])
    h.branch(admitted, 'copy', [image, context, owner, advanced], 'protocol_error', [])

    image, context, owner, probes = h.block('copy', counted)
    result = h.call('whole_dispatch_v1_copy', [context, owner])
    complete = h.compare('eq', result, h.const(0))
    h.branch(complete, 'complete', [], 'copy_action', [image, context, owner, probes, result])

    image, context, owner, probes, status = h.block('copy_action', status_roots)
    fatal = h.compare('eq', status, h.const(3))
    h.branch(fatal, 'fatal', [], 'copy_replay', [image, context, owner, probes, status])

    image, context, owner, probes, status = h.block('copy_replay', status_roots)
    replay = h.compare('eq', status, h.const(2))
    h.branch(replay, 'replay', [image, context, owner, probes], 'protocol_error', [])

    image, context, owner, probes = h.block('replay', counted)
    result = h.call('whole_dispatch_v1_replay', [image, context, owner])
    committed = h.compare('eq', result, h.const(0))
    h.branch(committed, 'finalize', [image, context, owner, probes], 'protocol_error', [])

    image, context, owner, probes = h.block('finalize', counted)
    result = h.call('whole_dispatch_v1_copy', [context, owner])
    another = h.compare('eq', result, h.const(1))
    h.branch(another, 'next', [image, context, owner, probes], 'final_action', [result])

    status, = h.block('final_action', 'status:u64')
    complete = h.compare('eq', status, h.const(0))
    h.branch(complete, 'complete', [], 'final_fatal', [status])
    status, = h.block('final_fatal', 'status:u64')
    fatal = h.compare('eq', status, h.const(3))
    h.branch(fatal, 'fatal', [], 'protocol_error', [])

    status, = h.block('returned', 'status:u64')
    h.ret(status)
    for name, status in (('complete', 0), ('fatal', 3), ('invalid', -22),
                         ('protocol_error', -5), ('exhausted', -75)):
        h.block(name)
        h.ret(h.const(status & U64))
    h.end()


def author():
    inputs = {}
    for path, (size, expected) in PINS.items():
        raw = (ROOT / path).read_bytes()
        if len(raw) != size or digest(raw) != expected:
            raise ValueError('Pinned dispatcher input differs: ' + path)
        inputs[path] = dict(bytes=size, sha256=expected)
    base = BASE.read_text(encoding='utf-8')
    old = functions(base)
    if len(old) != 44:
        raise ValueError('Original whole-call function inventory differs')
    original_abi = json.loads(BASE_ABI.read_bytes())
    if (original_abi['source_sha256'] != digest(base.encode()) or
            original_abi['root_bytes'] != [160, 122880, 1336192] or
            original_abi['exports'] != ['native_ext2_dir_whole_call_begin',
                                        'native_ext2_dir_whole_call_copy']):
        raise ValueError('Original whole-call ABI differs')
    header, export, remainder = base.split('\n', 2)
    if header != 'hia-asm.v1 ' + PROFILE + ' selfhost_elf' or export != (
            'exports(native_ext2_dir_whole_call_begin,native_ext2_dir_whole_call_copy)'):
        raise ValueError('Original whole-call header differs')
    addition = ''.join('import ' + name + '(readbuf,mutbuf,mutbuf) -> (u64) '
                       'effects(read,write,trap)\n'
                       for name in ('native_ext2_dir_owned_probe', 'native_ext2_dir_owned_replay'))
    first_function = remainder.index('fn ')
    h = Text()
    helpers(h)
    dispatch(h)
    source = (header + '\nexports(' + ','.join(EXPORTS) + ')\n' +
              remainder[:first_function] + addition + remainder[first_function:] +
              '\n'.join(h.lines) + '\n').encode()
    complete = functions(source.decode())
    if len(complete) != 49 or any(complete.get(name) != text for name, text in old.items()):
        raise ValueError('Original complete functions were not retained')
    calls = re.findall(r'"function":"([A-Za-z0-9_]+)"', source.decode())
    if set(calls) - set(complete) - set(IMPORTS):
        raise ValueError('Undeclared dispatcher call')
    for name, specification in IMPORTS.items():
        if calls.count(name) != specification[3]:
            raise ValueError('External call inventory differs: ' + name)
    abi = dict(
        schema='heptakernel.native-ext2-dir-whole-call-dispatch-abi.v1',
        profile=PROFILE, exports=list(EXPORTS), parameters=['image:readbuf', 'context:mutbuf', 'owner:mutbuf'],
        parameter_codes=[6, 7, 7], register_words=6, result_code=1, effects=30, contract=4,
        root_bytes=[None, CONTEXT_BYTES, OWNER_BYTES],
        context=dict(bytes=CONTEXT_BYTES, system=dict(offset=0, bytes=SYSTEM_BYTES),
                     raw=dict(offset=SYSTEM_BYTES, bytes=RAW_BYTES),
                     disjoint_static_mutable_siblings=True),
        imports=list(IMPORTS), external_call_sites=sum(row[3] for row in IMPORTS.values()),
        metadata_records=len(IMPORTS) + len(EXPORTS), functions=len(complete),
        retained_complete_functions={name: digest(text.encode()) for name, text in old.items()},
        input_identities=inputs, source_bytes=len(source), source_sha256=digest(source),
        maximum_probe_calls=MAX_PROBES, original_probe_limit_preserved=True,
        protocol=dict(begin=[1], probe=[0, 1], copy=[0, 2, 3], replay=[0], finalize=[0, 1, 3]),
        results=dict(COMPLETE=0, FATAL=3, EINVAL=-22, EIO=-5, EOVERFLOW=-75),
        begin_negative_status_preserved=True,
        failed_dispatch_publishes_no_synthetic_raw_result=True,
        original_request_preserved=True, only_original_coordinator_publishes_raw=True,
        assembly_stage_decision_loop_required=False,
        caller_copies_capture_frame_before_and_after_success=True,
        stable_exclusive_image_owner_context_user_mapping_required=True,
        native_compilation_qualified=False, native_behavior_qualified=False,
        guest_execution_qualified=False, default_runtime_integrated=False,
        full_linux_acceptance='HOLD')
    return source, abi


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Verify the complete generated source and ABI')
    args = parser.parse_args()
    source, abi = author()
    encoded = (json.dumps(abi, sort_keys=True, indent=2) + '\n').encode()
    if args.check:
        if SOURCE.read_bytes() != source or ABI.read_bytes() != encoded:
            raise SystemExit('Generated dispatcher source or ABI differs')
    else:
        SOURCE.write_bytes(source)
        ABI.write_bytes(encoded)
    print(json.dumps(dict(status='SOURCE_BOUND', source_sha256=digest(source),
                          source_bytes=len(source), functions=abi['functions'],
                          retained_functions=len(abi['retained_complete_functions']),
                          native_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
