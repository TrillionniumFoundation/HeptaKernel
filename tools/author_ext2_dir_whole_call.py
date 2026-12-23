#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an additive whole-call directory copy coordinator from retained HIA.

The original provider functions and ordinary directory protocol remain intact.
This file emits HIA source; it is never a target runtime or code-byte generator.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/ext2_dir_whole_call.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-whole-call-abi.json'
BASE = ROOT / 'src/ext2_dir_owned_copyout.hepta'
BASE_SHA = '6ad11c5ca806a4aa9fc23feb6d00c7e6905171cef80d5549775ff0bcaf976342'
AUTHOR_SHA = 'c102158d7cfa5e8a62c1e9612c35c51a83c132b22d76612eaf00750c9ba6b339'
U64 = (1 << 64) - 1
OUTER = 80640
MAGIC = int.from_bytes(b'DIRALL01', 'little')
EXPORTS = ('native_ext2_dir_whole_call_begin', 'native_ext2_dir_whole_call_copy')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def functions(raw):
    matches = list(re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', raw, re.M | re.S))
    result = {m.group(1): m.group(0) for m in matches}
    if len(result) != len(matches):
        raise ValueError('duplicate function')
    return result


def base_author():
    path = ROOT / 'tools/author_ext2_dir_owned_copyout.py'
    if digest(path.read_bytes()) != AUTHOR_SHA:
        raise ValueError('original author changed')
    spec = importlib.util.spec_from_file_location('whole_call_original_author', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def outer_helpers(h):
    def get(s, at): return h.read(s, OUTER + at)
    def put(s, at, value): return h.write(s, OUTER + at, value)
    raw, = h.function('whole_count', 'raw:mutbuf', 'read,trap')
    count = h.calc('bit.and', [h.read(raw, 88), h.const(0xffffffff)])
    h.ret(h.calc('select', [h.cmp('le', count, 0x7fffffff), count, h.const(0)])); h.end()
    system, = h.function('whole_format', 'system:mutbuf', 'read,trap', 'bool')
    h.ret(h.all(h.eq(get(system, 0), MAGIC), h.eq(get(system, 8), 1),
        h.cmp('ge', get(system, 16), 1), h.cmp('le', get(system, 16), 3),
        h.cmp('le', get(system, 24), 0x7fffffff), h.cmp('le', get(system, 32), get(system, 24)),
        *(h.eq(get(system, at), 0) for at in (96, 104, 112, 120))))
    h.end()
    raw, system = h.function('whole_bound', 'raw:mutbuf,system:mutbuf', 'read,trap', 'bool')
    total, records, previous, length = (get(system, at) for at in (32, 40, 48, 56))
    base, first_sequence, batches = h.read(raw, 80), get(system, 80), get(system, 72)
    empty = h.all(h.eq(total, 0), h.eq(records, 0), h.eq(previous, 0), h.eq(length, 0))
    end = h.add(base, total)
    positive = h.all(h.cmp('gt', total, 0), h.cmp('gt', records, 0), h.cmp('le', records, total),
        h.cmp('ge', length, 24), h.cmp('le', length, 280),
        h.eq(h.calc('bit.and', [length, h.const(7)]), 0), h.cmp('le', length, total),
        h.cmp('le', base, h.calc('int.sub.wrap', [h.const(U64), total])),
        h.cmp('le', previous, h.calc('int.sub.wrap', [h.const(U64), length])),
        h.eq(h.add(previous, length), end), h.cmp('ge', previous, base))
    h.ret(h.all(h.call('whole_format', [system], 'bool'), h.eq(get(system, 16), 1),
        h.eq(get(system, 24), h.call('whole_count', [raw])),
        h.any(empty, positive), h.eq(h.calc('bit.and', [total, h.const(7)]), 0),
        h.cmp('gt', first_sequence, 0), h.cmp('le', batches, h.calc('int.sub.wrap', [h.const(U64), first_sequence])),
        h.eq(h.add(first_sequence, batches), h.control(system, 24)), h.eq(get(system, 88), 0)))
    h.end()
    system, = h.function('whole_reset', 'system:mutbuf', 'write,trap', 'u32')
    for at in range(0, 128, 8): put(system, at, h.const(0))
    h.ret(h.const(0, 'u32')); h.end()
    owner, system = h.function('whole_request', 'owner:mutbuf,system:mutbuf', result='u32')
    total = get(system, 32)
    remaining = h.calc('int.sub.wrap', [get(system, 24), total])
    budget = h.calc('select', [h.cmp('le', remaining, 4096), remaining, h.const(4096)])
    h.write(owner, 32, h.add(h.read(system, 79136 + 32), total))
    h.write(owner, 40, budget)
    h.ret(h.const(0, 'u32')); h.end()


def begin(h):
    raw, system, owner = h.function(EXPORTS[0], 'raw:mutbuf,system:mutbuf,owner:mutbuf', 'privilege,read,write,trap')
    h.branch(h.call('doc_shape', [raw, system, owner], 'bool'), 'format', [raw, system, owner], 'invalid', [])
    raw, system, owner = h.block('format', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    fresh = h.call('doc_enum_zero', [system, h.const(OUTER), h.const(128)], 'bool')
    h.branch(fresh, 'stage', [raw, system, owner], 'known', [raw, system, owner])
    raw, system, owner = h.block('known', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('whole_format', [system], 'bool'), 'idle', [raw, system, owner], 'invalid', [])
    raw, system, owner = h.block('idle', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.read(system, OUTER + 16), 2), 'stage', [raw, system, owner], 'busy', [])
    raw, system, owner = h.block('stage', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    status = h.call('whole_stage_begin', [raw, system, owner])
    h.branch(h.eq(status, 1), 'initialize', [raw, system, owner], 'returned', [status])
    raw, system, owner = h.block('initialize', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.call('whole_reset', [system], 'u32')
    for at, value in ((0, h.const(MAGIC)), (8, h.const(1)), (16, h.const(1)),
                      (24, h.call('whole_count', [raw])), (80, h.control(system, 24))):
        h.write(system, OUTER + at, value)
    h.call('whole_request', [owner, system], 'u32')
    h.ret(h.const(1))
    status, = h.block('returned', 'status:u64'); h.ret(status)
    h.error('invalid', -22); h.error('busy', -16); h.end()
    raw, system, owner = h.function(EXPORTS[1], 'raw:mutbuf,system:mutbuf,owner:mutbuf', 'privilege,read,write,trap')
    h.branch(h.call('doc_shape', [raw, system, owner], 'bool'), 'bound', [raw, system, owner], 'invalid', [])
    raw, system, owner = h.block('bound', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('whole_bound', [raw, system], 'bool'), 'stage', [raw, system, owner], 'invalid', [])
    raw, system, owner = h.block('stage', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.ret(h.call('whole_stage_copy', [raw, system, owner])); h.error('invalid', -22); h.end()


def equal(h):
    a, b, kind = h.function('doc_equal', 'a:mutbuf,b:mutbuf,kind:u64', 'read,trap', 'bool')
    raw = h.eq(kind, 0)
    left = h.calc('select', [raw, h.const(0), h.const(8)])
    right = h.calc('select', [raw, h.const(80448), h.const(79144)])
    length = h.calc('select', [raw, h.const(160), h.const(120)])
    h.jump('loop', [a, b, left, right, length, h.const(0)])
    fields = 'a:mutbuf,b:mutbuf,left:u64,right:u64,length:u64,index:u64'
    a, b, left, right, length, i = h.block('loop', fields)
    h.branch(h.cmp('lt', i, length), 'byte', [a, b, left, right, length, i], 'good', [])
    a, b, left, right, length, i = h.block('byte', fields)
    at = h.add(left, i)
    actual, original = h.read(a, at, 1), h.read(b, h.add(right, i), 1)
    selected = h.all(h.eq(left, 8), h.cmp('ge', at, 32), h.cmp('lt', at, 48))
    address = h.add(h.read(b, 79168), h.read(b, OUTER + 32))
    remaining = h.calc('int.sub.wrap', [h.read(b, OUTER + 24), h.read(b, OUTER + 32)])
    count = h.calc('select', [h.cmp('le', remaining, 4096), remaining, h.const(4096)])
    word = h.calc('select', [h.cmp('lt', at, 40), address, count])
    offset = h.calc('bit.and', [at, h.const(7)])
    shifted = h.calc('int.shr.checked', [word, h.mul(offset, 8)])
    byte = h.calc('bit.and', [shifted, h.const(255)])
    expected = h.calc('select', [selected, byte, original])
    h.branch(h.eq(actual, expected), 'loop', [a, b, left, right, length, h.add(i, 1)], 'bad', [])
    h.block('good'); h.ret(h.const(True, 'bool')); h.block('bad'); h.ret(h.const(False, 'bool')); h.end()


def finalization(h):
    def get(s, at): return h.read(s, OUTER + at)
    def put(s, at, value): return h.write(s, OUTER + at, value)
    raw, system = h.function('whole_patch', 'raw:mutbuf,system:mutbuf', 'privilege,read,write,trap')
    h.branch(h.cmp('gt', get(system, 32), 0), 'address', [raw, system], 'empty', [raw, system])
    raw, system = h.block('empty', 'raw:mutbuf,system:mutbuf')
    h.ret(h.call('doc_publish', [raw, system, h.const((-14) & U64)]))
    raw, system = h.block('address', 'raw:mutbuf,system:mutbuf')
    address = get(system, 48)
    h.branch(h.cmp('le', address, (1 << 47) - 16), 'patch', [raw, system, h.add(address, 8)], 'fault', [raw, system])
    raw, system, address = h.block('patch', 'raw:mutbuf,system:mutbuf,address:u64')
    h.set(system, 16, h.const(2)); h.write(system, 66016, get(system, 64))
    status = h.call('doc_transfer', [system, address, h.const(8), h.const(False, 'bool')])
    h.branch(h.eq(status, 0), 'publish', [raw, system, get(system, 32)], 'patch_error', [raw, system, status])
    raw, system, status = h.block('patch_error', 'raw:mutbuf,system:mutbuf,status:u64')
    h.branch(h.eq(status, 1), 'fault', [raw, system], 'returned', [status])
    raw, system = h.block('fault', 'raw:mutbuf,system:mutbuf')
    h.jump('publish', [raw, system, h.const((-14) & U64)])
    raw, system, value = h.block('publish', 'raw:mutbuf,system:mutbuf,value:u64')
    h.ret(h.call('doc_publish', [raw, system, value]))
    status, = h.block('returned', 'status:u64'); h.ret(status); h.end()

    raw, system, owner = h.function('whole_after_replay', 'raw:mutbuf,system:mutbuf,owner:mutbuf', 'privilege,read,write,trap')
    local, total = h.control(system, 32), get(system, 32)
    remaining = h.calc('int.sub.wrap', [get(system, 24), total])
    h.branch(h.cmp('le', local, remaining), 'aggregate', [raw, system, owner, local, total], 'fatal', [system])
    raw, system, owner, local, total = h.block('aggregate', 'raw:mutbuf,system:mutbuf,owner:mutbuf,local:u64,total:u64')
    put(system, 32, h.add(total, local))
    put(system, 40, h.add(get(system, 40), h.control(system, 40)))
    put(system, 64, h.enum(owner, 112))
    h.branch(h.cmp('gt', local, 0), 'last', [raw, system, owner], 'decision', [raw, system, owner])
    raw, system, owner = h.block('last', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    put(system, 48, h.add(h.read(owner, 32), h.control(system, 56)))
    put(system, 56, h.calc('int.sub.wrap', [h.control(system, 32), h.control(system, 56)]))
    h.jump('decision', [raw, system, owner])
    raw, system, owner = h.block('decision', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    stop = h.any(h.eq(h.control(system, 96), 1), h.eq(get(system, 32), get(system, 24)))
    h.branch(stop, 'terminal', [raw, system], 'sequence', [raw, system, owner])
    raw, system, owner = h.block('sequence', 'raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.cmp('lt', h.control(system, 24), U64), 'next', [system, owner], 'exhausted', [system])
    system, owner = h.block('next', 'system:mutbuf,owner:mutbuf')
    seq = h.add(h.control(system, 24), 1)
    put(system, 72, h.add(get(system, 72), 1))
    h.call('doc_reset', [system], 'u32')
    for at, value in ((0, h.const(int.from_bytes(b'DIRCPY01', 'little'))), (8, h.const(1)), (16, h.const(1)), (24, seq)):
        h.set(system, at, value)
    h.call('whole_request', [owner, system], 'u32'); h.ret(h.const(1))
    system, = h.block('exhausted', 'system:mutbuf')
    h.ret(h.call('doc_fatal', [system, h.const(8), h.const((-75) & U64)]))
    raw, system = h.block('terminal', 'raw:mutbuf,system:mutbuf')
    h.ret(h.call('whole_patch', [raw, system]))
    system, = h.block('fatal', 'system:mutbuf')
    h.ret(h.call('doc_fatal', [system, h.const(6), h.const((-5) & U64)])); h.end()

    raw, system, owner, result = h.function('whole_nonpositive', 'raw:mutbuf,system:mutbuf,owner:mutbuf,result:u64', 'privilege,read,write,trap')
    put(system, 64, h.enum(owner, 48))
    h.branch(h.cmp('gt', get(system, 32), 0), 'prefix', [raw, system], 'empty', [raw, system, result])
    raw, system = h.block('prefix', 'raw:mutbuf,system:mutbuf'); h.ret(h.call('whole_patch', [raw, system]))
    raw, system, result = h.block('empty', 'raw:mutbuf,system:mutbuf,result:u64')
    h.ret(h.call('doc_publish', [raw, system, result])); h.end()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('exact source edit failed: ' + old[:100])
    return text.replace(old, new)


def author():
    raw = BASE.read_bytes()
    if len(raw) != 114660 or digest(raw) != BASE_SHA:
        raise ValueError('original complete copyout changed')
    base = base_author()
    original = raw.decode(); fs = functions(original)
    h = base.Text(); outer_helpers(h); begin(h); equal(h); finalization(h)
    new = functions('\n'.join(h.lines) + '\n')
    edited = original
    edited = replace_once(edited, 'exports(native_ext2_dir_owned_begin,native_ext2_dir_owned_copy)', 'exports(' + ','.join(EXPORTS) + ')')
    edited = edited.replace('native_ext2_dir_owned_field_plan', 'native_ext2_dir_owned_field_plan_v2')
    edited = replace_once(edited, 'fn native_ext2_dir_owned_begin(', 'fn whole_stage_begin(')
    edited = replace_once(edited, 'fn native_ext2_dir_owned_copy(', 'fn whole_stage_copy(')
    edited = replace_once(edited, fs['doc_equal'], new.pop('doc_equal'))
    # The original run uses a zero extension in its eight-word field request.
    run = functions(edited)['doc_run']
    # Find the three original zero values by generated request positions, without
    # depending on future edits to unrelated providers.
    hh = base.Text(); base.run_copy(hh); generated = '\n'.join(hh.lines) + '\n'
    if functions(generated)['doc_run'] != fs['doc_run']:
        raise ValueError('original run author mismatch')
    changed_author = Path(base.__file__).read_text()
    source_run = changed_author[changed_author.index('def run_copy(h):'):changed_author.index('\ndef finish(h):')]
    source_run = replace_once(source_run,
        'h.read(owner,32),h.const(0),h.const(0),h.const(0)]',
        'h.read(owner,32),h.read(system,80688),h.read(system,80696),h.calc("select",[h.cmp("gt",h.read(system,80672),0),h.const(1),h.const(0)])]')
    source_run = source_run.replace('native_ext2_dir_owned_field_plan', 'native_ext2_dir_owned_field_plan_v2').replace('DIRFLD01', 'DIRFLD02')
    namespace = dict(base.__dict__); exec(compile(source_run, str(Path(__file__)), 'exec'), namespace)
    hh = base.Text(); namespace['run_copy'](hh)
    edited = replace_once(edited, run, '\n'.join(hh.lines) + '\n')
    # Keep all original replay/authority/prefix checks. The only changed tail
    # joins complete local outputs to retained outer state before publication.
    finish = functions(edited)['doc_finish']
    start = finish.index('block empty_publish(')
    end = finish.index('block nonempty(')
    old_empty = finish[start:end]
    # Preserve owner across the zero-complete-record confirmation branch.
    finish = replace_once(finish, 'empty_publish(empty_raw,empty_system)', 'empty_publish(empty_raw,empty_system,empty_owner)')
    finish = replace_once(finish, old_empty,
        'block empty_publish(empty_publish_raw:mutbuf,empty_publish_system:mutbuf,empty_publish_owner:mutbuf)\n'
        '  whole_empty:u64 = call(empty_publish_raw,empty_publish_system,empty_publish_owner) {"function":"whole_after_replay"}\n'
        '  ret(whole_empty)\n')
    final_at = finish.index('block final_address(')
    fatal_at = finish.index('block fatal(')
    finish = finish[:final_at] + (
        'block final_address(final_address_raw:mutbuf,final_address_system:mutbuf,final_address_owner:mutbuf)\n'
        '  whole_complete:u64 = call(final_address_raw,final_address_system,final_address_owner) {"function":"whole_after_replay"}\n'
        '  ret(whole_complete)\n') + finish[fatal_at:]
    edited = replace_once(edited, functions(edited)['doc_finish'], finish)
    entry = functions(edited)['whole_stage_copy']
    entry = replace_once(entry, 'publish(nonpositive_raw,nonpositive_system,', 'publish(nonpositive_raw,nonpositive_system,nonpositive_owner,')
    entry = replace_once(entry, 'block publish(publish_raw:mutbuf,publish_system:mutbuf,publish_result:u64)',
        'block publish(publish_raw:mutbuf,publish_system:mutbuf,publish_owner:mutbuf,publish_result:u64)')
    entry = replace_once(entry, 'call(publish_raw,publish_system,publish_result) {"function":"doc_publish"}',
        'call(publish_raw,publish_system,publish_owner,publish_result) {"function":"whole_nonpositive"}')
    edited = replace_once(edited, functions(edited)['whole_stage_copy'], entry)
    fatal = functions(edited)['doc_fatal']
    marker = 'block start(start_system:mutbuf,start_reason:u64,start_status:u64)\n'
    fatal = replace_once(fatal, marker, marker +
        '  whole_fatal_at:u64 = const() {"value":80656}\n  whole_fatal_phase:u64 = const() {"value":3}\n'
        '  whole_fatal_store:u32 = call(start_system,whole_fatal_at,whole_fatal_phase) {"function":"doc_enum_write"}\n')
    edited = replace_once(edited, functions(edited)['doc_fatal'], fatal)
    publish = functions(edited)['doc_publish']
    marker = 'block done(done_system:mutbuf)\n'
    publish = replace_once(publish, marker, marker +
        '  whole_done_at:u64 = const() {"value":80656}\n  whole_done_phase:u64 = const() {"value":2}\n'
        '  whole_done_store:u32 = call(done_system,whole_done_at,whole_done_phase) {"function":"doc_enum_write"}\n'
        '  whole_result_from:u64 = const() {"value":80384}\n  whole_word:u64 = const() {"value":8}\n'
        '  whole_result:u64 = call(done_system,whole_result_from,whole_word) {"function":"doc_enum_read"}\n'
        '  whole_result_at:u64 = const() {"value":80728}\n'
        '  whole_result_store:u32 = call(done_system,whole_result_at,whole_result) {"function":"doc_enum_write"}\n')
    edited = replace_once(edited, functions(edited)['doc_publish'], publish)
    edited += ''.join(new.values())
    candidate = functions(edited)
    unchanged = [name for name, text in fs.items() if candidate.get(name) == text]
    if len(unchanged) != 27:
        raise ValueError('unexpected retained-function inventory: ' + str(len(unchanged)))
    if any(token in edited for token in ('x86.', 'buffer.address', 'borrow.address')):
        raise ValueError('unexpected hardware intrinsic')
    output = edited.encode()
    abi = dict(schema='heptakernel.native-ext2-dir-whole-call-abi.v1', profile=base.PROFILE,
        exports=list(EXPORTS), parameters=['raw:mutbuf', 'system:mutbuf', 'owner:mutbuf'],
        root_bytes=[160, 122880, 1336192], parameter_codes=[7, 7, 7], result_code=1,
        register_words=6, effects=30, contract=4,
        imports=['native_ext2_dir_owned_field_plan_v2', 'native_disk_init_usercopy_plan', 'native_disk_init_usercopy'],
        actions={'COMPLETE':0, 'NEED_PROBE':1, 'NEED_REPLAY':2, 'FATAL':3},
        whole_control={'offset': OUTER, 'bytes':128, 'magic':MAGIC, 'version':1,
            'words':{'phase':16, 'signed_count':24, 'committed_bytes':32, 'committed_records':40,
                     'last_record_address':48, 'last_record_length':56, 'committed_cookie':64,
                     'continued_batches':72, 'initial_sequence':80, 'linux_result':88},
            'phases':{'ACTIVE':1, 'DONE':2, 'FATAL':3}, 'reserved_zero':[96,104,112,120]},
        original_request_preserved=True, internal_stage_bytes=4096, internal_stage_records=64,
        final_patch_uses_actual_filesystem_cursor=True, only_final_raw_publication=True,
        sequence_exhaustion_after_commit={'action':'FATAL', 'reason':8, 'status':-75},
        exclusive_fd_image_user_mapping_lifetime_required=True,
        original_source={'path':str(BASE.relative_to(ROOT)), 'sha256':BASE_SHA, 'bytes':114660},
        retained_complete_functions=unchanged, retained_helpers={name:digest(fs[name].encode()) for name in unchanged},
        source_bytes=len(output), source_sha256=digest(output), functions=len(candidate),
        default_runtime_integrated=False, native_compilation_qualified=False,
        native_behavior_qualified=False, full_linux_acceptance='HOLD')
    return output, abi


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    raw, abi = author(); encoded = (json.dumps(abi, indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        SOURCE.write_bytes(raw); ABI.write_bytes(encoded)
    if SOURCE.read_bytes() != raw or ABI.read_bytes() != encoded:
        raise ValueError('source or ABI does not match the deterministic author')
    print(json.dumps({'source_exact':True, 'bytes':len(raw), 'functions':abi['functions'],
        'preserved_functions':len(abi['retained_complete_functions']), 'native_calls':0, 'guest_boots':0}, sort_keys=True))


if __name__ == '__main__':
    main()
