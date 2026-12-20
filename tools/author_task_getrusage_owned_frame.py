#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an additive captured-frame frontend to the retained owned transport."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Owned getrusage frame author requires assertions')
ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'tools/author_task_getrusage_owned_copyout.py': 'f42c1ce39764ba386a2e7b87f9f0cbdc1253fbe5ebe5c987fed796d2855d14f1',
    'src/task_getrusage_owned_copyout.hepta': 'e6e9642a4cef9b48d321321bf2aa31dfffdfeb22ae4ffeb3778c7b74f7b8034a',
    'compatibility/task-getrusage-owned-copyout-abi.json': '574ceebfa036a40ec893e1bb7269360a25d8ba1b670a532747c3bcfd936af0e9',
    'src/x86_vfs_syscall_frame.hepta': '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326',
    'src/task_getrusage_frame.hepta': '113313b75a573b0b6702bcdf02aa4ab82b53f48e76d7bf0d88a1c629633fdd8a',
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()
for name, digest in PINS.items():
    assert sha((ROOT / name).read_bytes()) == digest, name
sys.path.insert(0, str(ROOT / 'tools'))
import author_task_getrusage_owned_copyout as owned

Function, borrow, end = owned.Function, owned.borrow, owned.end
SOURCE = ROOT / 'src/task_getrusage_owned_frame.hepta'
ABI = ROOT / 'compatibility/task-getrusage-owned-frame-abi.json'
EXPORT = 'native_task_getrusage_owned_frame'
PROFILE = owned.PROFILE
OWNED = owned.EXPORT
ADAPTER = ROOT / 'src/x86_vfs_syscall_frame.hepta'
RENAMES = {'f0': 'gof_adapter', 'read_req': 'gof_read_req',
           'read_frame': 'gof_read_frame', 'write_word': 'gof_write_word'}
HANDLED = 0
INVALID, INTERNAL, FAULT = owned.INVALID, owned.INTERNAL, owned.FAULT
UNSUPPORTED = (1 << 64) - 38
REGIONS = {
    'immutable_prefix': {'offset': 0, 'bytes': 272},
    'owned_request': {'offset': 272, 'bytes': 288},
    'owned_work': {'offset': 560, 'bytes': 4640},
    'adapter_request': {'offset': 5200, 'bytes': 16},
    'saved_frame': {'offset': 5216, 'bytes': 128},
}


def file_identity(relative):
    return owned.file_identity(relative)


def owned_parts():
    raw = owned.SOURCE.read_bytes()
    assert raw == owned.source()
    parts = raw.split(b'\n', 5)
    assert parts[0] == ('hia-asm.v1 ' + PROFILE + ' selfhost_elf').encode()
    assert parts[1] == ('exports(' + OWNED + ')').encode()
    imports = b'\n'.join(parts[2:5]) + b'\n'
    assert imports.count(b'import ') == 3
    assert set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', parts[5], re.M)) == {
        OWNED.encode(), b'goc_read64', b'goc_write64', b'goc_copy'}
    return imports, parts[5]


def adapter_body():
    header, body = ADAPTER.read_bytes().split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', body, re.M)) == {
        name.encode() for name in RENAMES}
    for original, private in RENAMES.items():
        body = body.replace(('fn ' + original + '(').encode(), ('fn ' + private + '(').encode())
        body = body.replace(('"function":"' + original + '"').encode(),
                            ('"function":"' + private + '"').encode())
    return body


def read(f, root, offset):
    return f.call('gof_read_frame', 'u64', root, f.const(offset, 'usize'))


def write(f, root, offset, value):
    return f.call('gof_write_word', 'u32', root, f.const(offset, 'usize'), value)


def apply_adapter(f, raw, context):
    request = borrow(f, context, 5200, 16, False)
    saved = borrow(f, context, 5216, 128, True)
    status = f.call('gof_adapter', 'u32', request, saved, raw)
    end(f, saved)
    end(f, request)
    return status


def wrapper():
    roots = (('raw', 'mutbuf'), ('owners', 'readbuf'), ('context', 'mutbuf'))
    f = Function(EXPORT, roots, effects=('privilege', 'read', 'write', 'trap'))
    checks = []
    for name, size in (('raw', 160), ('owners', 65600), ('context', 5344)):
        length = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (length, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'version', ('raw', 'owners', 'context'), 'invalid')

    f.block('version', (('version_raw', 'mutbuf'), ('version_owners', 'readbuf'),
                        ('version_context', 'mutbuf')))
    version = read(f, 'version_context', 0)
    valid = f.op('compare.eq', 'bool', (version, f.const(1)))
    f.branch(valid, 'capture', ('version_raw', 'version_owners', 'version_context'), 'invalid')

    f.block('capture', (('capture_raw', 'mutbuf'), ('capture_owners', 'readbuf'),
                        ('capture_context', 'mutbuf')))
    zero = f.const(0)
    write(f, 'capture_context', 5200, zero)
    write(f, 'capture_context', 5208, zero)
    status = apply_adapter(f, 'capture_raw', 'capture_context')
    admitted = f.op('compare.eq', 'bool', (status, f.const(0, 'u32')))
    f.branch(admitted, 'number', ('capture_raw', 'capture_owners', 'capture_context'), 'internal')

    f.block('number', (('number_raw', 'mutbuf'), ('number_owners', 'readbuf'),
                       ('number_context', 'mutbuf')))
    incoming = read(f, 'number_context', 5216)
    number = f.op('int.cast', 'u32', (incoming,), {'mode': 'wrap'})
    selected = f.op('compare.eq', 'bool', (number, f.const(98, 'u32')))
    f.branch(selected, 'request', ('number_raw', 'number_owners', 'number_context'), 'unsupported')

    f.block('request', (('request_raw', 'mutbuf'), ('request_owners', 'readbuf'),
                        ('request_context', 'mutbuf')))
    which = read(f, 'request_context', 5216 + 24)
    destination = read(f, 'request_context', 5216 + 32)
    write(f, 'request_context', 272, f.const(1))
    write(f, 'request_context', 280, which)
    write(f, 'request_context', 288, destination)
    original = borrow(f, 'request_context', 8, 264, False)
    copied = borrow(f, 'request_context', 296, 264, True)
    f.call('goc_copy', 'u32', original, copied)
    end(f, copied)
    end(f, original)
    f.lines.append('  jump execute(request_raw,request_owners,request_context)')

    f.block('execute', (('execute_raw', 'mutbuf'), ('execute_owners', 'readbuf'),
                        ('execute_context', 'mutbuf')))
    request = borrow(f, 'execute_context', 272, 288, False)
    work = borrow(f, 'execute_context', 560, 4640, True)
    result = f.call(OWNED, 'u64', request, 'execute_owners', work)
    end(f, work)
    end(f, request)
    success = f.op('compare.eq', 'bool', (result, f.const(0)))
    fault = f.op('compare.eq', 'bool', (result, f.const(FAULT)))
    publishable = f.op('bool.or', 'bool', (success, fault))
    f.branch(publishable, 'publish', ('execute_raw', 'execute_context', result),
             'classify_invalid', ('execute_raw', 'execute_context', result))

    f.block('classify_invalid', (('classify_raw', 'mutbuf'), ('classify_context', 'mutbuf'),
                                 ('classify_result', 'u64')))
    invalid = f.op('compare.eq', 'bool', ('classify_result', f.const(INVALID)))
    f.branch(invalid, 'selector', ('classify_raw', 'classify_context', 'classify_result'), 'internal')

    f.block('selector', (('selector_raw', 'mutbuf'), ('selector_context', 'mutbuf'),
                         ('selector_result', 'u64')))
    original = read(f, 'selector_context', 5216 + 24)
    which = f.op('int.cast', 'u32', (original,), {'mode': 'wrap'})
    is_self = f.op('compare.eq', 'bool', (which, f.const(0, 'u32')))
    is_thread = f.op('compare.eq', 'bool', (which, f.const(1, 'u32')))
    is_children = f.op('compare.eq', 'bool', (which, f.const((1 << 32) - 1, 'u32')))
    own = f.op('bool.or', 'bool', (is_self, is_thread))
    supported = f.op('bool.or', 'bool', (own, is_children))
    f.branch(supported, 'internal', (), 'publish',
             ('selector_raw', 'selector_context', 'selector_result'))

    f.block('publish', (('publish_raw', 'mutbuf'), ('publish_context', 'mutbuf'),
                        ('publish_result', 'u64')))
    write(f, 'publish_context', 5200, f.const(1))
    write(f, 'publish_context', 5208, 'publish_result')
    status = apply_adapter(f, 'publish_raw', 'publish_context')
    okay = f.op('compare.eq', 'bool', (status, f.const(0, 'u32')))
    f.branch(okay, 'handled', (), 'internal')
    for name, value in (('handled', HANDLED), ('invalid', INVALID),
                         ('unsupported', UNSUPPORTED), ('internal', INTERNAL)):
        f.block(name)
        f.ret(f.const(value))
    return f.finish().encode()


def source():
    imports, original = owned_parts()
    header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n').encode()
    raw = header + imports + wrapper() + original + adapter_body()
    assert raw.count(original) == 1 and raw.count(b'\nimport ') == 3
    return raw


def contract():
    raw = source()
    imports, original = owned_parts()
    return dict(schema='heptakernel.task-getrusage-owned-frame-abi.v1', profile=PROFILE,
        export=EXPORT, parameters=['mutbuf', 'readbuf', 'mutbuf'], root_bytes=[160, 65600, 5344],
        root_alignments=[1, 4096, 8], result='u64', effects=['privilege', 'read', 'write', 'trap'],
        machine_argument_words=6,
        source=dict(path=str(SOURCE.relative_to(ROOT)), bytes=len(raw), sha256=sha(raw),
            git_blob=hashlib.sha1(('blob ' + str(len(raw))).encode() + b'\0' + raw).hexdigest()),
        author=file_identity(str(Path(__file__).resolve().relative_to(ROOT))),
        pinned_dependencies=[file_identity(name) for name in PINS],
        owned_composition=dict(source=file_identity(str(owned.SOURCE.relative_to(ROOT))),
            abi=file_identity(str(owned.ABI.relative_to(ROOT))),
            original_function_section_bytes=len(original), original_function_section_sha256=sha(original),
            original_function_section_byte_identical=True, original_function_is_private=True,
            external_imports_byte_identical=True, external_imports_sha256=sha(imports),
            external_imports=[owned.PROVIDER, owned.PLANNER, owned.TERMINAL],
            compiler_allowlist_unchanged=True, new_privileged_external_imports=False),
        adapter=dict(source=file_identity(str(ADAPTER.relative_to(ROOT))), private_renames=RENAMES,
            renamed_body_sha256=sha(adapter_body()), body_unchanged_except_private_names=True),
        frame_reference=dict(source=file_identity('src/task_getrusage_frame.hepta'),
            abi=file_identity('compatibility/task-getrusage-frame-abi.json')),
        context=dict(bytes=5344, regions=REGIONS, immutable_prefix_bytes=272,
            version=dict(offset=0, value=1), values=dict(offset=8, bytes=264,
                record_bytes=88, record_offsets=[8, 96, 184], order=['self', 'children', 'thread']),
            scratch_may_change_on_normal_error=True),
        raw_frame=dict(bytes=160, syscall_number_offset=112, syscall_number_normalization='low32',
            required_syscall_number=98, which_raw_offset=72, which_saved_offset=24,
            destination_raw_offset=80, destination_saved_offset=32,
            destination_normalization='unchanged u64', result_offset=112,
            handled_changes_only_rax=True, unhandled_preserved=True),
        order=['full-width root extents', 'full-width context version',
            'retained adapter admission and capture', 'low32 syscall number98',
            'request constructed from captured RDI/RSI and supplied values',
            'unchanged private owned transport composition', 'full64 status classification',
            'retained adapter publishes only raw RAX'],
        status=dict(handled=0, root_shape_or_version=-22, unsupported_syscall=-38,
            adapter_or_internal_failure=-5, always_published_owned_results=[0, -14],
            owned_einval_published_only_for_unsupported_low32_who=True,
            supported_low32_who=[0, 1, (1 << 32) - 1],
            valid_who_owned_einval_is_internal_failure=True, all_status_comparisons_full64=True,
            handler_return_is_distinct_from_published_syscall_rax=True),
        graph=dict(objects=6, ordinary_objects=4, ordinary_records=8, ordinary_exports=6,
            ordinary_relocations=2, ordinary_gate_capacity=24, caller_contract=4,
            caller_records=4, caller_relocations=3, caller_metadata_bytes=1312,
            unified_mixed_profile_gate_claimed=False),
        stack=owned.stack_contract(),
        preconditions=['All roots are live, stable, fully allocated, mutually disjoint and exclusively owned for the call.',
            'Raw-frame and complete context backing are physically disjoint from all destination pages.',
            'The immutable accounting prefix contains caller-authenticated coherent current-task/group/children samples.',
            'The exact existing owners root is aligned4096 and context is aligned8.',
            'Original terminal mapping, physical ownership, physical nonaliasing, CR3 and IF/DF requirements apply.',
            'No concurrent caller, mapper, accounting updater or output observer changes the admitted state.'],
        scope=dict(supplied_accounting_only=True, actual_task_authority_authenticated=False,
            default_runtime_routing=False, default_callback_abi_compatible=False,
            live_accounting_acquired=False, actual_runtime_image_bound=False,
            integrated_caller_stack_proved=False, guest_qualified=False,
            real_production_memory_copy=False, production_privileged_host_execution=False,
            general_linux_fault_recovery=False, no_rollback_claimed=True,
            full_linux_acceptance='HOLD'))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--write', action='store_true')
    group.add_argument('--check', action='store_true')
    args = p.parse_args()
    raw = source()
    metadata = (json.dumps(contract(), indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        SOURCE.write_bytes(raw)
        ABI.write_bytes(metadata)
    else:
        assert SOURCE.read_bytes() == raw and ABI.read_bytes() == metadata
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH', export=EXPORT, bytes=len(raw),
        sha256=sha(raw), compiler_invocations=0, native_subject_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
