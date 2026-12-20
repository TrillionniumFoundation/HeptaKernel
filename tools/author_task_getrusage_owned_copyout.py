#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded owned-page getrusage transport composition.

Only HIA source text and its source-bound contract are emitted. The existing
ordinary accounting/ownership providers and privileged transfer remain intact.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Owned-page getrusage author requires assertions')
ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / 'tools'
PINS = {
    'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
    'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73',
}
for name, digest in PINS.items():
    if hashlib.sha256((TOOLS / name).read_bytes()).hexdigest() != digest:
        raise RuntimeError('Owned-page source-author dependency changed: ' + name)
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS
from author_task_rusage_adjusted_snapshot import borrow, end, COPY

SOURCE = ROOT / 'src/task_getrusage_owned_copyout.hepta'
ABI = ROOT / 'compatibility/task-getrusage-owned-copyout-abi.json'
EXPORT = 'native_task_getrusage_owned_copyout'
PROVIDER = 'native_task_getrusage_values_step'
PLANNER = 'native_disk_init_usercopy_plan'
TERMINAL = 'native_disk_init_usercopy'
PROFILE = 'hepta.hia.program.userviews.v1'
STACK_PROFILE = 'heptakernel.owned-syscall-transport-component-stack.v1'
STACK_SOURCE = ROOT / 'arch/x86_64/disk_init_boot.S'
STACK_POLICY = ROOT / 'compatibility/disk-init-boot-stack-abi.json'
MASK = (1 << 64) - 1
INVALID, INTERNAL, FAULT = (MASK + 1 - n for n in (22, 5, 14))
REQUEST_MAGIC = int.from_bytes(b'HKUCQ001', 'little')
REGIONS = {
    'projection': {'offset': 0, 'bytes': 288},
    'stage': {'offset': 288, 'bytes': 4096},
    'planner_request': {'offset': 4384, 'bytes': 64},
    'plan': {'offset': 4448, 'bytes': 192},
}
PROVIDERS = (
    (PROVIDER, 'src/task_getrusage_values_step.hepta', 'compatibility/task-getrusage-values-step-abi.json'),
    ('native_task_rusage_snapshot', 'src/task_rusage_values.hepta', 'compatibility/task-rusage-values-abi.json'),
    (PLANNER, 'src/disk_init_usercopy_plan.hepta', 'compatibility/disk-init-usercopy-plan-abi.json'),
    ('native_disk_init_anon_ownership', 'src/disk_init_anon_ownership.hepta', 'compatibility/disk-init-anon-ownership-abi.json'),
    (TERMINAL, 'src/disk_init_usercopy_transfer.hepta', 'compatibility/disk-init-usercopy-transfer-abi.json'),
)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def file_identity(relative):
    raw = (ROOT / relative).read_bytes()
    return dict(path=relative, bytes=len(raw), sha256=sha(raw),
        git_blob=hashlib.sha1(('blob ' + str(len(raw))).encode() + b'\0' + raw).hexdigest())


def stack_contract():
    declaration = b'syscall_stack: .skip 262144\nsyscall_top:\n'
    assert STACK_SOURCE.read_bytes().count(declaration) == 1
    policy = json.loads(STACK_POLICY.read_bytes())
    assert policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
    assert policy['separate_stack_bytes']['syscall'] == 262144
    return dict(profile=STACK_PROFILE, runtime_source=file_identity(str(STACK_SOURCE.relative_to(ROOT))),
        policy=file_identity(str(STACK_POLICY.relative_to(ROOT))),
        declaration=declaration.decode(), declaration_sha256=sha(declaration),
        reservation_bytes=262144, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        standalone_65536_status='HOLD', standalone_65536_qualified=False,
        component_graph_feasibility_only=True, integrated_caller_stack_proved=False,
        actual_runtime_reservation_bound_in_image=False, whole_image_qualified=False)


def source():
    params = (('request', 'readbuf'), ('owners', 'readbuf'), ('work', 'mutbuf'))
    f = Function(EXPORT, params, effects=('privilege', 'read', 'write', 'trap'))
    checks = []
    for name, size in (('request', 288), ('owners', 65600), ('work', 4640)):
        length = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (length, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'version', ('request', 'owners', 'work'), 'invalid')

    f.block('version', (('version_request', 'readbuf'), ('version_owners', 'readbuf'),
                        ('version_work', 'mutbuf')))
    valid = f.op('compare.eq', 'bool', (f.read('version_request', 0), f.const(1)))
    f.branch(valid, 'project', ('version_request', 'version_owners', 'version_work'), 'invalid')

    f.block('project', (('project_request', 'readbuf'), ('project_owners', 'readbuf'),
                        ('project_work', 'mutbuf')))
    which = f.read('project_request', 8)
    values = borrow(f, 'project_request', 24, 264, False)
    projection = borrow(f, 'project_work', 0, 288, True)
    status = f.call(PROVIDER, 'u64', which, values, projection)
    end(f, projection)
    end(f, values)
    okay = f.op('compare.eq', 'bool', (status, f.const(0)))
    f.branch(okay, 'stage', ('project_request', 'project_owners', 'project_work'),
             'returned', (status,))

    f.block('stage', (('stage_request', 'readbuf'), ('stage_owners', 'readbuf'),
                      ('stage_work', 'mutbuf')))
    projected = borrow(f, 'stage_work', 0, 144, False)
    destination = borrow(f, 'stage_work', 288, 144, True)
    f.call('goc_copy', 'u32', projected, destination)
    end(f, destination)
    end(f, projected)
    address = f.read('stage_request', 16)
    fields = (f.const(REQUEST_MAGIC), f.const(1), f.const(1), address,
              f.const(144), f.const(0), f.const(0), f.const(0))
    for index, value in enumerate(fields):
        f.write('stage_work', 4384 + index * 8, value)
    f.lines.append('  jump plan(stage_owners,stage_work)')

    f.block('plan', (('plan_owners', 'readbuf'), ('plan_work', 'mutbuf')))
    request = borrow(f, 'plan_work', 4384, 64, False)
    planned = borrow(f, 'plan_work', 4448, 192, True)
    status = f.call(PLANNER, 'u64', request, 'plan_owners', planned)
    end(f, planned)
    end(f, request)
    okay = f.op('compare.eq', 'bool', (status, f.const(0)))
    f.branch(okay, 'transfer', ('plan_owners', 'plan_work'), 'planner_error', (status,))

    f.block('planner_error', (('planner_status', 'u64'),))
    invalid = f.op('compare.eq', 'bool', ('planner_status', f.const(INVALID)))
    internal = f.op('compare.eq', 'bool', ('planner_status', f.const(INTERNAL)))
    fault = f.op('compare.eq', 'bool', ('planner_status', f.const(FAULT)))
    known = f.op('bool.or', 'bool', (invalid, internal))
    known = f.op('bool.or', 'bool', (known, fault))
    f.branch(known, 'returned', ('planner_status',), 'internal')

    f.block('transfer', (('transfer_owners', 'readbuf'), ('transfer_work', 'mutbuf')))
    planned = borrow(f, 'transfer_work', 4448, 192, False)
    stage = borrow(f, 'transfer_work', 288, 4096, True)
    copied = f.call(TERMINAL, 'u64', planned, 'transfer_owners', stage)
    end(f, stage)
    prefix = f.read(planned, 40)
    end(f, planned)
    equal = f.op('compare.eq', 'bool', (copied, prefix))
    bounded = f.op('compare.le', 'bool', (prefix, f.const(144)))
    valid = f.op('bool.and', 'bool', (equal, bounded))
    f.branch(valid, 'copied', (copied,), 'internal')

    f.block('copied', (('copied_prefix', 'u64'),))
    complete = f.op('compare.eq', 'bool', ('copied_prefix', f.const(144)))
    result = f.op('select', 'u64', (complete, f.const(0), f.const(FAULT)))
    f.ret(result)
    f.block('returned', (('returned_status', 'u64'),))
    f.ret('returned_status')
    f.block('invalid')
    f.ret(f.const(INVALID))
    f.block('internal')
    f.ret(f.const(INTERNAL))

    body = f.finish().replace('"rr_read64"', '"goc_read64"').replace('"rr_write64"', '"goc_write64"')
    helpers = HELPERS.replace('rr_read64', 'goc_read64').replace('rr_write64', 'goc_write64')
    header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n'
              'import ' + PROVIDER + '(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
              'import ' + PLANNER + '(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
              'import ' + TERMINAL + '(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)\n')
    return (header + body + helpers + COPY.replace('rac_copy', 'goc_copy')).encode('ascii')


def contract():
    raw = source()
    return dict(
        schema='heptakernel.task-getrusage-owned-copyout-abi.v1',
        profile=PROFILE, export=EXPORT, parameters=['readbuf', 'readbuf', 'mutbuf'],
        root_bytes=[288, 65600, 4640], root_alignments=[1, 4096, 8],
        result='u64', effects=['privilege', 'read', 'write', 'trap'], machine_argument_words=6,
        source=dict(path=str(SOURCE.relative_to(ROOT)), bytes=len(raw), sha256=sha(raw),
                    git_blob=hashlib.sha1(('blob ' + str(len(raw))).encode() + b'\0' + raw).hexdigest()),
        author=file_identity(str(Path(__file__).resolve().relative_to(ROOT))),
        author_dependencies=[file_identity('tools/' + name) for name in PINS],
        providers=[dict(export=name, source=file_identity(path), abi=file_identity(abi))
                   for name, path, abi in PROVIDERS],
        fstat_transport_reference=dict(source=file_identity('src/disk_init_usercopy_frame.hepta'),
            author=file_identity('tools/author_disk_init_usercopy_frame.py'),
            original_providers_unchanged=True, fixed_output_bytes=144,
            planner_request_words=['HKUCQ001', 1, 1, 'original destination', 144, 0, 0, 0],
            terminal_must_equal_planned_prefix=True, maximum_prefix=144),
        request=dict(bytes=288, version=dict(offset=0, value=1), which_offset=8,
            which_normalization='original values-step int low32', destination_offset=16,
            destination_normalization='unchanged u64', values_offset=24, values_bytes=264,
            record_bytes=88, record_offsets=[24, 112, 200], order=['self', 'children', 'thread'],
            original_request_always_preserved=True),
        work=dict(bytes=4640, regions=REGIONS, stage_changed_bytes=144,
            stage_suffix_preserved_bytes=3952, private_scratch_may_change_on_late_refusal=True),
        check_order=['full-width exact root extents', 'full-width request version',
            'original values-step low32 selector and selected raw accounting record',
            'stage exactly144 bytes and construct the exact fixed-size planner request',
            'original complete ordinary owner and address planning',
            'original privileged terminal mapping and selected-page revalidation',
            'full-width copied count equals plan prefix and prefix <=144'],
        statuses=dict(success=0, shape_or_version=-22, values_status_full64_forwarded=True,
            recognized_planner_statuses=[-22, -5, -14], unexpected_planner_status=-5,
            complete_prefix144=0, partial_or_zero_prefix=-14,
            terminal_error_or_inconsistent_prefix=-5, result_is_component_disposition=True),
        graph=dict(objects=6, ordinary_objects=4, ordinary_records=8, ordinary_exports=6,
            ordinary_relocations=2, ordinary_metadata_bytes=2688, ordinary_gate_capacity=24,
            caller_contract=4, caller_records=4, caller_relocations=3, caller_metadata_bytes=1312,
            raw_privileged_terminals=1, unified_mixed_profile_gate_claimed=False),
        stack=stack_contract(),
        preconditions=['All roots are stable resident allocations with ordinary exclusivity/disjointness.',
            'Request backing is physically disjoint from every destination page; the terminal never receives the request root.',
            'The caller authenticates current task, coherent SELF/CHILDREN/THREAD values and page units.',
            'The owner root is the exact existing disk-init ownership context, aligned4096.',
            'The work root is aligned8; plan alignment8 and stage alignment4 follow from fixed offsets.',
            'Original terminal physical disjointness, identity mappings, CR3 and IF/DF requirements apply.',
            'No concurrent owner, mapping mutation or reader observes incomplete output publication.'],
        scope=dict(default_runtime_routing=False, actual_task_authority_authenticated=False,
            live_accounting_acquired=False, general_linux_fault_recovery=False,
            guest_qualified=False, privileged_host_execution=False, full_linux_acceptance='HOLD',
            supplied_accounting_and_existing_owned_page_transport=True,
            host_terminal_double_is_not_real_transfer=True, no_rollback_claimed=True))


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
        assert SOURCE.read_bytes() == raw
        assert ABI.read_bytes() == metadata
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH', bytes=len(raw), sha256=sha(raw),
        export=EXPORT, compiler_invocations=0, native_subject_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
