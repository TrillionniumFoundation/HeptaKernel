#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck saved223 binding and140 transport artifacts without executing code.

The caller must supply the complete105 result of the strict runtime verifier.
This module never compiles, loads a shared library, invokes a callee, boots a
guest, or reruns a changed-image control. It binds saved controls to their real
files and reconstructs the transport expectations from the recorded seed.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Saved NONBLOCK component verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

MASK = (1 << 64) - 1
GUARD = b'\xa7' * 64
BEGIN_REFUSALS = (1, 16, 1 << 32, (1 << 32) | 16, 1 << 63, MASK, MASK - 21)
BRIDGE_RESULTS = (0, 16, 18, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, (1 << 32) | 16, MASK)
END_RESULTS = (0, 16, 18, 1 << 32, (1 << 32) | 16, 1 << 63, MASK)
SENTINELS = (0x0123456789abcdef, 0xfedcba9876543210, 0x8877665544332211,
             0x1122334455667788, 0x8000000000000001, 0xffff00000000ffff)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=_sha(raw))


def _pairs(items):
    result = {}
    for name, value in items:
        assert name not in result, ('duplicate JSON key', name)
        result[name] = value
    return result


def _json(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=_pairs)


def _relative(name):
    assert isinstance(name, str) and name
    path = PurePosixPath(name)
    assert not path.is_absolute() and path.as_posix() == name
    assert all(part not in ('', '.', '..') for part in path.parts)
    return path


def _bound(item, path=None):
    assert isinstance(item, dict) and set(item) == {'path', 'bytes', 'sha256'}
    assert type(item['bytes']) is int and item['bytes'] >= 0
    assert isinstance(item['sha256'], str) and re.fullmatch('[0-9a-f]{64}', item['sha256'])
    target = Path(item['path'])
    assert target.is_absolute() and str(target.resolve()) == item['path']
    if path is not None:
        assert target == Path(path).resolve()
    assert _identity(target) == item, ('saved identity differs', str(target))
    return target


def _files(output):
    """Exact regular-file set; manifest names cannot redirect outside output."""
    output = Path(output)
    assert output.is_absolute() and output.resolve() == output and output.is_dir()
    result = {}
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink(), ('unexpected output symlink', str(path))
        mode = path.stat().st_mode
        if stat.S_ISDIR(mode):
            continue
        assert stat.S_ISREG(mode), ('non-regular output artifact', str(path))
        name = path.relative_to(output).as_posix()
        _relative(name)
        result[name] = _identity(path)
    return result


def _runtime(report, built):
    assert built['schema'] == 'heptakernel.disk-init-nonblock-runtime-build.v1'
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count'] == built['native']['linked_object_count'] == 105
    proof = built['syscall_exit_stack_proof']
    assert proof['schema'] == 'heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1'
    assert proof['status'] == 'PASS' and proof['complete105_authenticated'] is True
    assert proof['original104_prefix_reused_without_count_relaxation'] is True
    assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096 <= 262144
    assert _json(_bound(report['runtime_report'])) == built
    for name in ('linked', 'image'):
        _bound(built['executable'][name])
    rows = proof['complete_raw_object_binding']
    assert len(rows) == 105
    for row in rows:
        _bound(row['object'])
    return proof


def _report_file(report):
    output = Path(report['output'])
    assert output.is_absolute() and output.resolve() == output
    assert _json(output / 'report.json') == report
    return output, _identity(output / 'report.json')


def _inputs(report, required, *, exact, snapshots=None):
    saved = report['source_inputs']
    assert isinstance(saved, dict) and saved
    required = {str(Path(path).resolve().relative_to(ROOT)) for path in required}
    assert set(saved) == required if exact else required <= set(saved)
    total = 0
    for name, item in saved.items():
        _relative(name)
        source = _bound(item, ROOT / name)
        if snapshots is not None:
            target = Path(snapshots) / name
            assert not target.is_symlink()
            raw = target.read_bytes()
            assert raw == source.read_bytes()
            assert len(raw) == item['bytes'] and _sha(raw) == item['sha256']
        total += item['bytes']
    return dict(files=len(saved), bytes=total, fixed_required_sources=len(required),
                exact_source_set=exact, captured_sources_all_reread=True)


def _elf_text(raw):
    assert raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64
    offset = struct.unpack_from('<Q', raw, 40)[0]
    stride, count, strings_index = struct.unpack_from('<HHH', raw, 58)
    assert stride == 64 and 0 < strings_index < count
    assert 0 <= offset <= offset + stride * count <= len(raw)
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, offset + stride * i) for i in range(count)]
    strings = sections[strings_index]
    assert strings[1] == 3 and strings[4] + strings[5] <= len(raw)
    names = raw[strings[4]:strings[4] + strings[5]]
    wanted = []
    for row in sections:
        assert row[0] < len(names)
        if names[row[0]:].split(b'\0', 1)[0] == b'.text':
            assert row[1] == 1 and row[2] & 6 == 6 and row[4] + row[5] <= len(raw)
            wanted.append(raw[row[4]:row[4] + row[5]])
    assert len(wanted) == 1
    return wanted[0]


def _nonblock_names():
    names = [phase + '-' + suffix for phase in ('begin', 'end') for suffix in (
        'slot-address-not-frame', 'raw-slot', 'raw-length', 'context-root', 'context-length', 'call-target')]
    names += ['begin-status-narrowed', 'begin-status-reversed', 'begin-status-target',
        'provider-status-not-u32', 'provider-status-wrong-register', 'terminal-end-status-narrowed',
        'normal-end-status-narrowed', 'normal-end-status-reversed', 'normal-end-status-target',
        'actual-sidecar-shifted', 'actual-sidecar-truncated', 'claimed-sidecar-mismatches-symbol',
        'resident-context-truncated', 'original-usercopy-tail-overlap', 'actual-raw-root-misaligned']
    names += ['inventory-' + suffix for suffix in ('kind-downgrade', 'owner-omitted', 'owner-order-changed',
        'undeclared-inventory-field', 'owner-caller-hash', 'owner-source-identity', 'owner-ABI-identity')]
    names += ['policy-' + suffix for suffix in ('roots', 'status-width', 'reservation', 'owner-source', 'alternate-analyzer')]
    names += ['native-' + suffix for suffix in ('insufficient-margin', 'reservation-exhausted', 'call-alignment',
        'recursion', 'indirect-call')]
    assert len(names) == len(set(names)) == 44
    return ['nonblock-' + name for name in names]


def _control(control, output, artifacts, original_objects):
    name = control['name']
    assert _relative(name).parts == (name,)
    directory = output / name
    assert artifacts[name + '/result.json'] == _identity(directory / 'result.json')
    assert _json(directory / 'result.json') == control
    assert control['status'] == 'REJECT'
    assert control['changed_images_executed'] == control['guest_executions'] == 0
    assert isinstance(control['reason'], str)
    if control['stage'] in ('policy', 'nonblock_policy'):
        assert set(control) == {'name', 'status', 'stage', 'reason', 'changed_images_executed',
                                'guest_executions', 'policy'}
        _bound(control['policy'], directory / 'policy.json')
        assert control['policy'] == artifacts[name + '/policy.json']
        return
    fields = {'name', 'status', 'stage', 'reason', 'expected_callback_kind', 'expected_exit_kind',
        'expected_finish_kind', 'expected_stop_kind', 'expected_tls_kind',
        'image_identities_and_loaded_native_hashes_refreshed',
        'copied_raw_object_and_original_text_hash_refreshed', 'changed_images_executed',
        'guest_executions', 'low_level_control_has_no_runtime_admission_credit', 'images',
        'executable', 'physical', 'patches', 'symbols', 'raw_object_updates'}
    assert set(control) == fields
    assert control['stage'] in ('complete_proof', 'capture_entry', 'capture_return',
        'tls_callback', 'tls_physical', 'tls_graph', 'get_graph', 'nonblock_callback',
        'nonblock_physical', 'nonblock_inventory', 'nonblock_graph')
    assert control['image_identities_and_loaded_native_hashes_refreshed'] is True
    assert control['low_level_control_has_no_runtime_admission_credit'] is True
    files = dict(executable='executable.json', physical='physical-binding.json',
                 patches='patches.json', symbols='symbol-changes.json',
                 raw_object_updates='raw-object-updates.json')
    for key, filename in files.items():
        _bound(control[key], directory / filename)
        assert control[key] == artifacts[name + '/' + filename]
    executable = _json(directory / 'executable.json')
    _bound(executable['nonblock_metadata_inventory'], directory / 'complete105-metadata-inventory.json')
    assert executable['nonblock_metadata_inventory'] == artifacts[name + '/complete105-metadata-inventory.json']
    assert set(control['images']) == {'linked', 'image'}
    for key in ('linked', 'image'):
        item = control['images'][key]
        _bound(item, directory / (key + '.elf'))
        assert item == artifacts[name + '/' + key + '.elf'] == executable[key]
    patches = _json(directory / 'patches.json')
    assert isinstance(patches, list)
    for patch in patches:
        assert set(patch) == {'address', 'before', 'after'} and type(patch['address']) is int
        before, after = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
        assert len(before) == len(after) > 0 and before != after
    updates = _json(directory / 'raw-object-updates.json')
    assert isinstance(updates, dict)
    copied = control['copied_raw_object_and_original_text_hash_refreshed']
    assert type(copied) is bool and len(updates) == (1 if copied else 0)
    if control['stage'] in ('tls_graph', 'get_graph', 'nonblock_graph'):
        assert copied is True
    for original, item in updates.items():
        assert original in original_objects
        assert set(item) == {'path', 'object_sha256', 'original_text_sha256'}
        path = Path(item['path'])
        assert path.parent == directory and path.name == 'native-0.o'
        assert artifacts[name + '/' + path.name] == _identity(path)
        assert item['object_sha256'] == artifacts[name + '/' + path.name]['sha256']
        assert item['original_text_sha256'] == _sha(_elf_text(path.read_bytes()))


def verify_binding(report, built):
    """Read exact223 saved controls; never rerun their altered ELF inputs."""
    import test_disk_init_nonblock_runtime_binding as producer
    assert report['schema'] == producer.SCHEMA == 'heptakernel.disk-init-nonblock-runtime-binding-controls.v1'
    assert report['status'] == 'PASS' and report['runtime_qualified'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    assert report['guest_executions'] == report['changed_images_executed'] == 0
    assert (report['rejection_controls'], report['preserved_full_TLS_GET_rejection_controls'],
            report['nonblock_binding_and_graph_controls']) == (223, 179, 44)
    assert (report['native_object_count'], report['native_call_count'], report['native_export_count']) == (105, 43, 33)
    output, report_identity = _report_file(report)
    proof = _runtime(report, built)
    proof_path = _bound(report['proof'], output / 'proof.json')
    assert _json(proof_path) == proof
    manifest_path = _bound(report['artifact_manifest'], output / 'artifacts.json')
    artifacts = _json(manifest_path)
    assert isinstance(artifacts, dict) and artifacts
    before = _files(output)
    assert set(before) - {'report.json', 'artifacts.json'} == set(artifacts)
    for name, item in artifacts.items():
        _relative(name)
        _bound(item, output / name)
        assert before[name] == item
    assert artifacts['proof.json'] == report['proof']
    inputs = _inputs(report, producer.source_paths(), exact=True, snapshots=output / 'inputs')
    assert set(report['tools']) == {'objdump', 'python'}
    for item in report['tools'].values():
        _bound(item)
    assert report['tools']['objdump'] == proof['decoder']
    assert report['tools']['python'] == proof['interpreter']
    controls = report['controls']
    assert len(controls) == len({row['name'] for row in controls}) == 223
    assert all(not row['name'].startswith('nonblock-') for row in controls[:179])
    assert [row['name'] for row in controls[179:]] == _nonblock_names()
    assert Counter(row['stage'] for row in controls[179:]) == {
        'nonblock_callback':21, 'nonblock_physical':6, 'nonblock_inventory':7,
        'nonblock_policy':5, 'nonblock_graph':5}
    names = {row['name'] for row in controls}
    assert {name.split('/')[0] for name in artifacts if '/' in name and not name.startswith('inputs/')} == names
    assert {name for name in artifacts if name.endswith('/result.json') and not name.startswith('inputs/')} == {
        name + '/result.json' for name in names}
    original_objects = {row['object']['path'] for row in proof['complete_raw_object_binding']}
    for control in controls:
        _control(control, output, artifacts, original_objects)
    fields = dict(preserved_rejection_controls=80, preserved_pre_tls_rejection_controls=93,
        tls_argument_authority_dispatch_physical_and_native_controls=41,
        get_dispatch_work_guard_and_shared_graph_controls=45,
        stop_argument_alignment_restore_controls=13, finish_argument_guard_and_restore_controls=15,
        native_return_instruction_controls=7, observer_argument_and_guard_controls=9,
        reserved_stack_bytes=262144)
    for key, value in fields.items():
        assert report[key] == value
    for key in ('tls_graph', 'get_graph', 'stop_binding', 'initial_stack_bytes',
                'bridge_transitive_bound_bytes', 'publisher_transitive_bound_bytes',
                'observer_transitive_bound_bytes', 'finish_transitive_bound_bytes',
                'maximum_stack_bytes', 'required_stack_bytes'):
        assert report[key] == proof[key]
    for name in ('exit', 'callback', 'finish', 'tls'):
        assert report['expected_' + name + '_kind'] == proof['expected_' + name + '_kind']
        assert report['actual_' + name + '_kind'] == proof['actual_' + name + '_kind']
    assert report['expected_stop_kind'] == proof['expected_stop_kind']
    assert report['fatal_path_kind'] == proof['fatal_path_kind']
    assert _files(output) == before
    assert _identity(output / 'report.json') == report_identity
    return dict(status='VERIFIED', schema='heptakernel.nonblock105-binding-saved-readback.v1',
        report=report_identity, runtime_report=report['runtime_report'], artifact_manifest=report['artifact_manifest'],
        proof=report['proof'], artifact_files=len(artifacts),
        artifact_bytes=sum(item['bytes'] for item in artifacts.values()), controls=223,
        preserved_controls=179, nonblock_controls=44, source_inputs=inputs,
        complete_artifact_set_reread=True, every_control_result_reread=True,
        proof_equals_strictly_verified_complete105=True, changed_control_executions=0,
        native_executions=0, guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')


def _cases():
    for relocate in (False, True):
        for begin in BEGIN_REFUSALS:
            yield dict(begin=begin, bridge=MASK, end=0, relocate=relocate)
        for bridge in BRIDGE_RESULTS:
            for end in END_RESULTS:
                yield dict(begin=0, bridge=bridge, end=end, relocate=relocate)


def _words(values):
    assert isinstance(values, list)
    assert all(type(value) is int and 0 <= value <= MASK for value in values)
    return values


def _trace_rows(saved, symbols):
    assert set(saved) == {'seed', 'calls'} and re.fullmatch('[0-9a-f]{64}', saved['seed'])
    seed = bytes.fromhex(saved['seed'])
    cases, traces = list(_cases()), saved['calls']
    assert len(cases) == len(traces) == 140
    pointers0 = context0 = None
    root_hashes = 0
    for index, (case, row) in enumerate(zip(cases, traces)):
        assert set(row) == {'case', 'returned', 'choice', 'order', 'call_counts', 'arguments',
            'top', 'final', 'pointers', 'context_pointer', 'slot_pointer_after',
            'complete_root_comparisons', 'full_payload_and_both_guard_regions_equal'}
        assert row['case'] == case and type(row['case']['relocate']) is bool
        _words([row['case'][key] for key in ('begin', 'bridge', 'end')])
        pointers = _words(row['pointers']); assert len(pointers) == 3
        context, top = row['context_pointer'], row['top']
        _words([context, top, row['returned'], row['choice'], row['order'], row['slot_pointer_after']])
        assert all(value >= 64 and value % 16 == 0 for value in [*pointers, context])
        assert top > 8 and top % 16 == 0
        base = pointers[0] - 64 - symbols['transport_raw0']
        assert base >= 0
        assert pointers == [base + symbols['transport_raw' + str(i)] + 64 for i in range(3)]
        assert context == base + symbols['transport_context_backing'] + 64
        ranges = [(p - 64, p + 224) for p in pointers]
        ranges += [(context - 64, context + 122944),
                   (base + symbols['transport_slot_backing'], base + symbols['transport_slot_backing'] + 136)]
        ranges.sort()
        assert all(0 <= lo < hi <= MASK for lo, hi in ranges)
        assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
        if pointers0 is None:
            pointers0, context0 = pointers, context
        assert pointers == pointers0 and context == context0
        choice = 3 if case['begin'] else (1 if case['end'] == 0 else 2 if case['end'] == 16 else 3)
        order = 0x16 if case['begin'] else {1:0x1234, 2:0x1235, 3:0x1236}[choice]
        returned = case['begin'] if case['begin'] else case['end']
        assert (row['returned'], row['choice'], row['order']) == (returned, choice, order)
        assert _words(row['call_counts']) == ([1, 0, 0] if case['begin'] else [1, 1, 1])
        assert _words(row['final']) == [returned, top, *SENTINELS]
        arguments = row['arguments']; assert len(arguments) == 3
        assert all(len(_words(arg)) == 8 for arg in arguments)
        assert arguments[0][:4] == [pointers[0], 160, context, 122880]
        assert arguments[0][6:] == [top - 8, case['begin']]
        if case['begin']:
            assert arguments[1] == arguments[2] == [0] * 8
        else:
            provider = pointers[1] if case['relocate'] else pointers[0]
            end = pointers[2] if case['relocate'] else pointers[0]
            assert arguments[1][:6] == [provider, 160, 0x600000, 4096, context, 122880]
            assert arguments[2][:5] == [end, 160, context, 122880, case['bridge'] & 0xffffffff]
            assert arguments[1][6:] == [top - 8, case['bridge']]
            assert arguments[2][6:] == [top - 8, case['end']]
        slot = pointers[1 if case['begin'] else 2] if case['relocate'] else pointers[0]
        assert row['slot_pointer_after'] == slot
        assert row['full_payload_and_both_guard_regions_equal'] is True
        expected = []
        for root, size in enumerate((160, 160, 160, 122880)):
            payload = hashlib.shake_256(seed + struct.pack('<QQ', index, root)).digest(size)
            raw = GUARD + payload + GUARD
            expected.append(dict(bytes=len(raw), sha256=_sha(raw)))
        assert row['complete_root_comparisons'] == expected
        root_hashes += len(expected)
    return dict(calls=140, begin_refusals=14, provider_returns=126,
        root_payload_bytes=140 * (3 * 160 + 122880), recorded_guard_bytes=140 * 5 * 128,
        complete_root_hashes_recomputed=root_hashes, seed=seed.hex(),
        slot_pointer_recomputed=True, slot_guards_bound_by_original_saved_assertion=True,
        unconstrained_argument_registers_not_invented=True)


def _commands(report, output):
    tools = report['tools']
    expected = [
        [tools['cc']['path'], '-m64', '-c', '-fPIC', '-nostdlib',
         str(output / 'transport.S'), '-o', str(output / 'transport.o')],
        [tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
         '-o', str(output / 'transport.so'), str(output / 'transport.o')]]
    commands = report['commands']
    assert len(commands) == 2
    bound = report.get('historical_command_log_identity_bound', False)
    assert type(bound) is bool
    logs = []
    for index, (record, argv) in enumerate(zip(commands, expected)):
        assert set(record) == ({'argv', 'returncode', 'stdout', 'stderr'} if bound else {'argv', 'returncode'})
        assert record['argv'] == argv and type(record['returncode']) is int and record['returncode'] == 0
        for stream in ('stdout', 'stderr'):
            path = output / ('command-' + str(index) + '.' + stream)
            current = _identity(path)
            if bound:
                assert record[stream] == current
                _bound(record[stream], path)
            logs.append(current)
    return dict(commands=2, logs=logs, logs_read_completely=4,
        historical_command_log_identity_bound=bound,
        unbound_legacy_logs_are_first_observed_at_this_readback=not bound)


def verify_transport(report, built):
    """Recompute all140 saved traces; never call ctypes.CDLL or any native code."""
    import build_disk_init_nonblock_runtime as runtime
    import test_disk_init_nonblock_transport as producer
    assert report['schema'] == 'heptakernel.disk-init-nonblock-transport.v1' and report['status'] == 'PASS'
    assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
    for key in ('real_hia_owner_executions', 'original_runtime_image_executions',
                'privileged_calls', 'guest_executions'):
        assert report[key] == 0
    assert report['native_ordinary_semantics_qualified'] is report['pc_q35_execution_qualified'] is False
    assert (report['host_transport_calls'], report['begin_refusal_cases'], report['provider_return_cases']) == (140, 14, 126)
    output, report_identity = _report_file(report)
    _runtime(report, built)
    before = _files(output)
    expected_names = {'report.json', 'transport.S', 'transport.o', 'transport.so', 'traces.json',
                      'command-0.stdout', 'command-0.stderr', 'command-1.stdout', 'command-1.stderr'}
    assert set(before) == expected_names
    # The native producer chain captures imported modules. Its later importer
    # set is not the saved contract. Bind every captured identity and the fixed
    # runtime/proof/source minimum, as the unchanged runtime verifier does.
    inputs = _inputs(report, set(runtime.runtime_source_paths()) | {Path(producer.__file__).resolve()}, exact=False)
    assert set(report['tools']) == {'cc', 'ld', 'python'}
    for item in report['tools'].values():
        _bound(item)
    assert report['original_runtime_binding'] == built['native_nonblock_callback_binding']
    for field, name in (('fixture_source', 'transport.S'), ('fixture_object', 'transport.o'),
                        ('fixture_library', 'transport.so'), ('traces', 'traces.json')):
        _bound(report[field], output / name)
        assert report[field] == before[name]
    assert (output / 'transport.S').read_bytes() == producer.fixture_source()
    assert report['production_fragment_sha256'] == _sha(producer.production_fragment().encode())
    obj, lib = (output / 'transport.o').read_bytes(), (output / 'transport.so').read_bytes()
    for raw, kind in ((obj, 1), (lib, 3)):
        assert raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64
        assert struct.unpack_from('<HH', raw, 16) == (kind, 62)
    _elf_text(obj)
    parsed = runtime.elf(lib)
    symbols = {name:row['value'] for name, row in parsed['symbols'].items()}
    binding = runtime.nonblock_callback_binding(output / 'transport.so', output / 'transport.so', symbols)
    assert binding == report['production_transport_binding']
    assert binding['root_bytes'] == [160, 122880]
    assert (binding['begin_status_bits'], binding['bridge_status_bits'], binding['end_status_bits']) == (64, 32, 64)
    assert list(producer.cases()) == list(_cases())
    traces = _trace_rows(_json(output / 'traces.json'), symbols)
    assert report['root_payload_bytes_compared'] == traces['root_payload_bytes']
    assert report['root_guard_bytes_compared'] == traces['recorded_guard_bytes']
    flags = ('explicit_callee_test_doubles', 'full_u64_begin_and_end_results',
        'provider_result_zero_extended_from_u32', 'caller_saved_registers_clobbered_by_doubles',
        'root_reload_tested_after_captured_slot_changes', 'terminal_and_fatal_selection_after_end',
        'callee_saved_registers_preserved', 'original_stack_pointer_restored', 'whole_loaded_fixture_text_reread')
    assert all(report[key] is True for key in flags)
    commands = _commands(report, output)
    assert _files(output) == before
    assert _identity(output / 'report.json') == report_identity
    return dict(status='VERIFIED', schema='heptakernel.nonblock105-transport-saved-readback.v1',
        report=report_identity, runtime_report=report['runtime_report'],
        artifacts=before, source_inputs=inputs, trace_recomputation=traces,
        fixture_static_ELF_binding=binding, commands=commands,
        historical_command_log_identity_bound=commands['historical_command_log_identity_bound'],
        complete_artifact_set_reread=True, shared_libraries_loaded=0,
        new_native_executions=0, new_guest_executions=0, original_host_transport_calls_rechecked=140,
        runtime_qualified=False, full_linux_acceptance='HOLD')
