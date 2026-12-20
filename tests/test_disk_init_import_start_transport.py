#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute all original 576 vectors through the complete import-start transport."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shlex
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start transport requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_transport_binding as binding
import disk_init_import_start_model as model
import ext2_vfs_fixture_support as fixtures
import hia_object_snapshot as custody

native, prior, layout = binding.native, binding.prior, binding.layout
sha, identity = native.sha, native.identity
SCHEMA = 'heptakernel.disk-init-import-start-transport.v1'
HARNESS = ROOT / 'tests/fixtures/disk_init_import_start_transport.c'
MASK = (1 << 64) - 1
GUARD = b'\x6b' * 32
SIZES = (4194304, 619, 9024)
SCALARS = ('result', 'entry_rsp', 'call_rsp', 'return_rsp', 'exit_rsp', 'successor_admitted',
    'fatal_calls', 'fatal_status', 'control_address', 'state_address', 'disk_address', 'reuse',
    'snapshot_status', 'controlled_status', 'controlled_calls', 'complete_text_comparisons',
    'complete_disk_comparisons', 'complete_request_comparisons')


def source_paths():
    return sorted(set(binding.source_paths()) | native.python_closure(
        [Path(__file__), Path(model.__file__), Path(fixtures.__file__), Path(custody.__file__)]) | {HARNESS})


def verify_fixture(manifest, output, freeze):
    directory = Path(output) / 'fixture'
    assert json.loads((directory / 'manifest.json').read_bytes()) == manifest
    assert (manifest['block_size'], manifest['inode_size'], manifest['revision']) == (1024, 128, 0)
    assert manifest['block_count'] == 4096 and manifest['image_bytes'] == SIZES[0]
    assert manifest['schema'] == 'heptakernel.ext2-vfs-fixture.v1'
    assert manifest['frozen_monotonic_ns'] == freeze
    assert manifest['created_monotonic_ns'] > freeze and manifest['vfs_authored_monotonic_ns'] > freeze
    assert manifest['independent_dump_verified'] is manifest['compact'] is True
    assert manifest['host_mounts'] == 0 and manifest['vfs_capacity_bytes'] == 4096
    image = Path(manifest['image'])
    assert image == directory / 'ext2.img'
    image_id = identity(image)
    assert (image_id['bytes'], image_id['sha256']) == (SIZES[0], manifest['image_sha256'])
    assert set(manifest['tools']) == {'mke2fs', 'debugfs', 'e2fsck'}
    for row in manifest['tools'].values():
        assert identity(row['path'])['sha256'] == row['sha256']
    assert json.loads((directory / 'commands.json').read_bytes()) == manifest['commands']
    seen = set()
    for row in manifest['commands']:
        assert row['exit'] == 0
        assert row['environment_overrides'] == dict(LC_ALL='C', MKE2FS_CONFIG='/dev/null')
        for stream in ('stdout', 'stderr'):
            path = Path(row[stream])
            assert path.is_relative_to(directory) and sha(path.read_bytes()) == row[stream + '_sha256']
        if Path(row['stdout']).name.startswith('vfs-stat-'):
            argv = row['argv']
            assert len(argv) == 4 and argv[:2] == [manifest['tools']['debugfs']['path'], '-R']
            assert argv[3] == str(image)
            operation, selected = shlex.split(argv[2])
            assert operation == 'stat' and selected not in seen
            assert fixtures.base.debugfs_metadata(Path(row['stdout']).read_text(), 1024) == manifest['metadata'][selected]
            seen.add(selected)
    assert seen == set(manifest['metadata'])
    for selected, row in manifest['files'].items():
        payload = Path(row['payload_path'])
        assert payload.is_relative_to(directory)
        raw = payload.read_bytes()
        assert (len(raw), sha(raw)) == (row['size'], row['sha256'])
        assert row['metadata'] == manifest['metadata'][selected]
    files = model.oracle_files(manifest)
    assert model.REQUEST == layout.REQUEST and model.SIZES == SIZES
    for path, length in ((b'/vfs/alpha.bin', 4096), (b'/vfs/beta.bin', 3073)):
        assert len(files[path]['payload']) == length
    return dict(image=image_id, geometry=[1024, 128, 0], metadata_observations=len(seen),
        payloads=len(manifest['files']), full_debugfs_payload_and_metadata_reread=True)


def expected(case, files, controlled):
    if case['snapshot_status']:
        return case['snapshot_status'], case['control'], case['state']
    if controlled:
        return case['controlled_status'], case['control'], case['state']
    return model.prediction(case['control'], case['state'], SIZES, 'valid', files)


def planned_cases(seed, files):
    old = prior.planned_cases(seed)
    rows, resident = [], bytes(SIZES[2])
    for row in old:
        if not row['reuse']:
            resident = bytes(SIZES[2])
        case = dict(row, snapshot_status=row['upstream_status'], controlled_status=0,
            control=row['runtime'] + layout.REQUEST, state=resident)
        result, control, resident = expected(case, files, False)
        projection_result, projection = prior.prediction(row['runtime'], row['upstream_status'])
        assert control[:512] == projection and control[512:] == layout.REQUEST
        if row['upstream_status']:
            assert result == row['upstream_status']
        else:
            assert result in (0, (-16) & MASK)
        case['legacy_projection_result'] = projection_result
        rows.append(case)
    assert len(rows) == 576
    assert [{key: row[key] for key in old[0]} for row in rows] == old
    return rows


def controlled_cases(seed):
    rows = []
    for index, status in enumerate(prior.UPSTREAM_STATUSES):
        label = f'coordinator-u64-{index}-{status}'
        control = hashlib.shake_256(seed + label.encode() + b'control').digest(512) + layout.REQUEST
        resident = hashlib.shake_256(seed + label.encode() + b'state').digest(SIZES[2])
        rows.append(dict(name=label, reuse=0, snapshot_status=0, controlled_status=status,
            control=control, state=resident, sequence_index=index))
    assert len(rows) == 9
    return rows


def text_description(executable, controlled):
    parsed = native.elf(Path(executable).read_bytes())
    text = parsed['sections']['.text']
    offset = lambda name: parsed['symbols'][name]['value'] - text['address']
    result = dict(text=text['data'], anchor_offset=offset('import_start_transport_invoke'),
        caller_offset=offset(native.EXPORT), prepare_offset=MASK if controlled else offset(native.PREPARE),
        import_offset=MASK if controlled else offset(native.IMPORT))
    assert all(0 <= value < len(result['text']) for key, value in result.items()
        if key != 'text' and value != MASK)
    return result


def make_input(cases, text, transport, disk, controlled):
    assert len(disk) == SIZES[0] and len(transport) == 58
    raw = bytearray(b'H101TIN1' + struct.pack('<8Q', len(cases), int(controlled), len(text['text']),
        text['anchor_offset'], len(transport), text['caller_offset'], text['prepare_offset'], text['import_offset']))
    raw += text['text'] + transport + disk + layout.REQUEST
    for row in cases:
        raw += struct.pack('<3Q', row['reuse'], row['snapshot_status'], row['controlled_status'])
        raw += row['control'] + row['state']
    return bytes(raw)


def parse_input(raw, cases, text, transport, disk, controlled):
    assert raw == make_input(cases, text, transport, disk, controlled)
    cursor = 72 + len(text['text']) + len(transport) + len(disk) + 107
    rows = []
    for _ in cases:
        reuse, snapshot, status = struct.unpack_from('<3Q', raw, cursor)
        cursor += 24
        control = raw[cursor:cursor + 619]; cursor += 619
        resident = raw[cursor:cursor + 9024]; cursor += 9024
        rows.append(dict(reuse=reuse, snapshot_status=snapshot, controlled_status=status,
            control=control, state=resident))
    assert cursor == len(raw)
    return rows


def parse_output(raw, count, controlled, disk):
    assert raw[:8] == b'H101TOU1'
    assert struct.unpack_from('<3Q', raw, 8) == (count, int(controlled), binding.DISK)
    cursor, rows = 32, []
    for _ in range(count):
        values = struct.unpack_from('<18Q', raw, cursor); cursor += 144
        control = raw[cursor:cursor + 683]; cursor += 683
        resident = raw[cursor:cursor + 9088]; cursor += 9088
        assert len(control) == 683 and len(resident) == 9088
        rows.append(dict(zip(SCALARS, values), control_guarded=control, state_guarded=resident))
    assert raw[cursor:cursor + SIZES[0]] == disk; cursor += SIZES[0]
    assert raw[cursor:cursor + 8] == b'H101END1'; cursor += 8
    assert struct.unpack_from('<Q', raw, cursor)[0] == 2; cursor += 8
    assert cursor == len(raw)
    return rows


def validate_observation(case, observed, previous, files, controlled):
    result, control, resident = expected(case, files, controlled)
    assert observed['result'] == result
    assert observed['successor_admitted'] == int(result == 0)
    assert observed['fatal_calls'] == int(result != 0) and observed['fatal_status'] == result
    assert observed['control_guarded'] == GUARD + control + GUARD
    assert observed['state_guarded'] == GUARD + resident + GUARD
    assert observed['control_guarded'][32 + 512:-32] == layout.REQUEST
    assert observed['entry_rsp'] == observed['exit_rsp']
    assert observed['call_rsp'] == observed['return_rsp'] == observed['entry_rsp'] - 8
    assert observed['entry_rsp'] % 16 == 8 and observed['call_rsp'] % 16 == 0
    assert observed['control_address'] % 16 == observed['state_address'] % 16 == 0
    assert observed['disk_address'] == binding.DISK
    assert observed['reuse'] == case['reuse'] and observed['snapshot_status'] == case['snapshot_status']
    assert observed['controlled_status'] == case['controlled_status']
    assert observed['controlled_calls'] == int(controlled and case['snapshot_status'] == 0)
    assert all(observed[name] == 2 for name in ('complete_text_comparisons', 'complete_disk_comparisons', 'complete_request_comparisons'))
    ranges = sorted((observed[name + '_address'], observed[name + '_address'] + size)
                    for name, size in zip(('disk', 'control', 'state'), SIZES, strict=True))
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    assert all(not first <= observed[rsp] < last for first, last in ranges
        for rsp in ('entry_rsp', 'call_rsp', 'return_rsp', 'exit_rsp'))
    if case['reuse']:
        assert previous is not None
        assert previous['control_guarded'] == GUARD + case['control'] + GUARD
        assert previous['state_guarded'] == GUARD + case['state'] + GUARD
        assert previous['control_address'] == observed['control_address']
        assert previous['state_address'] == observed['state_address']
    if controlled:
        assert control == case['control'] and resident == case['state']
    else:
        _, projected = prior.prediction(case['control'][:512], case['snapshot_status'])
        # Only actual memory is projected. EBUSY is not changed into a zero
        # scalar or a successful successor marker for the old transport.
        assert observed['control_guarded'][32:544] == projected
        if case['snapshot_status']:
            assert control == case['control'] and resident == case['state']
        else:
            for start, size in prior.PRESERVED:
                assert control[start:start + size] == case['control'][start:start + size]


def trace_row(index, case, observed, controlled):
    result = {name: observed[name] for name in SCALARS}
    result.update(index=index, name=case['name'], controlled=controlled,
        control_before_hex=case['control'].hex(), state_before_hex=case['state'].hex(),
        control_after_guarded_hex=observed['control_guarded'].hex(),
        state_after_guarded_hex=observed['state_guarded'].hex())
    if not controlled:
        result.update({key: case[key] for key in ('counter', 'dirty_seed', 'sequence_index', 'legacy_projection_result')})
    return result


def replay_trace(path, cases, observations, files, controlled):
    counts = dict(transport_attempts=0, native_coordinator_entries=0, compiled_control_calls=0,
        successful_successor_admissions=0, snapshot_refusals=0, coordinator_refusals=0,
        old_runtime_projections=0, reused_root_attempts=0, complete_disk_comparisons=0,
        snapshot_high_only_refusals=0, coordinator_high_only_control_refusals=0)
    previous = None
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for index, line in enumerate(stream):
            assert index < len(cases)
            case, observed = cases[index], observations[index]
            assert json.loads(line) == trace_row(index, case, observed, controlled)
            validate_observation(case, observed, previous, files, controlled)
            previous = observed
            entered = case['snapshot_status'] == 0
            counts['transport_attempts'] += 1
            counts['native_coordinator_entries'] += int(entered and not controlled)
            counts['compiled_control_calls'] += observed['controlled_calls']
            counts['successful_successor_admissions'] += observed['successor_admitted']
            counts['snapshot_refusals'] += int(not entered)
            counts['coordinator_refusals'] += int(entered and observed['result'] != 0)
            counts['old_runtime_projections'] += int(not controlled)
            counts['reused_root_attempts'] += observed['reuse']
            counts['complete_disk_comparisons'] += observed['complete_disk_comparisons']
            counts['snapshot_high_only_refusals'] += int(case['snapshot_status'] != 0 and case['snapshot_status'] & 0xffffffff == 0)
            counts['coordinator_high_only_control_refusals'] += int(controlled and observed['result'] != 0 and observed['result'] & 0xffffffff == 0)
    assert counts['transport_attempts'] == len(cases)
    if controlled:
        assert (counts['transport_attempts'], counts['native_coordinator_entries'], counts['compiled_control_calls'],
            counts['successful_successor_admissions'], counts['coordinator_refusals']) == (9, 0, 9, 2, 7)
        assert counts['coordinator_high_only_control_refusals'] == 3
    else:
        assert (counts['transport_attempts'], counts['native_coordinator_entries'], counts['compiled_control_calls'],
            counts['successful_successor_admissions'], counts['snapshot_refusals'], counts['coordinator_refusals'],
            counts['old_runtime_projections'], counts['reused_root_attempts']) == (576, 128, 0, 64, 448, 64, 576, 512)
        assert counts['snapshot_high_only_refusals'] == 192
    return counts


def _native_rows(built):
    return {name: built['caller'] if name == native.EXPORT else built['providers'][name]
            for name in native.CALL_TARGETS}


def _reread_sources(report):
    output = Path(report['output'])
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        saved = (output / 'inputs' / name).read_bytes()
        assert len(saved) == row['bytes'] and sha(saved) == row['sha256']
    assert report['source_binding'] == binding.source_binding()


def verify_saved(report_or_path):
    report = json.loads(Path(report_or_path).read_bytes()) if isinstance(report_or_path, (str, Path)) else report_or_path
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    _reread_sources(report)
    output = Path(report['output'])
    for name in ('native_report', 'native_report_snapshot', 'proposed_boot_source', 'production_fragment',
                 'host_wrapper_assembly', 'seed', 'artifact_manifest'):
        assert identity(report[name]['path']) == report[name]
    assert Path(report['native_report']['path']).read_bytes() == Path(report['native_report_snapshot']['path']).read_bytes()
    built = native.verify(report['native_report']['path'])
    assert report['native_qualification'] == dict(objects=3, exports=3, compiles=10, gates=3,
        stack=built['stack'], original_providers_byte_identical=True)
    original_boot = (output / 'inputs' / binding.legacy.BOOT.relative_to(ROOT)).read_bytes()
    proposed = binding.proposed_source(original_boot)
    assert Path(report['proposed_boot_source']['path']).read_bytes() == proposed
    fragment = binding.production_fragment(proposed)
    assert Path(report['production_fragment']['path']).read_text() == fragment
    assert Path(report['host_wrapper_assembly']['path']).read_text() == binding.assembly_fixture(fragment)
    for row in report['tools'].values():
        assert identity(row['path']) == row
    for row in report['commands']:
        assert row['returncode'] == 0 and row['timeout_seconds'] == 120
        for key in ('stdout', 'stderr', 'stdin'):
            if key in row:
                assert identity(row[key]['path']) == row[key]
    manifest = json.loads((output / 'fixture/manifest.json').read_bytes())
    assert report['fixture_readback'] == verify_fixture(manifest, output, report['native_frozen_monotonic_ns'])
    files = model.oracle_files(manifest)
    disk = Path(manifest['image']).read_bytes()
    seed = Path(report['seed']['path']).read_bytes()
    assert len(seed) == 32
    results = {}
    for name, controlled in (('native', False), ('coordinator-u64-control', True)):
        campaign = report['campaigns'][name]
        for row in campaign['immutable_link_inputs']['object_identities']:
            assert identity(row['path']) == row
        assert campaign['immutable_link_inputs']['seals'] == 15
        assert campaign['immutable_link_inputs']['sha256'] == [row['sha256']
            for row in campaign['immutable_link_inputs']['object_identities']]
        for key in ('executable', 'input', 'observations', 'trace', 'case_inventory'):
            assert identity(campaign[key]['path']) == campaign[key]
        executable = Path(campaign['executable']['path'])
        transport = binding.bind_host_transport(executable)
        assert transport == campaign['transport_binding']
        if not controlled:
            assert native.text_bindings(_native_rows(built), executable) == campaign['native_text_binding']
        else:
            symbols = native.elf(executable.read_bytes())['symbols']
            assert native.PREPARE not in symbols and native.IMPORT not in symbols
        text = text_description(executable, controlled)
        cases = controlled_cases(seed) if controlled else planned_cases(seed, files)
        assert json.loads(Path(campaign['case_inventory']['path']).read_bytes()) == case_inventory(cases)
        inputs = parse_input(Path(campaign['input']['path']).read_bytes(), cases, text,
            bytes.fromhex(transport['transport_bytes_hex']), disk, controlled)
        assert inputs == [{key: row[key] for key in ('reuse', 'snapshot_status', 'controlled_status', 'control', 'state')}
                          for row in cases]
        observations = parse_output(Path(campaign['observations']['path']).read_bytes(), len(cases), controlled, disk)
        replay = replay_trace(campaign['trace']['path'], cases, observations, files, controlled)
        assert replay == campaign['independent_trace_readback']
        results[name] = replay
    artifacts = json.loads(Path(report['artifact_manifest']['path']).read_bytes())
    actual_paths = {str(p.relative_to(output)) for p in output.rglob('*') if p.is_file()
        and p not in (output / 'report.json', output / 'artifacts.json')}
    assert set(artifacts) == actual_paths
    for name, row in artifacts.items():
        assert identity(output / name) == row
    assert report['guest_executions'] == report['privileged_operations'] == report['device_io_operations'] == 0
    assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['native_coordinator_entries'] == 128 and report['compiled_control_calls'] == 9
    assert report['old_runtime_projection_attempts'] == 576
    return dict(status='PASS', campaigns=results, original_576_vectors_preserved=True,
        saved_roots_replayed=585, new_native_entries=0, new_compiled_control_calls=0, guest_executions=0)


def case_inventory(cases):
    return [{**{key: value for key, value in row.items() if not isinstance(value, bytes)},
        **{key + '_sha256': sha(value) for key, value in row.items() if isinstance(value, bytes)}} for row in cases]


def run(native_report, output):
    assert platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64')
    native_report, output = Path(native_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), commands=[], campaigns={},
        runtime_qualified=False, guest_executions=0, privileged_operations=0, device_io_operations=0,
        full_linux_acceptance='HOLD', whole_image_stack_qualified=False,
        ordinary_process_owned_fixed_mapping=True, hardware_physical_memory_access=False)
    try:
        report['source_binding'] = binding.source_binding()
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in report['source_inputs'].items():
            path = output / 'inputs' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256'] and len(raw) == row['bytes']
            path.write_bytes(raw)
        report['native_report'] = identity(native_report)
        native_raw = native_report.read_bytes()
        (output / 'native-report.json').write_bytes(native_raw)
        report['native_report_snapshot'] = identity(output / 'native-report.json')
        built = native.verify(json.loads(native_raw))
        freeze = time.monotonic_ns()
        report['native_frozen_monotonic_ns'] = freeze
        report['native_qualification'] = dict(objects=3, exports=3, compiles=10, gates=3,
            stack=built['stack'], original_providers_byte_identical=True)
        proposed = binding.proposed_source(binding.legacy.BOOT.read_bytes())
        fragment = binding.production_fragment(proposed)
        (output / 'proposed-boot.S').write_bytes(proposed)
        (output / 'production-fragment.S').write_text(fragment)
        wrapper = output / 'transport.S'
        wrapper.write_text(binding.assembly_fixture(fragment))
        report['proposed_boot_source'] = identity(output / 'proposed-boot.S')
        report['production_fragment'] = identity(output / 'production-fragment.S')
        report['host_wrapper_assembly'] = identity(wrapper)
        tools = {}
        for name in ('cc', 'as', 'ld'):
            found = shutil.which(name)
            assert found is not None, name
            tools[name] = identity(Path(found).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        command_dir = output / 'commands'
        command_dir.mkdir()
        def command(argv, *, stdin_path=None, stdout_path=None, pass_fds=()):
            index = len(report['commands'])
            out = Path(stdout_path) if stdout_path else command_dir / f'{index:02d}.stdout'
            err = command_dir / f'{index:02d}.stderr'
            started = time.monotonic_ns()
            row = dict(argv=list(map(str, argv)), returncode=None, timeout_seconds=120)
            try:
                with (open(stdin_path, 'rb') if stdin_path else open(os.devnull, 'rb')) as stdin:
                    with out.open('wb') as stdout, err.open('wb') as stderr:
                        proc = subprocess.run(row['argv'], stdin=stdin, stdout=stdout, stderr=stderr,
                            pass_fds=tuple(pass_fds), timeout=120, check=False)
                row['returncode'] = proc.returncode
            except BaseException as error:
                row['error'] = repr(error)
                raise
            finally:
                row['elapsed_ns'] = time.monotonic_ns() - started
                for key, path in (('stdout', out), ('stderr', err), ('stdin', stdin_path)):
                    if path is not None and Path(path).is_file():
                        row[key] = identity(path)
                report['commands'].append(row)
            assert proc.returncode == 0, (row['argv'], proc.returncode, str(err))
            return row
        manifest = fixtures.generate_image(output / 'fixture', 1024, 128, 0,
            frozen_monotonic_ns=freeze, block_count=4096)
        report['fixture_readback'] = verify_fixture(manifest, output, freeze)
        files = model.oracle_files(manifest)
        disk = Path(manifest['image']).read_bytes()
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        s_object = output / 'transport-assembly.o'
        command([tools['as']['path'], '--64', '-o', s_object, wrapper])
        tool_prefix = str(Path(tools['ld']['path']).parent) + '/'
        for name, controlled in (('native', False), ('coordinator-u64-control', True)):
            directory = output / name
            directory.mkdir()
            campaign = dict(controlled=controlled)
            report['campaigns'][name] = campaign
            c_object = directory / 'transport-c.o'
            command([tools['cc']['path'], '-B' + tool_prefix, '-O2', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-fPIE', '-fno-common', '-DTRANSPORT_CONTROL=' + str(int(controlled)), '-c',
                output / 'inputs' / HARNESS.relative_to(ROOT), '-o', c_object])
            paths = [c_object, s_object]
            if not controlled:
                paths += [Path(row['path']) for row in _native_rows(built).values()]
            object_ids = [identity(path) for path in paths]
            executable = directory / 'import-start-transport'
            with custody.sealed_objects(paths, [row['sha256'] for row in object_ids]) as sealed:
                command([tools['cc']['path'], '-B' + tool_prefix, '-pie', '-Wl,-Bsymbolic', '-Wl,-z,noexecstack',
                    '-Wl,-z,now', '-Wl,--build-id=none', '-o', executable, *sealed['paths']],
                    pass_fds=sealed['descriptors'])
                custody.verify_originals(paths, sealed['payloads'])
                campaign['immutable_link_inputs'] = dict(object_identities=object_ids,
                    sha256=sealed['sha256'], seals=sealed['seals'])
            campaign['executable'] = identity(executable)
            campaign['transport_binding'] = binding.bind_host_transport(executable)
            if not controlled:
                campaign['native_text_binding'] = native.text_bindings(_native_rows(built), executable)
            text = text_description(executable, controlled)
            transport = bytes.fromhex(campaign['transport_binding']['transport_bytes_hex'])
            cases = controlled_cases(seed) if controlled else planned_cases(seed, files)
            native.write_json(directory / 'case-inventory.json', case_inventory(cases))
            campaign['case_inventory'] = identity(directory / 'case-inventory.json')
            input_path, observations_path = directory / 'input.bin', directory / 'observations.bin'
            input_path.write_bytes(make_input(cases, text, transport, disk, controlled))
            campaign['input'] = identity(input_path)
            parse_input(input_path.read_bytes(), cases, text, transport, disk, controlled)
            command([executable], stdin_path=input_path, stdout_path=observations_path)
            campaign['observations'] = identity(observations_path)
            observed = parse_output(observations_path.read_bytes(), len(cases), controlled, disk)
            trace_path = directory / 'calls.jsonl.gz'
            previous = None
            with gzip.GzipFile(filename=str(trace_path), mode='wb', mtime=0) as trace:
                for index, (case, after) in enumerate(zip(cases, observed, strict=True)):
                    # Save the actual observation before its semantic comparison.
                    trace.write((json.dumps(trace_row(index, case, after, controlled), sort_keys=True) + '\n').encode())
                    trace.flush()
                    validate_observation(case, after, previous, files, controlled)
                    previous = after
            campaign['trace'] = identity(trace_path)
            campaign['independent_trace_readback'] = replay_trace(trace_path, cases, observed, files, controlled)
        artifacts = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*')) if path.is_file()}
        native.write_json(output / 'artifacts.json', artifacts)
        report['artifact_manifest'] = identity(output / 'artifacts.json')
        report.update(status='PASS', native_coordinator_entries=128, compiled_control_calls=9,
            old_runtime_projection_attempts=576, original_runtime_scalar_not_used_as_actual_coordinator_result=True,
            original_cases_reused_without_removal=True, genuine_provider_objects=3,
            complete_control_bytes=619, complete_state_bytes=9024, complete_disk_bytes=4194304,
            original_512_projection_plus_explicit_107_copy=True, readonly_disk_map_fixed_noreplace=True,
            occupied_fixed_address_is_refused_without_overwrite=True, complete_loaded_text_checked_before_and_after=True,
            snapshot_full_u64_guard=True, coordinator_full_u64_guard=True, old_snapshot_provider_calls=0,
            next_exec_start_calls=0, original_prepare_and_import_invoked_inside_native_graph=True)
        report['saved_replay'] = verify_saved(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.native_report is None and args.output is None
        result = verify_saved(args.verify_only)
    else:
        assert args.native_report is not None and args.output is not None
        report = run(args.native_report, args.output)
        result = dict(status=report['status'], original_vectors=576, native_coordinator_entries=128,
            compiled_control_calls=9, runtime_qualified=False, guest_executions=0)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
