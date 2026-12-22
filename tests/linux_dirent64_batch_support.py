#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native compilation/admission and guarded transport for dirent64 batches."""
from __future__ import annotations
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('dirent64 verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_views as views
from hia_link_scalar_support import elf
from hia_link_views_support import GuardedView, abi_records, bundle, gate_call_guarded
from hia_object_snapshot import sealed_objects, verify_originals

SOURCE = ROOT / 'src/linux_dirent64_batch.hepta'
ABI = ROOT / 'compatibility/native-linux-dirent64-batch-abi.json'
LINUX_LOCK = ROOT / 'compatibility/native-linux-dirent64-batch-linux-source-lock.json'
GATE_SOURCE = ROOT / 'src/hia_view_prelink.hepta'
EXPORT = 'native_linux_dirent64_batch'
PARAMETERS = [6, 7, 7]
MASK64 = (1 << 64) - 1

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)

def source_paths():
    shared = (
        'tools/bootstrap_hia_link_views.py', 'tools/bootstrap_hia_link_scalar.py',
        'tools/bootstrap_hia_kernel.py', 'tools/hia_object_snapshot.py',
        'tests/hia_link_scalar_support.py', 'tests/hia_link_views_support.py',
        'tests/test_hia_link_scalar.py', 'src/hia_view_prelink.hepta',
        'compatibility/hia-toolchain-lock.json',
        'compatibility/hia-link-views-toolchain-lock.json',
        'compatibility/hia-link-scalar-toolchain-lock.json',
        'compatibility/hia-kernel-toolchain-lock.json')
    lock = json.loads(LINUX_LOCK.read_bytes())
    return sorted({SOURCE, ABI, LINUX_LOCK, Path(__file__).resolve(),
                   ROOT / 'tests/test_linux_dirent64_batch.py',
                   ROOT / 'tests/test_linux_dirent64_batch_records.py',
                   *(ROOT / p for p in shared),
                   *(ROOT / row['path'] for row in lock['source_files'])})

def check_contract():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.native-linux-dirent64-batch-abi.v1'
    assert abi['export'] == EXPORT and abi['effect_mask'] == 14
    assert abi['parameters'] == ['snapshot:readbuf', 'request:mutbuf', 'output:mutbuf']
    assert abi['snapshot']['max_entries'] == 64 and abi['snapshot']['slot_bytes'] == 4128
    assert abi['request']['exact_bytes'] == 32
    assert abi['output']['offsets'] == dict(d_ino=0, d_off=8, d_reclen=16, d_type=18, d_name=19)
    assert not abi['default_runtime_integrated'] and abi['full_linux_acceptance'] == 'HOLD'
    lock = json.loads(LINUX_LOCK.read_bytes())
    assert lock['schema'] == 'heptakernel.native-linux-dirent64-batch-linux-source.v1'
    assert lock['commit'] == abi['linux_reference']['commit'] and len(lock['source_files']) == 7
    for row in lock['source_files']:
        raw = (ROOT / row['path']).read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == row['git_blob']
    return dict(abi=identity(ABI), linux_lock=identity(LINUX_LOCK),
                linux_tag=lock['tag'], linux_commit=lock['commit'])

def qualify(core, compiler_directory):
    core = Path(core).resolve()
    compiler_directory = Path(compiler_directory).resolve()
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(core.read_bytes()) == core_lock['compiler_sha256']
    original = core.parent / 'bootstrap-report.json'
    receipt = json.loads(original.read_bytes())
    assert receipt['schema'] == 'heptakernel.hia-bootstrap.v1' and receipt['status'] == 'PASS'
    assert receipt['native_compiler_sha256'] == core_lock['compiler_sha256']
    assert receipt['native_compiler_bytes'] == core.stat().st_size
    assert receipt['compiler_source_sha256'] == core_lock['compiler_source_sha256']
    assert receipt['source']['commit'] == core_lock['commit'] and receipt['source']['worktree_clean']
    assert len(receipt['standalone_rebuilds']) == 2
    assert all(r['exit_code'] == 0 and r['sha256'] == core_lock['compiler_sha256']
               for r in receipt['standalone_rebuilds'])
    qualified = views.validate_compiler(compiler_directory)
    assert sha(GATE_SOURCE.read_bytes()) == views.load_lock()['prelink_source_sha256']
    return dict(core_binary=identity(core), core_original_bootstrap=identity(original),
                views_binary=identity(compiler_directory / 'compiler-rebuilt-2'),
                views_original_qualification=qualified, new_bootstraps=0)

def run_logged(directory, name, argv, *, stdin=None, env=None, pass_fds=(), timeout=90):
    directory = Path(directory)
    command = dict(argv=list(map(str, argv)), cwd=str(Path.cwd()),
                   stdin_bytes=len(stdin) if stdin is not None else None,
                   stdin_sha256=sha(stdin) if stdin is not None else None,
                   environment=env, inherited_fds=list(pass_fds), timeout_seconds=timeout)
    write_json(directory / (name + '.command.json'), command)
    started = time.time()
    try:
        result = subprocess.run(command['argv'], input=stdin, env=env, capture_output=True,
                                timeout=timeout, pass_fds=pass_fds)
    except BaseException as error:
        timed_out = isinstance(error, subprocess.TimeoutExpired)
        stdout = (error.output or b'') if timed_out else b''
        stderr = (error.stderr or b'') if timed_out else b''
        assert isinstance(stdout, bytes) and isinstance(stderr, bytes)
        (directory / (name + '.stdout')).write_bytes(stdout)
        (directory / (name + '.stderr')).write_bytes(stderr)
        # An interrupted subprocess.run may have started a child. Unknown is
        # deliberately not counted as zero; timeout does establish a start.
        started_child = True if timed_out else False if isinstance(error, FileNotFoundError) else None
        write_json(directory / (name + '.status.json'),
                   dict(status='FAIL', started_unix=started, finished_unix=time.time(),
                        seconds=time.time() - started, error=repr(error), exit_code=None,
                        process_started=started_child, timed_out=timed_out,
                        output_capture_complete=False, stdout_bytes=len(stdout), stderr_bytes=len(stderr)))
        raise
    (directory / (name + '.stdout')).write_bytes(result.stdout)
    (directory / (name + '.stderr')).write_bytes(result.stderr)
    write_json(directory / (name + '.status.json'),
               dict(status='PASS' if result.returncode == 0 else 'FAIL', exit_code=result.returncode,
                    started_unix=started, finished_unix=time.time(), seconds=time.time() - started,
                    process_started=True, timed_out=False, output_capture_complete=True,
                    stdout_bytes=len(result.stdout), stderr_bytes=len(result.stderr)))
    assert result.returncode == 0, (name, result.returncode, result.stderr.decode(errors='replace'))
    return result.stdout

def compilation_counts(output):
    """Count actual recorded launches, preserving unknown interrupted states."""
    output = Path(output).resolve()
    groups = dict(subject=[], control=[], core_gate=[])
    for command in sorted(output.rglob('*.command.json')):
        relative = command.relative_to(output)
        parts = relative.parts
        name = command.name.removesuffix('.command.json')
        if len(parts) == 3 and parts[:2] == ('build', 'subject') and name.startswith('subject.compile-'):
            group = 'subject'
        elif relative.as_posix() == 'build/gate/gate.compile.command.json':
            group = 'core_gate'
        elif len(parts) == 4 and parts[0] == 'controls' and parts[2] == 'objects' and name.startswith(parts[1] + '.compile-'):
            group = 'control'
        else:
            continue
        status_path = command.with_name(name + '.status.json')
        status = json.loads(status_path.read_bytes()) if status_path.is_file() else None
        started = status.get('process_started') if status is not None else None
        assert started is None or type(started) is bool
        groups[group].append(dict(command=identity(command),
                                  status=identity(status_path) if status is not None else None,
                                  process_started=started,
                                  exit_code=status.get('exit_code') if status is not None else None,
                                  timed_out=status.get('timed_out') if status is not None else None))
    result = dict(compilation_execution_records=groups)
    for group, field in (('subject', 'actual_subject_hia_compilations'),
                         ('control', 'actual_control_hia_compilations'),
                         ('core_gate', 'actual_core_gate_compilations')):
        rows = groups[group]
        result[field] = None if any(row['process_started'] is None for row in rows) else sum(row['process_started'] for row in rows)
    return result

def compile_twice(compiler, directory, source, *, name='subject'):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / (name + '.hepta')).write_bytes(source)
    outputs = [run_logged(directory, f'{name}.compile-{i}', [compiler], stdin=source, env={'PATH': ''})
               for i in range(2)]
    assert outputs[0] == outputs[1] and outputs[0].startswith(b'\x7fELF')
    path = directory / (name + '.o')
    path.write_bytes(outputs[0])
    records = abi_records(path)
    assert len(records) == 1
    row = records[0]
    assert row['kind'] == 2 and row['name'] == EXPORT and row['parameters'] == PARAMETERS
    assert row['result'] == 1 and row['effects'] == 14 and row['register_words'] == 6
    assert row['calls'] == 0 and row['contract'] == 1
    parsed = elf(outputs[0])
    assert parsed['sections']['.rela.text']['size'] == 0
    exports = {name for name, sym in parsed['symbols'].items() if sym['info'] == 18 and sym['section'] == 1}
    assert exports == {EXPORT}
    return dict(source=identity(directory / (name + '.hepta')), object=identity(path),
                compiler=identity(compiler), compile_outputs=[identity(directory / f'{name}.compile-{i}.stdout') for i in range(2)],
                identical_real_compilations=2, abi=records,
                text_sha256=sha(parsed['sections']['.text']['data']),
                text_bytes=len(parsed['sections']['.text']['data']))

def load_shared(path, obj, exported, result_type=C.c_uint64):
    raw = Path(obj).read_bytes()
    source = elf(raw)
    final = elf(Path(path).read_bytes())
    assert all(section['size'] == 0 for name, section in source['sections'].items()
               if name.startswith('.rel'))
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    text = source['sections']['.text']['data']
    delta = final['symbols'][exported]['value'] - source['symbols'][exported]['value']
    offset = delta - final['sections']['.text']['address']
    assert offset >= 0 and final['sections']['.text']['data'][offset:offset + len(text)] == text
    library = C.CDLL(str(Path(path).resolve()))
    function = getattr(library, exported)
    function.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    function.restype = result_type
    load_base = C.cast(function, C.c_void_p).value - source['symbols'][exported]['value']
    assert C.string_at(load_base, len(text)) == text
    return library, function, dict(object_sha256=sha(raw), complete_text_sha256=sha(text),
                                   linked_complete_text_unchanged=True, loaded_complete_text_unchanged=True)

def make_gate(core, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    source = GATE_SOURCE.read_bytes()
    (directory / 'gate.hepta').write_bytes(source)
    raw = run_logged(directory, 'gate.compile', [core], stdin=source, env={'PATH': ''})
    assert raw.startswith(b'\x7fELF')
    obj = directory / 'gate.o'
    obj.write_bytes(raw)
    shared = directory / 'gate.so'
    with sealed_objects([obj], [sha(raw)]) as sealed:
        assert not run_logged(directory, 'gate.nm-object', ['nm', '-u', str(sealed['paths'][0])],
                              pass_fds=sealed['descriptors']).strip()
        run_logged(directory, 'gate.link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z',
                   'noexecstack', '-o', shared, sealed['paths'][0]], pass_fds=sealed['descriptors'])
        verify_originals([obj], sealed['payloads'])
    assert not run_logged(directory, 'gate.nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = load_shared(shared, obj, 'f0', C.c_uint32)
    return library, function, dict(source=identity(GATE_SOURCE), object=identity(obj), shared=identity(shared),
                                  binding=binding, actual_core_gate_compilations=1)

def admit_link(gate, compiled, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    original = Path(compiled['object']['path'])
    with sealed_objects([original], [compiled['object']['sha256']]) as sealed:
        payload = bundle(sealed['payloads'])
        (directory / 'bundle.bin').write_bytes(payload)
        code, output, scratch, memory = gate_call_guarded(gate, payload)
        (directory / 'gate-output.bin').write_bytes(output)
        (directory / 'gate-workspace.bin').write_bytes(scratch)
        assert code == 0 and output[:8] == b'HIALVO01'
        assert struct.unpack_from('<QQQ', output, 8) == (1, 1, 0)
        assert struct.unpack_from('<Q', output, 32) == (0,)
        shared = directory / 'subject.so'
        assert not run_logged(directory, 'subject.nm-object', ['nm', '-u', sealed['paths'][0]],
                              pass_fds=sealed['descriptors']).strip()
        run_logged(directory, 'subject.link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z',
                   'noexecstack', '-o', shared, sealed['paths'][0]], pass_fds=sealed['descriptors'])
        verify_originals([original], sealed['payloads'])
    assert not run_logged(directory, 'subject.nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = load_shared(shared, original, EXPORT)
    return library, function, dict(shared=identity(shared), binding=binding, prelink_code=code,
                                  admitted_objects=1, admitted_abi_records=1, admitted_external_calls=0,
                                  same_sealed_bytes_admitted_and_linked=True, native_gate_memory=memory,
                                  bundle=identity(directory / 'bundle.bin'),
                                  gate_output=identity(directory / 'gate-output.bin'),
                                  gate_workspace=identity(directory / 'gate-workspace.bin'))

def build(core, compiler_directory, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-linux-dirent64-batch-build.v1', status='BUILDING',
                  output=str(output), actual_guest_executions=0, default_runtime_integrated=False,
                  full_linux_acceptance='HOLD')
    try:
        report['contract'] = check_contract()
        report['sources'] = {str(p): identity(p) for p in source_paths()}
        report['toolchains'] = qualify(core, compiler_directory)
        report['host_tools'] = {name: identity(Path(shutil.which(name)).resolve()) for name in ('ld', 'nm')}
        report['python'] = dict(executable=identity(sys.executable), version=sys.version)
        for p in source_paths():
            target = output / 'inputs' / p.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())
        compiled = compile_twice(Path(compiler_directory).resolve() / 'compiler-rebuilt-2', output / 'subject', SOURCE.read_bytes())
        report['compiled'] = compiled
        gate_library, gate, gate_report = make_gate(Path(core).resolve(), output / 'gate')
        report['gate'] = gate_report
        library, function, linked = admit_link(gate, compiled, output / 'admission')
        report['linked'] = linked
        report['status'] = 'COMPILED'
        verify_build(report)
        return report, (gate_library, gate, library, function)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'build-report.json', report)

def verify_build(report):
    assert report['schema'] == 'heptakernel.native-linux-dirent64-batch-build.v1'
    assert report['status'] == 'COMPILED'
    assert report['contract'] == check_contract()
    assert set(report['sources']) == set(map(str, source_paths()))
    output = Path(report['output'])
    for name, row in report['sources'].items():
        assert identity(name) == row
        assert (output / 'inputs' / Path(name).relative_to(ROOT)).read_bytes() == Path(name).read_bytes()
    tools = report['toolchains']
    assert qualify(tools['core_binary']['path'], Path(tools['views_binary']['path']).parent) == tools
    for row in report['host_tools'].values():
        assert identity(row['path']) == row
    assert identity(report['python']['executable']['path']) == report['python']['executable']
    row = report['compiled']
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == SOURCE.read_bytes()
    assert identity(row['object']['path']) == row['object']
    assert row['compiler'] == tools['views_binary'] and row['identical_real_compilations'] == 2
    for item in row['compile_outputs']:
        assert identity(item['path']) == item
        assert Path(item['path']).read_bytes() == Path(row['object']['path']).read_bytes()
    assert abi_records(row['object']['path']) == row['abi']
    assert sha(elf(Path(row['object']['path']).read_bytes())['sections']['.text']['data']) == row['text_sha256']
    gate = report['gate']
    assert gate['source'] == identity(GATE_SOURCE)
    for item in (gate['object'], gate['shared'], report['linked']['shared'], report['linked']['bundle'],
                 report['linked']['gate_output'], report['linked']['gate_workspace']):
        assert identity(item['path']) == item
    assert Path(report['linked']['bundle']['path']).read_bytes() == bundle([Path(row['object']['path']).read_bytes()])
    assert Path(report['linked']['gate_output']['path']).read_bytes()[:40] == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0)
    return True

def observe(function, snapshot, request, before, expected):
    views_ = [GuardedView(snapshot, readonly=True, salt=137, guard_end=True),
              GuardedView(request, salt=151, guard_end=True),
              GuardedView(before, salt=173, guard_end=True)]
    try:
        arguments = [value for view in views_ for value in (view.address, view.length)]
        result = int(function(*arguments))
        after = [C.string_at(v.address, v.length) for v in views_]
        memory = [v.check(raw) for v, raw in zip(views_, after)]
        for row in memory:
            row.pop('payload_hex')
        matches = result == expected[0] and after == [snapshot, expected[1], expected[2]]
        return dict(actual=result, request_after=after[1], output_after=after[2],
                    snapshot_unchanged=after[0] == snapshot, whole_buffer_oracle_matches=matches,
                    guarded_memory=memory)
    finally:
        for view in views_:
            view.close()
