#!/usr/bin/env python3
"""Run frozen scalar HIA objects against unchanged original C and saved-data oracles."""
from pathlib import Path
import ast
import hashlib
import json
import os
import platform
import resource
import signal
import stat
import subprocess
import sys
import time
import traceback

TASK = Path('/workspace/scratch/8180d1087e74/scalar-local-work')
REPO = TASK / 'repo'
CATALOG_PATH = TASK.parent / 'math-work/generated/source-catalog.json'
PREFIX = 'tests/linux_scalar_math_native/'
EXPECTED_OBJECTS = {
    'sqrt': '8ec8aff57f384a1ec1a1a0d59538f5195eb228e7',
    'gcd': 'fd5e1fa79f2769ce3069cf617f6d458eb4d7086b',
    'pow': 'f50180ce71b94ce2b8112c96b2ef1b2606eea60f',
}
os.umask(0o077)
assert len(sys.argv) == 2 and sys.argv[1] in EXPECTED_OBJECTS
module = sys.argv[1]
run = TASK / (module + '-native')
assert not run.exists()
run.mkdir(mode=0o700)
for folder in ('streams', 'scratch', 'source', 'native/src', 'native/products'):
    (run / folder).mkdir(mode=0o700, parents=True, exist_ok=True)

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def save_bytes(relative, raw, mode=0o600):
    path = run / relative
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('xb') as handle:
        handle.write(raw)
    path.chmod(mode)
    assert path.read_bytes() == raw
    return identity(raw)

def save(relative, value):
    return save_bytes(relative, json.dumps(value, sort_keys=True, indent=2).encode() + b'\n')

def snapshot(root):
    entries = {}
    for path in sorted(root.rglob('*')):
        assert not path.is_symlink(), str(path)
        if path.is_file():
            entries[str(path)] = {**identity(path.read_bytes()), 'mode': stat.S_IMODE(path.stat().st_mode)}
    return entries

def measured(path):
    requested = Path(path)
    canonical = requested.resolve(strict=True)
    assert canonical.is_file() and not canonical.is_symlink()
    return {'requested_path': str(requested), 'canonical_path': str(canonical),
            **identity(canonical.read_bytes()), 'mode': stat.S_IMODE(canonical.stat().st_mode)}

commands = []
before = None
objects_before = None
tools_before = None
problem = None
report = None
began = time.monotonic()

def invoke(label, argv, cwd, memory_bytes, timeout_seconds):
    assert label not in [item['label'] for item in commands]
    executable = measured(argv[0])
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC',
           'TMPDIR': str(run / 'scratch')}
    record = {'label': label, 'argv': argv, 'cwd': str(cwd), 'environment': env,
              'executable_before': executable, 'address_space_bytes': memory_bytes,
              'timeout_seconds': timeout_seconds, 'per_file_bytes': 64 * 1024 * 1024,
              'spawn_attempts': 0, 'process_starts': 0}
    commands.append(record)
    save('commands/' + label + '-start.json', record)
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (timeout_seconds + 1, timeout_seconds + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    child = None
    error = None
    started = time.monotonic()
    try:
        with (run / ('streams/' + label + '.stdout')).open('xb') as out, \
             (run / ('streams/' + label + '.stderr')).open('xb') as err:
            record['spawn_attempts'] = 1
            child = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=err, close_fds=True,
                                     start_new_session=True, preexec_fn=limits)
            record['process_starts'] = 1
            record['pid'] = child.pid
            child.wait(timeout=timeout_seconds)
    except BaseException as exc:
        error = {'type': type(exc).__name__, 'message': str(exc)}
    finally:
        if child is not None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=10)
        record.update({'exit_code': child.returncode if child is not None else None,
                       'elapsed_seconds': time.monotonic() - started,
                       'problem': error, 'executable_after': measured(argv[0])})
        for stream in ('stdout', 'stderr'):
            path = run / ('streams/' + label + '.' + stream)
            record[stream] = identity(path.read_bytes()) if path.exists() else None
        save('commands/' + label + '-result.json', record)
    assert error is None and child is not None and child.returncode == 0, record
    assert record['executable_before'] == record['executable_after']
    return ((run / ('streams/' + label + '.stdout')).read_bytes(),
            (run / ('streams/' + label + '.stderr')).read_bytes(), record)

try:
    materialized = json.loads((TASK / 'source-materialization.json').read_bytes())
    before = snapshot(REPO)
    assert len(before) == 147
    for row in materialized['sources']:
        assert before[str(REPO / row['path'])] == {key: row[key] for key in ('bytes', 'sha256', 'git_blob', 'mode')}
    configuration_raw = CATALOG_PATH.read_bytes()
    configuration = json.loads(configuration_raw)['modules'][module]['configuration']
    collector_raw = (REPO / 'tools/check_linux_scalar_math_integrated_ci.py.in').read_bytes()
    assert identity(collector_raw)['git_blob'] == '5addc1eec6935a1c7c09200eb8105e59bfa8c303'
    assignments = {node.targets[0].id: ast.literal_eval(node.value)
                   for node in ast.parse(collector_raw).body
                   if isinstance(node, ast.Assign) and len(node.targets) == 1
                   and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == 'C_FLAGS'}
    c_flags = assignments['C_FLAGS']
    assert c_flags == ['-std=c11','-m64','-O2','-fno-builtin','-fno-lto','-mno-popcnt',
                       '-Wall','-Wextra','-Werror','-fno-pie','-no-pie','-save-temps=obj',
                       '-v','-Wl,-z,noexecstack']
    objects = TASK / (module + '-objects')
    objects_before = snapshot(objects)
    original_object = objects / 'ordinary/original.o'
    assert identity(original_object.read_bytes())['git_blob'] == EXPECTED_OBJECTS[module]
    original_report = json.loads((objects / 'report.json').read_bytes())
    assert original_report['status'] == 'PASS' and original_report['actual_original_compiler_calls'] == 2
    reader_path = REPO / 'tools/check_linux_scalar_math_numeric_results.py.in'
    reader_raw = reader_path.read_bytes()
    assert identity(reader_raw)['git_blob'] == '195d693bdcf40e0d258edfec6e0dff46c5c6c759'
    native_paths = configuration['native_source_paths']
    assert len(native_paths) == {'sqrt': 11, 'gcd': 12, 'pow': 7}[module]
    for name in native_paths:
        assert name.startswith(PREFIX)
        save_bytes('native/src/' + name[len(PREFIX):], (REPO / name).read_bytes())
    assert identity((run / 'native/src/harness.c').read_bytes())['git_blob'] == '382e6221ca5df3968c267790a44f45af9282d7fa'
    save_bytes('source/reader.py.in', reader_raw)
    save_bytes('source/local-observer.py', Path(__file__).read_bytes())
    save_bytes('source/configuration-catalog.json', configuration_raw)
    save_bytes('source/original-compile-report.json', (objects / 'report.json').read_bytes())
    gcc = Path('/usr/bin/gcc').resolve(strict=True)
    tool_paths = [str(gcc), str(Path(sys.executable).resolve()), '/usr/bin/as', '/usr/bin/ld',
                  '/usr/lib/x86_64-linux-gnu/libc.so.6', '/usr/lib/x86_64-linux-gnu/libgcc_s.so.1',
                  '/lib64/ld-linux-x86-64.so.2']
    for pattern in ('*/cc1', '*/collect2', '*/crtbegin.o', '*/crtend.o', '*/libgcc.a', '*/libgcc_eh.a'):
        tool_paths.extend(str(path) for path in Path('/usr/lib/gcc/x86_64-linux-gnu').glob(pattern))
    tool_paths = sorted(set(tool_paths))
    tools_before = {path: measured(path) for path in tool_paths}
    save('environment-before.json', {
        'platform': platform.platform(), 'python_version': sys.version,
        'selected_tools_and_runtime_libraries': tools_before,
        'all_source_inputs': before, 'all_original_object_outputs': objects_before,
        'official_GitHub_CI_result': None, 'local_environment_equals_CI_claimed': False,
        'original_HIA_compiler_calls_in_this_native_phase': 0,
        'complete_used_C_headers_retained_as_preprocessed_translation_units': True})
    version, version_err, _ = invoke('gcc-version', [str(gcc), '--version'], TASK, 512 * 1024 * 1024, 20)
    target, target_err, _ = invoke('gcc-target', [str(gcc), '-dumpmachine'], TASK, 512 * 1024 * 1024, 20)
    assert version and version_err == b'' and target.strip() == b'x86_64-linux-gnu' and target_err == b''
    sources = [run / 'native/src/harness.c']
    units = configuration['native_units']
    sources.extend(run / 'native/src/reference' / (unit + '.c') for unit in units[1:])
    products = run / 'native/products'
    executable = products / 'math-abi'
    argv = [str(gcc), *c_flags, '-DMATH_KIND=' + str(configuration['kind']),
            '-I', str(run / 'native/src/reference/include'), *map(str, sources),
            str(original_object), '-o', str(executable)]
    build_out, build_err, build = invoke('native-build', argv, products, 2 * 1024 * 1024 * 1024, 120)
    assert build_out == b'' and build_err != b''
    made = {path.name: {**identity(path.read_bytes()), 'mode': stat.S_IMODE(path.stat().st_mode)}
            for path in sorted(products.iterdir()) if path.is_file() and not path.is_symlink()}
    assert len(made) == 3 * len(units) + 1 and made['math-abi']['mode'] == 0o700
    for unit in units:
        for suffix in ('.i', '.s', '.o'):
            matches = [name for name in made if name.endswith(unit + suffix)]
            assert len(matches) == 1 and made[matches[0]]['mode'] == 0o600
    stdout, stderr, native = invoke('native-execution', [str(executable)], products, 256 * 1024 * 1024, 120)
    reader_namespace = {'__name__': 'frozen_scalar_saved_numeric_reader'}
    exec(compile(reader_raw, str(reader_path), 'exec'), reader_namespace)
    numeric = reader_namespace['verify_native_stdout'](stdout, stderr, module)
    numeric_id = save('numeric-results.json', numeric)
    assert before == snapshot(REPO) and objects_before == snapshot(objects)
    tools_after = {path: measured(path) for path in tool_paths}
    assert tools_before == tools_after
    save('environment-after.json', {'selected_tools_and_runtime_libraries': tools_after,
                                   'all_source_inputs': snapshot(REPO),
                                   'all_original_object_outputs': snapshot(objects)})
    report = {'schema': 'heptakernel.scalar-math-local-native-original-objects.v1',
              'status': 'LOCAL_ORIGINAL_OBJECT_NATIVE_NUMERIC_PASS', 'module': module,
              'source_catalog': identity(configuration_raw), 'configuration': configuration,
              'all147_source_inputs_unchanged': True, 'all_original_object_outputs_unchanged': True,
              'selected_tools_and_runtime_libraries_unchanged': True, 'C_flags': c_flags,
              'original_HIA_object': identity(original_object.read_bytes()),
              'original_compile_report': identity((objects / 'report.json').read_bytes()),
              'unchanged_numeric_reader': identity(reader_raw), 'numeric_readback': numeric_id,
              'original_receipt': numeric['original_receipt'], 'complete_native_products': made,
              'commands': commands, 'native_build_driver_processes': 1, 'native_executions': 1,
              'original_HIA_compiler_calls_in_this_native_phase': 0,
              'SMT_solver_executions_in_this_native_phase': 0,
              'actual_SMT_results': None, 'official_GitHub_CI_result': None,
              'ILP32_native_ABI_qualified': False, 'kernel_runtime_qualified': False,
              'elapsed_seconds': time.monotonic() - began}
except BaseException as exc:
    problem = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    save('failure.json', {'schema': 'heptakernel.scalar-math-local-native-failure.v1',
                         'module': module, 'problem': problem, 'commands': commands,
                         'all_partial_outputs_preserved': True})
finally:
    output_inventory = snapshot(run)
    result = {'schema': 'heptakernel.scalar-math-local-native-parent.v1', 'module': module,
              'problem': problem, 'outputs_before_final_report': output_inventory,
              'elapsed_seconds': time.monotonic() - began,
              'one_local_native_campaign_attempt': 1, 'all_partial_outputs_preserved': True}
    if report is not None:
        result['report'] = save('report.json', report)
    result_id = save('parent-result.json', result)
    print(json.dumps({'module': module, 'problem': problem, 'result': result_id,
                      'report': result.get('report'),
                      'receipt': report['original_receipt'] if report else None,
                      'elapsed_seconds': result['elapsed_seconds']}, sort_keys=True))
sys.exit(0 if problem is None else 1)
