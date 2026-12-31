#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind the complete private exec reservation graph.

The 21 objects contain the new private caller with the complete retained
capture/prepare body, four original capture providers, thirteen original prepare
providers, the six-frame owner, its original PMM provider, and the page binder.
Only the original selected compilers and constrained nm/objcopy/ld execute.
No generated subject, native admission gate, physical frame, or guest executes.
The complete new graph has a separate independent stack-proof obligation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import ModuleType, SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit('Static reservation binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

FOREIGN_TRANSPORT_ACCESS = []


class DisabledForeignTransport(ModuleType):
    """Imported legacy runtime helpers cannot activate an FFI or executable map."""
    def __getattr__(self, name):
        FOREIGN_TRANSPORT_ACCESS.append(dict(module=self.__name__, attribute=name))
        raise RuntimeError('Foreign transport is disabled in this static builder: ' +
                           self.__name__ + '.' + name)


for _foreign_name in ('ctypes', 'mmap'):
    if _foreign_name in sys.modules:
        raise RuntimeError('Foreign transport was imported before static isolation: ' + _foreign_name)
    _foreign_module = DisabledForeignTransport(_foreign_name)
    _foreign_module.__file__ = None
    if _foreign_name == 'ctypes':
        # An unused legacy linked() default names this type during import.
        # The inert token is neither a foreign type nor callable; no FFI is loaded.
        _foreign_module.c_uint64 = object()
    sys.modules[_foreign_name] = _foreign_module

import author_disk_init_exec_path_reserve_v1 as author
import build_disk_init_exec_path_static_v1 as capture
import disk_init_exec_capture_prepare_v1_build_support as ordinary
import build_disk_init_exec_path_prepare_static_v1 as prior
import build_disk_init_exec_frame_reserve_static_v1 as frame
import author_disk_init_exec_frame_bind_v1 as binder_author

SCHEMA = 'heptakernel.disk-init-exec-path-reserve-static-link.v1'
CAPTURE_ROLES = ('ownership', 'plan', 'transfer', 'root_stat')
PREPARE_ROLES = ('capture_adapter', 'prepare', 'joint', 'image', 'fd_plan', 'fd_close',
                 'metadata', 'layout', 'pages', 'fill', 'vectors', 'nonblock', 'return_frame')
FRAME_ROLES = ('frame_owner', 'pmm_pages', 'frame_bind')
ORDER = ('caller', *CAPTURE_ROLES, *PREPARE_ROLES, *FRAME_ROLES)
IMPORTS = dict(prior.IMPORTS,
    native_disk_init_exec_frame_reserve_v1=([6, 7, 7], 1, 14, 1),
    native_disk_init_exec_frame_abort_v1=([6, 7, 7], 1, 14, 2),
    native_disk_init_exec_frame_bind_v1=([1, 1, 6, 7], 1, 14, 1))
EXPORTS = {author.EXPORT: ([6, 7, 7], 1, 30, 0),
           author.ABORT_EXPORT: ([7, 7], 1, 14, 0)}
identity, require, write_json = capture.identity, capture.require, capture.write_json
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def ordinary_sources():
    """Retain the exact frozen adaptations of all thirteen ordinary providers."""
    compact = ordinary.prior
    joint = compact.prior
    image = joint.image
    sources = dict(image.provider_sources())
    sources.update(capture_adapter=ordinary.SOURCE.read_bytes(),
        prepare=compact.SOURCE.read_bytes(), joint=joint.SOURCE.read_bytes(),
        image=image.SOURCE.read_bytes(), vectors=joint.vectors.SOURCE.read_bytes(),
        nonblock=compact.NONBLOCK.read_bytes(), return_frame=compact.FRAME.read_bytes())
    require(set(sources) == set(PREPARE_ROLES), 'Complete original thirteen-source graph required')
    require(tuple('capture_adapter' if name == 'caller' else name for name in ordinary.ROLES)
            == PREPARE_ROLES, 'Original preparation role order changed')
    return sources


def source_paths(catalog, core_catalog):
    paths = set(prior.source_paths(catalog, core_catalog)) | set(frame.source_paths(catalog, core_catalog))
    paths.update(ROOT / path for path in author.PINS)
    paths.update((author.SOURCE, author.ABI, Path(author.__file__).resolve(), Path(__file__).resolve(),
                  binder_author.SOURCE, binder_author.ABI, binder_author.PREPARE, binder_author.CLAIM,
                  Path(binder_author.__file__).resolve()))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT):
                paths.add(path)
    require(all(path.is_file() and path.is_relative_to(ROOT) for path in paths),
            ('Incomplete original source closure', [str(p) for p in paths if not p.is_file()]))
    return sorted(paths)


def source_bindings():
    joining_source, joining_abi = author.compose()
    require(author.SOURCE.read_bytes() == joining_source and author.ABI.read_bytes() == joining_abi,
            'Current complete joining source or ABI differs from its author')
    owner_binding, _ = frame.source_binding()
    bind_source, inverse = binder_author.generate()
    bind_contract = binder_author.contract(bind_source, inverse)
    require(binder_author.SOURCE.read_bytes() == bind_source and
            json.loads(binder_author.ABI.read_bytes()) == bind_contract,
            'Current binder source or ABI differs from its author')
    require(len(inverse) == 11 and bind_source.count(b'\nfn ') == 15,
            'Complete binder helper inventory changed')
    return dict(joining_owner=json.loads(joining_abi), retained_prepare_graph=prior.source_bindings(),
                frame_owner=owner_binding, frame_bind=bind_contract)

def compile_caller(directory, compiler):
    directory.mkdir()
    source = author.SOURCE.read_bytes()
    (directory / 'source.hepta').write_bytes(source)
    runs = [capture.transfer.standalone._run(directory, 'compile-' + str(index), [compiler],
            input=source, env={'PATH': ''}) for index in range(2)]
    require(runs[0] == runs[1], 'Joining owner compilation is not reproducible')
    contract = capture.user_contract.inspect_object(runs[0], imports=IMPORTS, exports=EXPORTS)
    require(len(contract['records']) == 9 and len(contract['relocations']) == 8,
            'Joining owner ABI or relocation inventory changed')
    path = directory / 'caller.o'
    path.write_bytes(runs[0])
    return dict(path=str(path), object_sha256=sha(runs[0]), source=identity(directory / 'source.hepta'),
        original_source=identity(author.SOURCE), compiler=identity(compiler), identical_compiles=2,
        contract=contract, actual_entry_calls=0)


def compile_ordinary(directory, compilers, objects):
    sources = ordinary_sources()
    for role in PREPARE_ROLES:
        profile = 'views' if role in ('metadata', 'layout', 'fill') else 'disjoint'
        row = ordinary.compile_source(directory / role, Path(compilers[profile]['path']),
                sources[role], name='exec-private-' + role.replace('_', '-'))
        ordinary.inspect_object(row, 'caller' if role == 'capture_adapter' else role)
        if role in ordinary.prior.prior.image.PROVIDER_PINS:
            pins = ordinary.prior.prior.image.PROVIDER_PINS[role]
            require(row['source_sha256'] == pins['source_sha256'] and
                    row['object_sha256'] == pins['object_sha256'], ('Original whole provider changed', role))
        objects[role] = row


def compile_frame_graph(directory, compilers, objects):
    _, original = frame.source_binding()
    bind_source, _ = binder_author.generate()
    sources = dict(frame_owner=original['owner'], pmm_pages=original['pages'], frame_bind=bind_source)
    profiles = dict(frame_owner='disjoint', pmm_pages='views', frame_bind='disjoint')
    originals = dict(frame_owner=frame.author.SOURCE, pmm_pages=ROOT / 'src/pmm_multi_arena.hepta',
                     frame_bind=binder_author.SOURCE)
    for role in FRAME_ROLES:
        target = directory / role
        target.mkdir()
        stem = role.replace('_', '-')
        compiler = Path(compilers[profiles[role]]['path'])
        row = capture.rootstat.native.strict.compile_twice(compiler, target, stem, sources[role])
        row.update(source=identity(target / (stem + '.hepta')), original_source=identity(originals[role]),
            compiler=identity(compiler), identical_compiles=2, actual_entry_calls=0,
            compile_outputs=[identity(target / (stem + '.compile-' + str(i) + '.stdout')) for i in range(2)])
        require(all(Path(value['path']).read_bytes() == Path(row['path']).read_bytes()
                    for value in row['compile_outputs']), ('Paired frame compiler streams differ', role))
        objects[role] = row


def bind_frame_abi(objects):
    owner = frame.bind_abi(dict(owner=objects['frame_owner'], pages=objects['pmm_pages']))
    binder_records = capture.production.abi_records(Path(objects['frame_bind']['path']))
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    require([[row[field] for field in fields] for row in binder_records] ==
            [[binder_author.EXPORT, 2, [1, 1, 6, 7], 1, 14, 6, 0, 1]],
            'Complete binder ordinary ABI changed')
    return dict(frame_owner=owner, frame_bind=binder_records)


def bind_ordinary_abi(objects):
    records = {role: capture.production.abi_records(Path(objects[role]['path']))
               for role in ('ownership', 'plan', 'root_stat', *PREPARE_ROLES, *FRAME_ROLES)}
    exports = {}
    for role, rows in records.items():
        for row in rows:
            if row['kind'] == 2:
                require(row['name'] not in exports, 'Duplicate ordinary ABI export')
                exports[row['name']] = dict(role=role, record=row)
    connections = []
    for role, rows in records.items():
        for row in rows:
            require(row['contract'] == 1 and not row['effects'] & 16,
                    'Only original ordinary contract-one provider records')
            if row['kind'] != 1:
                continue
            target = exports[row['name']]
            for field in ('parameters', 'result', 'effects', 'register_words'):
                require(row[field] == target['record'][field], ('Ordinary ABI mismatch', role, row['name'], field))
            connections.append(dict(caller=role, provider=target['role'], name=row['name'], calls=row['calls']))
    all_records = [row for rows in records.values() for row in rows]
    joining = capture.user_contract.bind_ordinary_providers(objects['caller']['contract'], all_records)
    require({row['name'] for row in joining} ==
            {'native_disk_init_usercopy_plan', 'native_vfs_path_stat_root',
             'native_disk_init_exec_capture_prepare_v1', author.RESERVE_EXPORT,
             author.OWNER_ABORT, author.BIND_EXPORT},
            'Joining owner ordinary import binding changed')
    return dict(original_provider_imports=connections, joining_owner_imports=joining,
                complete_ordinary_export_names=sorted(exports))

def link_graph(directory, objects, tools):
    directory.mkdir()
    require(set(objects) == set(ORDER), 'Complete twenty-one-object graph required')
    paths = [Path(objects[role]['path']) for role in ORDER]
    digests = [objects[role]['object_sha256'] for role in ORDER]
    library = directory / 'exec-path-reserve-real.so'
    frame_binding = bind_frame_abi(objects)
    ordinary_binding = bind_ordinary_abi(objects)
    with capture.production.retained.sealed_objects(paths, digests) as sealed:
        require(sealed['sha256'] == digests, 'Sealed graph identities changed')
        argv = [tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                '-o', str(library), *map(str, sealed['paths'])]
        capture.transfer.standalone._run(directory, 'link', argv, pass_fds=sealed['descriptors'])
        capture.production.retained.verify_originals(paths, sealed['payloads'])
        seal_record = dict(object_sha256=digests, seal_masks=sealed['seals'],
                           immutable_memfd_link_inputs=True, complete_input_readback=True)
    binding = capture.production.linked_bindings(paths, library)
    require(len(binding['objects']) == 21 and sum(len(row['rel32']) for row in binding['objects']) == 28,
            'Complete object or external relocation inventory changed')
    intervals = sorted((row['base'], row['base'] + row['bytes']) for row in binding['objects'])
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), 'Object text intervals overlap')
    expected_exports = set(ordinary_binding['complete_ordinary_export_names']) | set(EXPORTS) | {'native_disk_init_usercopy'}
    require(set(binding['closed_exports']) == expected_exports and len(expected_exports) == 29,
            'Complete linked export inventory changed')
    return dict(object_order=list(ORDER), object_paths=list(map(str, paths)), object_sha256=digests,
        shared_library=identity(library), linker=tools['ld'], argv=argv, sealed_inputs=seal_record,
        linked_text_and_metadata=binding, ordinary_import_binding=ordinary_binding,
        frame_abi_binding=frame_binding,
        complete_text_intervals_disjoint=True,
        native_prelink_gate=dict(status='NOT_EXECUTED_BY_SCOPE',
            reason='Original ordinary gate loads and calls generated code; no mixed-graph native gate claim'),
        host_transport_model=None, actual_entry_calls=0)


def execution_observer(compilers, tools, output):
    allowed = {str(Path(row['path']).resolve()): identity(row['path'])
               for row in (*compilers.values(), *tools.values())}
    compiler_paths = {str(Path(row['path']).resolve()) for row in compilers.values()}
    observations, blocked = [], []

    def environment_digest(environment):
        values = os.environ if environment is None else environment
        return sha(json.dumps(sorted(dict(values).items()), separators=(',', ':')).encode())

    def check_command(executable, argv, environment):
        path = str(Path(executable).resolve())
        argv = list(map(str, argv))
        require(str(executable) == path and argv and argv[0] == path,
                'Build tools require canonical absolute paths')
        require(path in allowed and identity(path) == allowed[path], 'Unadmitted build tool')
        if path in compiler_paths:
            require(argv == [path] and environment == {'PATH': ''},
                    'Compiler invocation must compile stdin with empty PATH')
        elif path == tools['nm']['path']:
            require(len(argv) == 3 and argv[1] == '-u' and Path(argv[2]).is_relative_to(output),
                    'Only original undefined-symbol inspection')
        elif path == tools['objcopy']['path']:
            require(len(argv) == 5 and argv[1:3] == ['--redefine-sym', 'f0=native_disk_init_usercopy']
                    and all(Path(arg).is_relative_to(output) for arg in argv[3:]),
                    'Only original terminal public-symbol adaptation')
        elif path == tools['ld']['path']:
            require(len(argv) == 8 + len(ORDER) and
                    argv[1:7] == ['-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack', '-o']
                    and Path(argv[7]).is_relative_to(output)
                    and all(arg.startswith('/proc/self/fd/') and arg[14:].isdigit() for arg in argv[8:]),
                    'Only complete twenty-one-object sealed linkage')
        else:
            raise AssertionError('No supported static role for build tool')
        return path, argv

    def observe(event, arguments):
        if event in ('ctypes.dlopen', 'ctypes.dlsym', 'os.system', 'os.exec', 'os.posix_spawnp') or event.startswith('socket.'):
            blocked.append(dict(event=event))
            raise RuntimeError('Operation outside static compilation scope: ' + event)
        if event == 'os.posix_spawn':
            executable, argv, environment = arguments
            try:
                path, argv = check_command(executable, argv, environment)
                require(observations and observations[-1]['argv'] == argv and
                        observations[-1]['environment_sha256'] == environment_digest(environment) and
                        'posix_spawn_event' not in observations[-1],
                        'Spawn must match the preceding checked subprocess request')
                observations[-1]['posix_spawn_event'] = event
            except BaseException:
                blocked.append(dict(event=event, executable=str(executable)))
                raise
            return
        if event != 'subprocess.Popen':
            return
        executable, argv, cwd, environment = arguments
        try:
            path, argv = check_command(executable, argv, environment)
        except BaseException:
            blocked.append(dict(event=event, executable=str(executable)))
            raise
        observations.append(dict(executable=allowed[path], argv=argv,
            cwd=None if cwd is None else str(cwd), environment=environment,
            environment_sha256=environment_digest(environment), compiler=path in compiler_paths))
    sys.addaudithook(observe)
    return observations, blocked


def retain_process_results(output):
    """Record original process results without changing tool arguments or outcomes."""
    directory = output / 'processes'
    directory.mkdir()
    original_run = subprocess.run
    records = []

    def invoke(*arguments, **options):
        require(bool(arguments) != ('args' in options), 'One original argument-vector source required')
        argv = arguments[0] if arguments else options['args']
        require(isinstance(argv, (list, tuple)), 'Original static tools require an argument vector')
        index = len(records) + 1
        stem = 'command-' + str(index).zfill(4)
        row = dict(index=index, argv=[os.fspath(arg) for arg in argv],
            cwd=None if options.get('cwd') is None else os.fspath(options['cwd']),
            environment=options.get('env'), timeout_seconds=options.get('timeout'),
            command_completed=False, returncode=None, status='STARTED')
        records.append(row)

        def keep_stream(name, raw):
            if raw is None:
                row[name] = dict(captured=False)
                return
            require(isinstance(raw, bytes), 'Original static commands capture binary streams')
            path = directory / (stem + '.' + name)
            with path.open('xb') as sink:
                sink.write(raw)
            row[name] = dict(captured=True, **identity(path))

        keep_stream('stdin', options.get('input'))
        write_json(directory / (stem + '.json'), row)
        try:
            result = original_run(*arguments, **options)
        except BaseException as error:
            row.update(status='TIMEOUT' if isinstance(error, subprocess.TimeoutExpired) else 'ERROR',
                       error=repr(error))
            try:
                if isinstance(error, subprocess.TimeoutExpired):
                    row['available_captured_output_only'] = True
                    keep_stream('stdout', error.output)
                    keep_stream('stderr', error.stderr)
                write_json(directory / (stem + '.json'), row)
            except BaseException as retention_error:
                row['result_retention_error'] = repr(retention_error)
            raise
        row.update(status='COMPLETED', command_completed=True, returncode=result.returncode)
        keep_stream('stdout', result.stdout)
        keep_stream('stderr', result.stderr)
        write_json(directory / (stem + '.json'), row)
        return result

    def restore():
        require(subprocess.run is invoke, 'Original process recorder was replaced')
        subprocess.run = original_run

    subprocess.run = invoke
    return records, restore


def retain_timed_out_process(output, error):
    """Keep captured diagnostic bytes before re-raising an unfinished command.

    Original helpers write their streams only after subprocess.run returns.
    TimeoutExpired instead carries the available bytes on the exception. These
    files are partial diagnostics and must never count as completed compiles.
    """
    require(isinstance(error, subprocess.TimeoutExpired), 'Timeout evidence requires the original exception')
    require(isinstance(error.cmd, (list, tuple)), 'Static tool command must retain its argument vector')
    row = dict(schema='heptakernel.static-build-timeout-evidence.v1',
        argv=[os.fspath(argument) for argument in error.cmd], timeout_seconds=error.timeout,
        returncode=None, command_completed=False, available_captured_output_only=True)
    for stream, raw in (('stdout', error.output), ('stderr', error.stderr)):
        if raw is None:
            row[stream] = dict(captured=False)
            continue
        require(isinstance(raw, bytes), 'Static commands capture binary streams')
        path = output / ('process-timeout.' + stream)
        with path.open('xb') as sink:
            sink.write(raw)
        row[stream] = dict(captured=True, **identity(path))
    write_json(output / 'process-timeout.json', row)
    return row


def build(output, toolchain_root):
    output = output.absolute()
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(ROOT),
            'Fresh absolute output outside checkout required')
    toolchain_root = toolchain_root.resolve(strict=True)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        scope='complete private prepare/reserve/bind source compilation and static ELF binding only',
        subject_calls=0, generated_library_loads=0, guest_executions=0, physical_copy_executions=0,
        native_admission_gate_executions=0, combined_graph_stack_bound='NOT_EXECUTED',
        default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance='HOLD')
    observations, blocked = [], []
    process_results, restore_process_run = [], None
    try:
        qualification, catalog, core_catalog = capture.qualify(toolchain_root)
        report['toolchain_qualification'] = qualification
        compilers = qualification['compilers']
        tools = {name: identity(Path(shutil.which(name)).resolve()) for name in ('ld', 'nm', 'objcopy')}
        report['tools'] = tools
        observations, blocked = execution_observer(compilers, tools, output)
        process_results, restore_process_run = retain_process_results(output)
        bindings = source_bindings()
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths(catalog, core_catalog)}
        report.update(source_bindings=bindings, source_inputs=inputs)
        for name, row in inputs.items():
            raw = (ROOT / name).read_bytes()
            require(sha(raw) == row['sha256'], ('Source changed before snapshot', name))
            path = output / 'inputs' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        directory = output / 'objects'
        directory.mkdir()
        objects = {}
        report['objects'] = objects
        objects['caller'] = compile_caller(directory / 'caller', Path(compilers['user-views']['path']))
        objects['ownership'] = capture.ordinary_object(directory / 'ownership', Path(compilers['views']['path']),
                                                       'ownership', capture.planner.ownership.SOURCE)
        objects['plan'] = capture.ordinary_object(directory / 'plan', Path(compilers['disjoint']['path']),
                                                  'usercopy-plan', capture.planner.SOURCE)
        objects['root_stat'] = capture.ordinary_object(directory / 'root-stat', Path(compilers['views']['path']),
                                                       'path-stat-root', capture.rootstat.SOURCE)
        terminal = capture.transfer.build(output / 'real-transfer',
                        SimpleNamespace(kernel_compiler_dir=compilers['kernel']['directory']))
        report['real_transfer'] = terminal
        objects['transfer'] = terminal['standalone']['usercopy_transfer']
        for role, name in (('ownership', 'native_disk_init_anon_ownership'),
                           ('plan', 'native_disk_init_usercopy_plan'), ('transfer', 'native_disk_init_usercopy')):
            require(objects[role]['object_sha256'] == capture.production.PROVIDER_HASHES[name],
                    ('Unchanged released capture provider required', role))
        compile_ordinary(directory, compilers, objects)
        compile_frame_graph(directory, compilers, objects)
        report['ordinary_closures'] = dict(
            usercopy_plan=capture.planner.closure([objects['ownership']['path'], objects['plan']['path']]),
            root_stat=capture.rootstat.closure([objects['root_stat']['path']]))
        report['graph'] = link_graph(output / 'linked', objects, tools)
        require(source_bindings() == bindings, 'Original source bindings changed during static build')
        for name, row in inputs.items():
            require(identity(ROOT / name) == row and
                    sha((output / 'inputs' / name).read_bytes()) == row['sha256'],
                    ('Source changed during static build', name))
        capture.selected.check_sources(catalog, core_catalog)
        for row in (*compilers.values(), *tools.values()):
            current = identity(row['path'])
            require(all(current[key] == row[key] for key in ('path', 'bytes', 'sha256')),
                    ('Tool changed during static build', row['path']))
        require(identity(qualification['original_receipt']['path']) == qualification['original_receipt'],
                'Original compiler receipt changed')
        require(not blocked and not FOREIGN_TRANSPORT_ACCESS,
                'An operation outside static scope was attempted')
        require(sum(row['compiler'] for row in observations) == 42,
                'Exactly two source compilations for each of twenty-one objects required')
        require(len(process_results) == len(observations), 'Every original process result must be retained')
        for observed, completed in zip(observations, process_results, strict=True):
            require(completed['argv'] == observed['argv'] and
                    completed['cwd'] == observed['cwd'] and
                    completed['environment'] == observed['environment'] and
                    completed['command_completed'] and completed['returncode'] == 0 and
                    completed['status'] == 'COMPLETED',
                    'Original admitted process result does not match its observed launch')
        report.update(status='STATIC_LINKED', complete_source_readback=True,
            complete_native_text_and_metadata_bound=True, ordinary_native_admission_pass_claimed=False,
            mixed_profile_native_admission_pass_claimed=False)
    except BaseException as error:
        report['error'] = repr(error)
        if isinstance(error, subprocess.TimeoutExpired):
            try:
                report['timed_out_process'] = retain_timed_out_process(output, error)
            except BaseException as retention_error:
                report['timeout_evidence_error'] = repr(retention_error)
        raise
    finally:
        if restore_process_run is not None:
            restore_process_run()
        report['process_results'] = process_results
        report['build_tool_invocations'] = observations
        report['compiler_launch_requests'] = sum(row['compiler'] for row in observations)
        report['compiler_invocations'] = report['compiler_launch_requests'] if report['status'] == 'STATIC_LINKED' else None
        report['completed_compiler_stdout'] = [identity(path) for path in sorted(output.rglob('*.stdout'))
            if path.name.startswith('compile-') or '.compile-' in path.name]
        report['blocked_operations'] = blocked
        report['disabled_foreign_transports'] = ['ctypes', 'mmap']
        report['inert_legacy_default_tokens'] = ['ctypes.c_uint64']
        report['blocked_foreign_transport_access'] = FOREIGN_TRANSPORT_ACCESS
        report['artifacts'] = {str(path.relative_to(output)): identity(path)
                               for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = build(args.output, args.toolchain_root)
    print(json.dumps(dict(status=report['status'], objects=len(report['objects']),
        compiler_invocations=report['compiler_invocations'], shared_library=report['graph']['shared_library'],
        combined_graph_stack_bound='NOT_EXECUTED', subject_calls=0, runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
