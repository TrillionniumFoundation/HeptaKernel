#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind the complete private exec reservation graph.

The 22 objects contain the new private caller with the complete retained
capture/prepare body, four original capture providers, thirteen original prepare
providers, the joint eight-frame owner, its original PMM provider, the joint page binder,
and the complete private shadow-table provider.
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

import author_disk_init_exec_joint_path_reserve_v1 as author
import build_disk_init_exec_path_static_v1 as capture
import disk_init_exec_capture_prepare_v1_build_support as ordinary
import build_disk_init_exec_path_prepare_static_v1 as prior
import build_disk_init_exec_frame_reserve_static_v1 as frame
import author_disk_init_exec_joint_frames_v1 as joint_frames_author
import author_disk_init_exec_joint_bind_v1 as binder_author
import author_disk_init_exec_shadow_tables_v1 as shadow_author

SCHEMA = 'heptakernel.disk-init-exec-joint-path-reserve-static-link.v1'
CAPTURE_ROLES = ('ownership', 'plan', 'transfer', 'root_stat')
PREPARE_ROLES = ('capture_adapter', 'prepare', 'joint', 'image', 'fd_plan', 'fd_close',
                 'metadata', 'layout', 'pages', 'fill', 'vectors', 'nonblock', 'return_frame')
FRAME_ROLES = ('frame_owner', 'pmm_pages', 'frame_bind', 'shadow_tables')
ORDER = ('caller', *CAPTURE_ROLES, *PREPARE_ROLES, *FRAME_ROLES)
IMPORTS = dict(prior.IMPORTS,
    native_disk_init_exec_joint_reserve_v1=([6, 7, 7], 1, 14, 1),
    native_disk_init_exec_joint_abort_v1=([6, 7, 7], 1, 14, 2),
    native_disk_init_exec_joint_bind_v1=([1, 1, 6, 7], 1, 14, 1))
EXPORTS = {author.EXPORT: ([6, 7, 7], 1, 30, 0),
           author.ABORT_EXPORT: ([7, 7], 1, 14, 0)}
identity, require, write_json = capture.identity, capture.require, capture.write_json
sha = lambda raw: hashlib.sha256(raw).hexdigest()


PINNED_NEW_SOURCES = {
  "src/disk_init_exec_joint_frames_v1.hepta": [
    65227,
    "eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5"
  ],
  "tools/author_disk_init_exec_joint_frames_v1.py": [
    11854,
    "7885aaeecdf5f9337062568cfe76dafb876b38d29e18731938f6434d1f5d6a58"
  ],
  "compatibility/disk-init-exec-joint-frames-v1-abi.json": [
    10002,
    "fbb9c1a8cbc569c661c7e4eab17519d499b23871ba4d0354ae9f5fee587abb7b"
  ],
  "src/disk_init_exec_joint_bind_v1.hepta": [
    64132,
    "0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f"
  ],
  "tools/author_disk_init_exec_joint_bind_v1.py": [
    17493,
    "33674f722d2adbd25ccd2a407490d89d51b91f28945ec5633654f438c3381a48"
  ],
  "compatibility/disk-init-exec-joint-bind-v1-abi.json": [
    8757,
    "21a7f6517617592cdbf316769163b0af29878ed20f062774e1761764ee4b4955"
  ],
  "src/disk_init_exec_shadow_tables_v1.hepta": [
    18540,
    "42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f"
  ],
  "tools/author_disk_init_exec_shadow_tables_v1.py": [
    10310,
    "c95005c8fb33e2d0a6dd9007edb971e5727c444a11036bcc842a5a59e7057cb4"
  ],
  "compatibility/disk-init-exec-shadow-tables-v1-abi.json": [
    4571,
    "129cf9ff0e1482ac3611b49064fbf991901ef23e7577d01ad8b37733998372a2"
  ]
}
RETAINED_BUILDER = 'tools/build_disk_init_exec_path_reserve_static_v1.py'
RETAINED_BUILDER_PIN = (29417, '2c2d4d15a62799925d82ad0c3ba4cda7a3e5d590fad66a2ea820aac1748e8209')

PINNED_NEW_SOURCES.update({
  "src/disk_init_exec_joint_path_reserve_v1.hepta": [
    68634,
    "17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e"
  ],
  "tools/author_disk_init_exec_joint_path_reserve_v1.py": [
    26139,
    "5f3cef3334acf10c32207fec97af50b63a7e68b5aea4e29c8c41047a6aaf0d7f"
  ],
  "compatibility/disk-init-exec-joint-path-reserve-v1-abi.json": [
    13352,
    "a7f14fcd73f31f3525588c09dc354e21c6d26b7af8cc225164e570f0573d21c0"
  ]
})
JOINT_OBJECT_PINS = {
 'caller':'9ab7fcfde30b86644779a9ef4871c55a34abd2db52e673e9256032012b75202f',
 'frame_owner':'3631fbf4eeeeee8e82977a9f5f5293aa55c9c36cfa7941b82435fee47839623b',
 'pmm_pages':'e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7',
 'frame_bind':'8374ee6145ee842619082484bfabc20b7ad004e1b1ecf18f37e10209a3c375be',
 'shadow_tables':'df296ec874a121120fbc5bc3942d4b3899b5bbcc408f61101663ba449a1f34a3'}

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
    paths.update(ROOT / path for path in PINNED_NEW_SOURCES)
    paths.update(ROOT / path for path in author.PINS)
    paths.update((author.SOURCE, author.ABI, Path(author.__file__).resolve(), Path(__file__).resolve(),
                  joint_frames_author.PARENT, joint_frames_author.CLAIM, joint_frames_author.PAGING,
                  binder_author.OLD_AUTHOR, binder_author.OLD_BINDER, binder_author.JOINT,
                  binder_author.PREPARE, binder_author.CLAIM, binder_author.SHADOW,
                  ROOT / RETAINED_BUILDER,
                  ROOT / 'tools/author_disk_init_exec_path_reserve_v1.py',
                  ROOT / 'src/disk_init_exec_path_reserve_v1.hepta',
                  ROOT / 'compatibility/disk-init-exec-path-reserve-v1-abi.json',
                  ROOT / 'compatibility/disk-init-exec-frame-bind-v1-abi.json'))
    paths.update(ROOT / path for path in shadow_author.PINS)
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
    for name, (size, digest) in PINNED_NEW_SOURCES.items():
        raw = (ROOT / name).read_bytes()
        require((len(raw), sha(raw)) == (size, digest), ('Fixed complete joint source differs', name))
    retained = (ROOT / RETAINED_BUILDER).read_bytes()
    require((len(retained), sha(retained)) == RETAINED_BUILDER_PIN, 'Original builder basis differs')
    joining_source, joining_abi = author.compose()
    require(author.SOURCE.read_bytes() == joining_source and author.ABI.read_bytes() == joining_abi,
            'Current complete joint caller source or ABI differs from its author')
    joint_source, inverse = joint_frames_author.generate()
    owner_contract = joint_frames_author.contract(joint_source, inverse)
    require(joint_frames_author.SOURCE.read_bytes() == joint_source and
            json.loads(joint_frames_author.ABI.read_bytes()) == owner_contract,
            'Complete joint owner source or ABI differs from its author')
    require(joint_source.count(b'\nfn ') == 20 and
            inverse['complete_inverse_equal'] is True and
            len(inverse['claim_helper_inverse_sha256']) == 14,
            'Complete joint owner derivation changed')
    original_owner, original_sources = frame.source_binding()
    owner_binding = dict(original_owner, owner=owner_contract,
                         replaced_six_frame_source_not_compiled=True)
    require(sha(original_sources['pages']) == original_owner['adapted_provider_sha256'],
            'Original complete PMM provider adaptation differs')
    bind_source, retained_helpers = binder_author.generate()
    bind_contract = binder_author.contract(bind_source, retained_helpers)
    require(binder_author.SOURCE.read_bytes() == bind_source and
            json.loads(binder_author.ABI.read_bytes()) == bind_contract,
            'Current joint binder source or ABI differs from its author')
    require(len(retained_helpers) == 13 and bind_source.count(b'\nfn ') == 17,
            'Complete joint binder helper inventory changed')
    shadow_source, shadow_abi = shadow_author.compose()
    require(shadow_author.SOURCE.read_bytes() == shadow_source and shadow_author.ABI.read_bytes() == shadow_abi and
            shadow_source.count(b'\nfn ') == 4, 'Complete private shadow provider differs')
    return dict(joining_owner=json.loads(joining_abi), retained_prepare_graph=prior.source_bindings(),
                frame_owner=owner_binding, frame_bind=bind_contract,
                shadow_tables=json.loads(shadow_abi))

def compile_caller(directory, compiler):
    directory.mkdir()
    source = author.SOURCE.read_bytes()
    (directory / 'source.hepta').write_bytes(source)
    runs = [capture.transfer.standalone._run(directory, 'compile-' + str(index), [compiler],
            input=source, env={'PATH': ''}) for index in range(2)]
    require(runs[0] == runs[1], 'Joining owner compilation is not reproducible')
    require(sha(runs[0]) == JOINT_OBJECT_PINS['caller'], 'Fixed independent joint caller object differs')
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
    owner_source, _ = joint_frames_author.generate()
    bind_source, _ = binder_author.generate()
    shadow_source, _ = shadow_author.compose()
    sources = dict(frame_owner=owner_source, pmm_pages=original['pages'],
                   frame_bind=bind_source, shadow_tables=shadow_source)
    profiles = dict(frame_owner='disjoint', pmm_pages='views', frame_bind='disjoint', shadow_tables='disjoint')
    originals = dict(frame_owner=joint_frames_author.SOURCE, pmm_pages=ROOT / 'src/pmm_multi_arena.hepta',
                     frame_bind=binder_author.SOURCE, shadow_tables=shadow_author.SOURCE)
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
                    for value in row['compile_outputs']), ('Paired joint compiler streams differ', role))
        require(row['object_sha256'] == JOINT_OBJECT_PINS[role], ('Fixed independent joint object differs', role))
        objects[role] = row

def bind_frame_abi(objects):
    records = {role: capture.production.abi_records(Path(objects[role]['path'])) for role in FRAME_ROLES}
    expected = {
        'frame_owner': [
            [joint_frames_author.EXPORTS[0], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [joint_frames_author.EXPORTS[1], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [joint_frames_author.EXPORTS[2], 2, [6, 6, 7], 1, 14, 6, 0, 1],
            [frame.PROVIDER, 1, [6, 7, 7], 3, 14, 6, 1, 1]],
        'pmm_pages': [[frame.PROVIDER, 2, [6, 7, 7], 3, 14, 6, 0, 1]],
        'frame_bind': [
            [binder_author.EXPORT, 2, [1, 1, 6, 7], 1, 14, 6, 0, 1],
            [shadow_author.EXPORT, 1, [1, 6, 7], 1, 14, 5, 1, 1]],
        'shadow_tables': [[shadow_author.EXPORT, 2, [1, 6, 7], 1, 14, 5, 0, 1]]}
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    for role in FRAME_ROLES:
        require([[row[field] for field in fields] for row in records[role]] == expected[role],
                ('Complete joint ordinary ABI differs', role))
        parsed = capture.production.retained.object_elf(Path(objects[role]['path']).read_bytes())
        require({name for name in parsed['sections'] if name.startswith('.hia.')} == {'.hia.abi'},
                ('Only exact ordinary metadata is allowed in joint providers', role))
    caller, provider = records['frame_owner'][-1], records['pmm_pages'][0]
    require(all(caller[field] == provider[field] for field in fields if field not in ('kind', 'calls')),
            'Original PMM provider signature differs')
    caller, provider = records['frame_bind'][-1], records['shadow_tables'][0]
    require(all(caller[field] == provider[field] for field in fields if field not in ('kind', 'calls')),
            'Private shadow provider signature differs')
    owner = dict(records=dict(owner=records['frame_owner'], pages=records['pmm_pages']),
        abi_records=5, external_rel32_calls=1,
        ordinary_imports=[dict(caller='owner', provider='pages', name=frame.PROVIDER, calls=1)],
        closed_exports=sorted((*joint_frames_author.EXPORTS, frame.PROVIDER)),
        ordinary_native_admission_pass_claimed=False)
    return dict(frame_owner=owner, frame_bind=records['frame_bind'], shadow_tables=records['shadow_tables'])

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
    require(set(objects) == set(ORDER), 'Complete twenty-two-object graph required')
    paths = [Path(objects[role]['path']) for role in ORDER]
    digests = [objects[role]['object_sha256'] for role in ORDER]
    library = directory / 'exec-joint-path-reserve-real.so'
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
    require(len(binding['objects']) == 22 and sum(len(row['rel32']) for row in binding['objects']) == 29,
            'Complete object or external relocation inventory changed')
    intervals = sorted((row['base'], row['base'] + row['bytes']) for row in binding['objects'])
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), 'Object text intervals overlap')
    expected_exports = set(ordinary_binding['complete_ordinary_export_names']) | set(EXPORTS) | {'native_disk_init_usercopy'}
    require(set(binding['closed_exports']) == expected_exports and len(expected_exports) == 30,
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
                    'Only complete twenty-two-object sealed linkage')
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
        scope='complete joint private prepare/reserve/bind/shadow source compilation and static ELF binding only',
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
        require(sum(row['compiler'] for row in observations) == 44,
                'Exactly two source compilations for each of twenty-two objects required')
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
