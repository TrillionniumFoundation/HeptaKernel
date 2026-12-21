"""Opt-in build, admission and text binding for the two-root getcwd sidecar."""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import vfs_getcwd_support as source_support

SOURCE, ABI, EXPORT = source_support.SOURCE, source_support.ABI, source_support.EXPORT
CORE_LOCK = ROOT / 'compatibility/hia-toolchain-lock.json'
SOURCE_SHA256 = '725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671'
EXPECTED_RECORD = dict(kind=2, parameters=[6, 7], result=1, effects=14,
                       register_words=4, calls=0, contract=1)
VIEWS_FILES = ('report.json', 'compiler-seed', 'compiler', 'compiler-rebuilt-1',
               'compiler-rebuilt-2', 'candidate/candidate-seed.hepta',
               'candidate/candidate-self.hepta')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def require_native(enabled):
    require(enabled is True, 'native execution requires explicit --native')
    require(not sys.flags.optimize and __debug__,
            '--native requires Python assertions; python -O and -OO are rejected')
    require(sys.platform == 'linux' and platform.machine().lower() in ('x86_64', 'amd64'),
            '--native requires a Linux x86-64 host')
    require(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) == 8,
            'native arguments require 64-bit pointers and lengths')


def native_dependencies(*, native=False):
    require_native(native)
    import bootstrap_hia_link_views as views
    import build_hia_linux_vfs_dispatch as admission
    import hia_link_scalar_support as objects
    import hia_link_views_support as metadata
    import test_x86_vfs_path_stat as transport
    return SimpleNamespace(views=views, admission=admission, objects=objects,
                           metadata=metadata, transport=transport)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def core_lock():
    return json.loads(CORE_LOCK.read_bytes())


def binding():
    checked = source_support.binding()
    contract = checked['contract']
    require(checked['source_sha256'] == SOURCE_SHA256, 'getcwd source pin differs')
    require(contract['export'] == EXPORT and contract['result'] == 'u64', 'export/result differs')
    require(contract['expected_native_record'] == EXPECTED_RECORD, 'expected native ABI differs')
    require(contract['closed_graph'] == dict(objects=1, abi_records=1, imports=0,
            rel32_calls=0, native_gate_capacity=24, ordinary_contract=1), 'closed graph differs')
    require(contract['machine_arguments'] == ['rdi=saved.address', 'rsi=saved.length',
            'rdx=user.address', 'rcx=user.length'], 'machine argument order differs')
    require(contract['full_linux_acceptance'] == 'HOLD' and not contract['runtime_qualified'],
            'component scope differs')
    return checked


def source_paths(dependencies):
    paths = {SOURCE, ABI, CORE_LOCK, Path(__file__).resolve(),
             ROOT / 'tests/test_x86_vfs_getcwd.py', ROOT / 'tests/test_getcwd_contract.py',
             ROOT / 'tests/test_x86_vfs_getcwd_native.py',
             ROOT / 'tests/test_getcwd_native_contract.py',
             ROOT / 'docs/native-vfs-getcwd.md', ROOT / 'docs/native-vfs-getcwd-execution.md',
             *dependencies.views.input_paths(), *dependencies.admission.prelink_input_paths()}

    def collect(value, depth=0):
        if isinstance(value, Path):
            resolved = value.resolve()
            if resolved.is_relative_to(ROOT) and resolved.is_file():
                paths.add(resolved)
        elif depth < 4 and isinstance(value, (tuple, list, set, frozenset, dict)):
            for member in value.values() if isinstance(value, dict) else value:
                collect(member, depth + 1)

    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.suffix == '.py' and path.is_file():
                paths.add(path)
                for name, value in vars(module).items():
                    if isinstance(value, Path) or name.isupper():
                        collect(value)
    return sorted(Path(path).resolve() for path in paths)


def snapshot_inputs(output, paths):
    rows = {}
    for path in paths:
        path = Path(path).resolve()
        relative = path.relative_to(ROOT).as_posix()
        payload = path.read_bytes()
        rows[relative] = dict(path=str(path), bytes=len(payload), sha256=sha(payload))
        target = Path(output) / 'inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    reread_inputs(output, rows)
    return rows


def reread_inputs(output, rows):
    for relative, recorded in rows.items():
        require(identity(recorded['path']) == recorded, f'repository input changed: {relative}')
        archived = identity(Path(output) / 'inputs' / relative)
        require((archived['bytes'], archived['sha256']) == (recorded['bytes'], recorded['sha256']),
                f'archived input changed: {relative}')


def object_binding(path, dependencies):
    raw = Path(path).read_bytes()
    parsed = dependencies.objects.elf(raw)
    records = dependencies.metadata.abi_records(Path(path))
    wanted = dict(name=EXPORT, **EXPECTED_RECORD)
    require(len(records) == 1 and {name: records[0].get(name) for name in wanted} == wanted,
            'object native ABI record differs')
    text = parsed['sections']['.text']
    require(text['size'] == len(text['data']) > 0, 'invalid complete object text')
    relocation = parsed['sections']['.rela.text']
    require(relocation['size'] == 0 and relocation['data'] == b'', 'object has relocations')
    exports = {name: record for name, record in parsed['symbols'].items()
               if record['info'] == 18 and record['section'] == text['index']}
    require(set(exports) == {EXPORT}, 'object exports differ')
    require(not any(record['name'] and record['section'] == 0 for record in parsed['records']),
            'object has undefined symbols')
    symbol = records[0]['symbol']
    require(type(symbol) is int and 0 <= symbol < len(parsed['records']) and
            parsed['records'][symbol] == exports[EXPORT], 'ABI symbol does not bind the export')
    require(0 <= exports[EXPORT]['value'] - text['address'] < len(text['data']),
            'export lies outside object text')
    return dict(object_sha256=sha(raw), text_sha256=sha(text['data']),
                text_bytes=len(text['data']), abi=records)


def linked_binding(object_path, library_path, dependencies):
    checked = object_binding(object_path, dependencies)
    original = dependencies.objects.elf(Path(object_path).read_bytes())
    linked = dependencies.objects.elf(Path(library_path).read_bytes())
    require('.rela.dyn' not in linked['sections'] and '.rela.plt' not in linked['sections'],
            'linked image has dynamic relocations')
    text, final = original['sections']['.text'], linked['sections']['.text']
    require(final['size'] == len(final['data']) and final['data'] == text['data'],
            'complete object and linked text differ')
    entry = linked['symbols'][EXPORT]
    require(entry['info'] == 18 and entry['section'] == final['index'], 'linked export differs')
    require(entry['value'] - final['address'] ==
            original['symbols'][EXPORT]['value'] - text['address'], 'linked export offset differs')
    return dict(object_sha256=checked['object_sha256'],
                original_text_sha256=checked['text_sha256'],
                linked_text_sha256=checked['text_sha256'],
                only_declared_rel32_changed=True, relocations=[])


def verify_compilation(built, dependencies):
    row = built['object']
    compiler = Path(built['compiler_inputs']['compiler-rebuilt-2']['path'])
    objects = Path(built['output']) / 'objects'
    require(Path(row['path']).resolve() == objects / 'getcwd.o', 'compiler object path differs')
    require(row['compiler_sha256'] == identity(compiler)['sha256'] ==
            built['compiler_inputs']['compiler-rebuilt-2']['sha256'] and
            row['source_sha256'] == SOURCE_SHA256 and row['empty_PATH_identical_compiles'] == 2,
            'compiler/source/count binding differs')
    require(object_binding(row['path'], dependencies) ==
            {name: row[name] for name in ('object_sha256', 'text_sha256', 'text_bytes', 'abi')},
            'compiled object binding differs')
    require((objects / 'getcwd.hepta').read_bytes() == SOURCE.read_bytes(), 'compiled source changed')
    raw = Path(row['path']).read_bytes()
    for index in range(2):
        require((objects / f'getcwd.compile-{index}.stdout').read_bytes() == raw,
                'compiler outputs are not byte identical')


def verify(built, dependencies):
    require(built['schema'] == 'heptakernel.native-vfs-getcwd-build.v1' and
            built['status'] in ('BUILDING', 'COMPILED'), 'invalid build report state')
    require(built['binding'] == binding(), 'source binding changed')
    require(set(built['source_inputs']) == {path.relative_to(ROOT).as_posix()
            for path in source_paths(dependencies)}, 'transitive repository input set changed')
    reread_inputs(built['output'], built['source_inputs'])
    for group in ('compiler_inputs', 'tools', 'native_files'):
        for recorded in built[group].values():
            require(identity(recorded['path']) == recorded, f'{group} changed: {recorded["path"]}')
    require(built['compiler_inputs']['core']['sha256'] == core_lock()['compiler_sha256'],
            'core compiler differs from exact lock')
    compiler = Path(built['compiler_inputs']['compiler-rebuilt-2']['path'])
    require(dependencies.views.validate_compiler(compiler.parent) == built['views_compiler'],
            'views compiler qualification changed')
    require(built['views_compiler']['compiler_sha256'] ==
            dependencies.views.load_lock()['compiler_sha256'] == identity(compiler)['sha256'],
            'views compiler differs from exact lock')
    native_paths = {path.relative_to(Path(built['output'])).as_posix()
        for name in ('objects', 'admission')
        for path in (Path(built['output']) / name).rglob('*') if path.is_file()}
    require(set(built['native_files']) == native_paths, 'native artifact inventory changed')
    verify_compilation(built, dependencies)
    row = built['object']
    raw = Path(row['path']).read_bytes()
    graph = built['graph']
    gate, linked = graph['prelink'], graph['linked']
    require(tuple(gate[name] for name in ('objects', 'records', 'relocations', 'object_capacity',
            'output_bytes', 'code')) == (1, 1, 0, 24, 256, 0), 'unified admission shape differs')
    require(gate['profile'] == 'heptakernel.hia-view-prelink24.v1' and gate['order'] == [0],
            'wrong admission profile/order')
    require(gate['admitted_object_sha256'] == [row['object_sha256']] and
            gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged'] and
            gate['selected_by_object_count'] and gate['linux_memfd_seals'] == 15,
            'admission did not bind the sealed object')
    admission = Path(built['output']) / 'admission'
    for filename, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                            ('gate-workspace.bin', 'workspace_sha256')):
        require(identity(admission / filename)['sha256'] == gate[field], 'gate artifact differs')
    require((admission / 'bundle.bin').read_bytes() == dependencies.metadata.bundle([raw]),
            'admission bundle differs from compiler object')
    answer = (admission / 'gate-output.bin').read_bytes()
    require(answer == b'HIALVO01' + struct.pack('<4Q', 1, 1, 0, 0) + bytes(216),
            'native admission output differs')
    require((admission / 'gate-workspace.bin').stat().st_size == 65536, 'gate workspace differs')
    lock_path = dependencies.admission.UNIFIED_GATE_LOCK
    lock = json.loads(lock_path.read_bytes())
    receipt = gate['native_gate']
    for field, expected in dict(profile=lock['profile'], object_capacity=24, output_bytes=256,
            workspace_bytes=65536, compiler_sha256=core_lock()['compiler_sha256'],
            source_sha256=lock['source_sha256'], object_sha256=lock['object_sha256'],
            loaded_complete_text_sha256=lock['text_sha256'], lock_sha256=sha(lock_path.read_bytes()),
            loaded_complete_text_unchanged=True, undefined_symbols=[]).items():
        require(receipt[field] == expected, f'native gate receipt differs: {field}')
    require(identity(admission / 'gate.o')['sha256'] == receipt['object_sha256'] and
            identity(admission / 'gate.hepta')['sha256'] == receipt['source_sha256'],
            'native gate object/source differs')
    require((admission / 'gate.stdout').read_bytes() == (admission / 'gate.o').read_bytes(),
            'native gate compiler output differs')
    require(identity(linked['path'])['sha256'] == linked['shared_sha256'], 'linked library changed')
    require(linked['bindings'] == [linked_binding(row['path'], linked['path'], dependencies)],
            'complete linked binding differs')
    require(linked['complete_loaded_text_unchanged'] and linked['native_observations'] == [] and
            linked['undefined_symbols'] == [] and linked['ctypes_result_bits'] == 64 and
            linked['admitted_objects_match_linked_objects'], 'link observation boundary differs')
    require(built['native_owner_calls'] == 0 and not built['runtime_qualified'] and
            built['full_linux_acceptance'] == 'HOLD', 'build scope differs')
    return built


def build(output, core_compiler, views_compiler_dir, *, native=False, dependencies=None):
    require_native(native)
    dependencies = dependencies or native_dependencies(native=native)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    built = dict(schema='heptakernel.native-vfs-getcwd-build.v1', status='BUILDING',
                 output=str(output), native_owner_calls=0, runtime_qualified=False,
                 full_linux_acceptance='HOLD')
    try:
        built['binding'] = binding()
        built['source_inputs'] = snapshot_inputs(output, source_paths(dependencies))
        core = Path(core_compiler).resolve()
        directory = Path(views_compiler_dir).resolve()
        compiler = directory / 'compiler-rebuilt-2'
        built['views_compiler'] = dependencies.views.validate_compiler(directory)
        built['compiler_inputs'] = {'core': identity(core),
                                   **{name: identity(directory / name) for name in VIEWS_FILES}}
        require(identity(core)['sha256'] == core_lock()['compiler_sha256'],
                'core compiler differs from exact lock')
        require(identity(compiler)['sha256'] == built['views_compiler']['compiler_sha256'] ==
                dependencies.views.load_lock()['compiler_sha256'], 'views compiler differs from exact lock')
        built['tools'] = {'python': identity(sys.executable)}
        for name in ('ld', 'nm'):
            executable = shutil.which(name)
            require(executable is not None, f'missing tool: {name}')
            built['tools'][name] = identity(executable)
        write_json(output / 'report.json', built)
        objects, admission = output / 'objects', output / 'admission'
        objects.mkdir()
        built['object'] = dependencies.admission.strict.compile_twice(
            compiler, objects, 'getcwd', SOURCE.read_bytes())
        row = built['object']
        verify_compilation(built, dependencies)
        admission.mkdir()
        built['graph'] = dependencies.admission.admit_and_link(core, admission, [Path(row['path'])],
            exported=EXPORT, expected_object_sha256=[row['object_sha256']])
        built['native_files'] = {path.relative_to(output).as_posix(): identity(path)
            for directory in (objects, admission) for path in sorted(directory.rglob('*')) if path.is_file()}
        verify(built, dependencies)
        built.update(status='COMPILED', complete_object_linked_text_equal=True,
                     all_sources_compilers_objects_reread=True, prelink_gate_calls=1,
                     subject_compiler_invocations=2, gate_compiler_invocations=1)
    except BaseException as error:
        built.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', built)
    return built


def load_library(library_path, object_path, dependencies, *, native=False):
    require_native(native)
    linked_binding(object_path, library_path, dependencies)
    original = dependencies.objects.elf(Path(object_path).read_bytes())
    linked = dependencies.objects.elf(Path(library_path).read_bytes())
    text = original['sections']['.text']['data']
    loaded = ctypes.CDLL(str(Path(library_path).resolve()))
    function = getattr(loaded, EXPORT)
    function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 2
    function.restype = ctypes.c_uint64
    function.library = loaded
    address = ctypes.cast(function, ctypes.c_void_p).value
    require(address is not None, 'missing loaded export address')
    text_address = address - linked['symbols'][EXPORT]['value'] + linked['sections']['.text']['address']
    require(ctypes.string_at(text_address, len(text)) == text, 'complete loaded text differs')
    function.loaded_text = (text_address, text)
    return function, dict(object=identity(object_path), shared_library=identity(library_path),
                          text_bytes=len(text), text_sha256=sha(text), register_words=4,
                          result_bits=64, object_linked_loaded_text_equal=True)


def reread_loaded(function, recorded, dependencies):
    for name in ('object', 'shared_library'):
        require(identity(recorded[name]['path']) == recorded[name], f'executed {name} changed')
    linked_binding(recorded['object']['path'], recorded['shared_library']['path'], dependencies)
    address, text = function.loaded_text
    require(len(text) == recorded['text_bytes'] and sha(text) == recorded['text_sha256'] and
            ctypes.string_at(address, len(text)) == text, 'loaded text changed after trials')


def artifact_manifest(output):
    output = Path(output)
    excluded = {'report.json', 'artifact-manifest.json'}
    rows = {path.relative_to(output).as_posix(): identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and
            path.relative_to(output).as_posix() not in excluded}
    for relative, recorded in rows.items():
        require(identity(output / relative) == recorded, f'artifact changed: {relative}')
    target = output / 'artifact-manifest.json'
    write_json(target, dict(schema='heptakernel.native-vfs-getcwd-artifacts.v1', files=rows,
                           members=len(rows), all_members_reread=True, excludes=sorted(excluded)))
    return identity(target)
