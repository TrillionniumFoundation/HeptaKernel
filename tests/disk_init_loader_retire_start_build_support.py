#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the additive, unintegrated loader-retirement sequencing owner.

Only the separately derived pure observation predicate executes on the host.
Neither privileged retirement entry is called. The source/native/stack proofs
are prerequisites for a future explicit runtime, not qualification of runtime102.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement start binding requires Python assertions')

import disk_init_loader_alias_retire_build_support as legacy

standalone = legacy.standalone
ROOT = legacy.ROOT
sys.path.insert(0, str(ROOT / 'tools'))
import check_disk_init_boot_stack as stack

SOURCE = ROOT / 'src/disk_init_loader_retire_start.hepta'
ABI = ROOT / 'compatibility/disk-init-loader-retire-start-abi.json'
ORIGINAL = ROOT / 'src/disk_init_loader_alias_retire.hepta'
EXPORT = 'native_disk_init_loader_retire_start'
ORIGINAL_EXPORT = 'native_disk_init_loader_alias_retire'
GEOMETRY_EXPORT = 'native_loader_retire_observation_geometry'
OBJECT_NAMES = ('original', 'wrapper', 'geometry')
PROFILE = legacy.PROFILE
ORIGINAL_SHA256 = '5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec'
COMPILER_SHA256 = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
ADDED_SHA256 = {
    'f0': 'c3313baee84ce1aff26641ba28316e4057ac2e5aeeb78a768a4869dcabc52101',
    'retire_start_observation': '9a66f926abdd349ea46fbc603e4cb0e9dc42205d7d1b035c4d8f2018b1ae6862',
    'retire_start_separate': 'b2f47f5095328790e4259f26ea63cf08738991e01668c3089b2ff0197432af0d',
}
SCOPE = dict(original_terminal_source_unchanged=True,
    current_runtime102_unchanged=True, default_runtime_unchanged=True,
    new_compiler_profile=False, ordinary_mixed_profile_gate_claimed=False,
    physical_workspace_activation_qualified=False, runtime_qualified=False,
    guest_executions=0, full_linux_acceptance='HOLD')
CALLER_PRECONDITIONS = [
    'Observation names a complete mapped exclusive 16-byte resident range; numerical admission does not authenticate ownership.',
    'Final-image binding must place observation inside the actual kernel image and outside code, active stacks, page tables, immutable inputs and the 8192-byte copy window.',
    'Original request, table and receipt ownership, alias lifetimes and BSP exclusion requirements remain unchanged.',
    'Successful retirement requires the original IF-clear, paging-mode, claimed-frame and actual-CR3 conditions; wrapper arithmetic does not establish them.',
]
sha, identity = standalone.sha, standalone.identity


def blob_identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw), git_blob_sha1=hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def functions(raw):
    rows = re.findall(rb'^fn ([A-Za-z0-9_]+)\(.*?^end\n', raw, re.M | re.S)
    assert len(rows) == len(set(rows)), 'duplicate function'
    return {name.decode(): legacy._function(raw, name.decode()) for name in rows}


def bind_bytes(source, original, abi):
    """Fail closed on changed original bodies or this version's three additions."""
    assert original.startswith(PROFILE) and sha(original) == ORIGINAL_SHA256
    assert source.startswith(PROFILE) and not re.search(rb'^import ', source, re.M)
    old, new = functions(original), functions(source)
    assert len(old) == 17 and len(new) == 20
    assert list(new) == ['f0', 'retire_original', *list(old)[1:],
                         'retire_start_observation', 'retire_start_separate']
    retained = original[len(PROFILE):].replace(b'fn f0(', b'fn retire_original(', 1)
    added = {name: new[name] for name in ADDED_SHA256}
    assert source == (PROFILE + added['f0'] + retained +
                      added['retire_start_observation'] + added['retire_start_separate'])
    assert new['retire_original'].replace(b'fn retire_original(', b'fn f0(', 1) == old['f0']
    assert all(new[name] == body for name, body in old.items() if name != 'f0')
    assert {name: sha(body) for name, body in added.items()} == ADDED_SHA256
    assert abi['schema'] == 'heptakernel.disk-init-loader-retire-start-abi.v1'
    assert abi['source'] == str(SOURCE.relative_to(ROOT))
    assert abi['source_identity'] == blob_identity(source)
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert (abi['native_export'], abi['linked_export']) == ('f0', EXPORT)
    assert abi['parameters'] == ['request:u64', 'tables:u64', 'receipt:u64', 'observation:u64']
    assert abi['register_words'] == 4 and abi['result'] == 'u64'
    assert abi['effects'] == ['privilege', 'read', 'write', 'trap']
    assert abi['function_count'] == 20
    assert abi['original'] == dict(source=str(ORIGINAL.relative_to(ROOT)),
        source_identity=blob_identity(original), abi=str(legacy.ABI.relative_to(ROOT)),
        function_order=list(old), function_identities={name: blob_identity(body) for name, body in old.items()},
        entry_rename=dict(original='f0', derived='retire_original', only_definition_name_changed=True))
    assert abi['added_function_identities'] == {name: blob_identity(body) for name, body in added.items()}
    assert abi['observation'] == dict(bytes=16, alignment=8, numeric_range=[1048576, 6156288],
        count_offset=0, status_offset=8,
        count_update='u64 wrapping increment immediately before original helper',
        status='full u64 return recorded after original helper without truncation',
        word_access='unchanged retire_load64 and retire_store64, two ordered 32-bit accesses',
        separated_original_root_bytes=dict(request=320, tables=24576, receipt=64),
        separation_arithmetic='ordered subtraction without extent-end overflow',
        invalid_observation_status=18446744073709551594,
        invalid_observation_before_any_memory_access=True,
        previous_status_preserved_until_original_returns=True, atomic_publication=False)
    assert abi['caller_preconditions'] == CALLER_PRECONDITIONS
    assert abi['stack_policy'] == dict(fixed_stack_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, external_call_return_bytes=8,
        all_reachable_native_functions_required=True, full_runtime_four_stack_proofs_still_required=True)
    assert abi['compiler'] == dict(lock='compatibility/hia-kernel-toolchain-lock.json',
        upstream_commit='565ee9bb13c06e6aaf748611747617379b76c4c2',
        sha256=COMPILER_SHA256, released_profile_unchanged=True)
    assert abi['scope'] == SCOPE
    return dict(original_function_count=17, new_function_count=20,
        recovered_original_source=blob_identity(PROFILE + retained.replace(b'fn retire_original(', b'fn f0(', 1)),
        original_definition_rename_only=True, added_functions=abi['added_function_identities'])


def source_binding():
    old = legacy.source_binding()
    contract = json.loads(ABI.read_bytes())
    bound = bind_bytes(SOURCE.read_bytes(), ORIGINAL.read_bytes(), contract)
    lock = json.loads(standalone.kernel.LOCK.read_bytes())
    assert lock['compiler_sha256'] == COMPILER_SHA256
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                derived=bound, legacy_binding=old)


def source_paths():
    paths = {SOURCE, ABI, *legacy.source_paths(), *stack.source_paths(),
             ROOT / 'tests/test_disk_init_loader_retire_start_source.py'}
    # Preserve all local Python imports actually used by the existing builder.
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file() and path.suffix == '.py':
                paths.add(path)
    return paths


def geometry_source():
    new = functions(SOURCE.read_bytes())
    entry = new['retire_start_observation'].replace(b'fn retire_start_observation(', b'fn f0(', 1)
    raw = PROFILE + entry + new['retire_numeric_extent'] + new['retire_start_separate']
    assert len(functions(raw)) == 3
    assert len(re.findall(rb'effects\(\)', raw)) == 3
    assert not re.search(rb'\b(?:x86\.|MMIO\.|import )', raw)
    return raw


def geometry_cases():
    """Independent unbounded-integer interval oracle; no production ABI inputs."""
    lo, hi, largest = 1048576, 6156288, (1 << 64) - 1
    base = (0x120000, 0x200000, 0x300000)
    rows = []
    observations = [0, 1, 7, 8, lo-17, lo-16, lo-8, lo-1, lo, lo+1, lo+7,
                    lo+8, hi-24, hi-17, hi-16, hi-15, hi-8, hi-1, hi, hi+8,
                    largest-16, largest-15, largest-7, largest]
    for observation in observations:
        rows.append((observation, *base))
    for index, size in enumerate((320, 24576, 64)):
        for observation in (lo, 0x400000, hi-16):
            for delta in (-size-1, -size, -size+1, -17, -16, -15, -1,
                          0, 1, 7, 8, 15, 16, 17, size):
                other = list(base)
                other[index] = observation + delta
                rows.append((observation, *other))
            for endpoint in (0, 1, 7, 8, largest-size+1, largest-size+2, largest):
                other = list(base)
                other[index] = endpoint
                rows.append((observation, *other))
    rng = random.Random(0x484b4c445231)
    for ordinal in range(512):
        observation = (rng.randrange(lo // 8, (hi-16) // 8 + 1) * 8
                       if ordinal % 3 else rng.getrandbits(64))
        other = [rng.getrandbits(64) for _ in range(3)]
        if ordinal % 2 and lo <= observation < hi:
            index = ordinal % 3
            other[index] = observation + rng.randrange(-24577, 322)
        rows.append((observation, *other))
    unique = list(dict.fromkeys(rows))
    result = []
    for observation, request, tables, receipt in unique:
        args = [observation, request, tables, receipt]
        assert all(0 <= value <= largest for value in args)
        expected = (observation % 8 == 0 and lo <= observation and observation + 16 <= hi
            and all(observation + 16 <= other or other + size <= observation
                    for other, size in zip(args[1:], (320, 24576, 64))))
        result.append(dict(arguments=args, expected=int(expected)))
    assert {row['expected'] for row in result} == {0, 1}
    return result


def native_stack(path, export, objdump):
    raw = Path(path).read_bytes()
    parsed = standalone.image_elf(raw)
    assert parsed['bits'] == 64 and parsed['kind'] == 1
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    instructions = stack.decode(section['data'], section['address'], objdump)
    analyzer = stack.Analyzer(instructions,
        [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    root = analyzer.function(symbols[export])
    assert root['return_sites'] and not analyzer.handoff_sites
    policy = stack.load_policy()
    required = policy['minimum_capacity_multiple'] * (root['bytes'] + 8) + policy['additional_reserve_bytes']
    assert required <= 65536
    rows = sorted(analyzer.functions.values(), key=lambda row: row['start'])
    return dict(object=identity(path), text=blob_identity(section['data']), export=export,
        public_symbol=parsed['symbols'][export], export_stack_bytes=root['bytes'],
        external_call_return_bytes=8, required_stack_bytes=required, fixed_stack_bytes=65536,
        critical_chain=root['chain'], reachable_functions=rows,
        reachable_instruction_count=len(analyzer.decoded_reachable),
        trap_sites=sorted(analyzer.trap_sites), handoff_sites=[],
        policy=identity(stack.POLICY), checker=identity(stack.__file__),
        full_runtime_stack_proof=False)


def original_native_bodies(old_path, new_path, proofs):
    old, new = (standalone.image_elf(Path(path).read_bytes()) for path in (old_path, new_path))
    old_text, new_text = (row['sections']['.text']['data'] for row in (old, new))
    old_shim, new_shim = old['symbols'][ORIGINAL_EXPORT], new['symbols'][EXPORT]
    assert old_shim['value'] + old_shim['size'] == len(old_text)
    assert new_shim['value'] + new_shim['size'] == len(new_text)
    prefix = old_text[:old_shim['value']]
    assert prefix and new_text.count(prefix) == 1
    offset = new_text.index(prefix)
    old_entries = sorted(row['start'] for row in proofs['original']['reachable_functions'])
    new_entries = sorted(row['start'] for row in proofs['wrapper']['reachable_functions'])
    assert len(old_entries) == 18 and len(new_entries) == 21
    assert old_entries[-1] == old_shim['value'] and old_entries[0] == 0
    assert all(value + offset in new_entries for value in old_entries[:-1])
    assert offset + len(prefix) <= new_shim['value']
    return dict(original_internal_text=blob_identity(prefix), wrapper_offset=offset,
        original_internal_function_entries=old_entries[:-1],
        derived_internal_function_entries=[value + offset for value in old_entries[:-1]],
        all_17_internal_native_bodies_byte_identical=True,
        original_public_shim=old_shim, wrapper_public_shim=new_shim,
        public_shims_byte_identical=False, complete_objects_identical=False,
        original_native_object=identity(old_path), wrapper_native_object=identity(new_path))


def _verify_compile(row, source, export, compiler):
    assert row['compiler'] == compiler and identity(compiler['path']) == compiler
    assert row['export'] == export and row['empty_path_identical_compiles'] == 2
    assert row['adaptation'] == 'public ELF symbol name only'
    for key in ('source', 'native'):
        assert identity(row[key]['path']) == row[key]
    assert Path(row['source']['path']).read_bytes() == source
    raw, named = Path(row['native']['path']).read_bytes(), Path(row['path']).read_bytes()
    assert sha(named) == row['object_sha256']
    assert standalone.disk.native_binding(raw, named, export) == row['native_binding']
    directory = Path(row['path']).parent
    for ordinal in range(2):
        assert (directory / f'compile-{ordinal}.stdout').read_bytes() == raw
        assert not (directory / f'compile-{ordinal}.stderr').read_bytes()
        command = json.loads((directory / f'compile-{ordinal}.command.json').read_bytes())
        assert command == dict(argv=[compiler['path']], returncode=0, empty_path=True)


def verify(report):
    """Read back all retained inputs/objects and recompute static proofs only."""
    assert report['schema'] == 'heptakernel.disk-init-loader-retire-start-build.v1'
    assert report['status'] == 'PASS_NATIVE_SOURCE_AND_STACK'
    assert report['scope'] == SCOPE and report['binding'] == source_binding()
    assert report['compiler_invocations'] == 6
    assert report['privileged_wrapper_host_entries'] == report['original_retirement_host_entries'] == 0
    assert report['repository']['worktree_clean'] is True
    assert standalone.kernel.validate_compiler(Path(report['compiler']['path']).parent) == report['compiler_qualification']
    assert report['compiler']['sha256'] == COMPILER_SHA256
    for row in report['tools'].values():
        assert identity(row['path']) == row
    output = Path(report['output'])
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    for name, source, export in (('original', ORIGINAL.read_bytes(), ORIGINAL_EXPORT),
            ('wrapper', SOURCE.read_bytes(), EXPORT), ('geometry', geometry_source(), GEOMETRY_EXPORT)):
        _verify_compile(report['standalone'][name], source, export, report['compiler'])
    proofs = {name: native_stack(report['standalone'][name]['path'], export,
        report['tools']['objdump']['path']) for name, export in (('original', ORIGINAL_EXPORT), ('wrapper', EXPORT))}
    assert proofs == report['stacks']
    assert original_native_bodies(report['standalone']['original']['path'],
        report['standalone']['wrapper']['path'], proofs) == report['original_native_bodies']
    observed = json.loads((output / 'geometry' / 'cases.json').read_bytes())
    expected = geometry_cases()
    assert observed == [dict(row, observed=row['expected']) for row in expected]
    assert report['pure_geometry_host_entries'] == len(observed)
    library = report['geometry_library']
    assert identity(library['path']) == library
    assert standalone.image_elf(Path(library['path']).read_bytes())['sections']['.text']['data'] == (
        standalone.image_elf(Path(report['standalone']['geometry']['path']).read_bytes())['sections']['.text']['data'])
    assert set(report['standalone']) == set(OBJECT_NAMES)
    paths = [report['standalone'][name]['path'] for name in OBJECT_NAMES]
    hashes = [report['standalone'][name]['object_sha256'] for name in OBJECT_NAMES]
    with standalone.sealed_objects(paths, hashes) as sealed:
        assert report['sealed_snapshot'] == dict(object_sha256=hashes, seal_mask=sealed['seals'],
            immutable_memfd_readback_verified=True, duration='verification only; future linker must reseal complete graph')
        standalone.verify_originals(paths, sealed['payloads'])
    assert set(report['artifacts']) == {str(path.relative_to(output)) for path in output.rglob('*')
                                      if path.is_file() and path.name != 'report.json'}
    for name, row in report['artifacts'].items():
        assert identity(output / name) == row
    return report


def build(output, compiler_dir):
    output, compiler_dir = Path(output).resolve(), Path(compiler_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-loader-retire-start-build.v1',
        status='FAIL', scope=SCOPE, output=str(output), privileged_wrapper_host_entries=0,
        original_retirement_host_entries=0, pure_geometry_host_entries=0, compiler_invocations=0)
    try:
        binding = source_binding()
        tools = {name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy', 'objdump', 'git')}
        tools['python'] = Path(sys.executable).resolve()
        def git(*args):
            return subprocess.check_output([str(tools['git']), '-C', str(ROOT), *args], text=True, timeout=30).strip()
        assert not git('status', '--porcelain=v1', '--untracked-files=all'), 'build requires clean source commit'
        repository = dict(commit=git('rev-parse', 'HEAD'), tree=git('rev-parse', 'HEAD^{tree}'), worktree_clean=True)
        qualification = standalone.kernel.validate_compiler(compiler_dir)
        compiler = identity(compiler_dir / 'compiler-rebuilt-2')
        assert compiler['sha256'] == COMPILER_SHA256
        source_ids = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
        for name in source_ids:
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        report.update(binding=binding, repository=repository, compiler=compiler,
            compiler_qualification=qualification, tools={name: identity(path) for name, path in tools.items()},
            source_inputs=source_ids, standalone={})
        for name, source, export in (('original', ORIGINAL.read_bytes(), ORIGINAL_EXPORT),
                ('wrapper', SOURCE.read_bytes(), EXPORT), ('geometry', geometry_source(), GEOMETRY_EXPORT)):
            report['standalone'][name] = standalone._compile_standalone(
                output / name, source, Path(compiler['path']), export, tools)
            report['compiler_invocations'] += 2
        report['stacks'] = {name: native_stack(report['standalone'][name]['path'], export, tools['objdump'])
            for name, export in (('original', ORIGINAL_EXPORT), ('wrapper', EXPORT))}
        report['original_native_bodies'] = original_native_bodies(report['standalone']['original']['path'],
            report['standalone']['wrapper']['path'], report['stacks'])
        geometry = report['standalone']['geometry']
        library = output / 'geometry' / 'geometry.so'
        with standalone.sealed_objects([geometry['path']], [geometry['object_sha256']]) as sealed:
            standalone._run(output / 'geometry', 'link', [tools['ld'], '-shared', '-Bsymbolic',
                '--no-undefined', '-z', 'noexecstack', '-o', library, *sealed['paths']],
                pass_fds=sealed['descriptors'])
            standalone.verify_originals([geometry['path']], sealed['payloads'])
        report['geometry_library'] = identity(library)
        assert standalone.image_elf(library.read_bytes())['sections']['.text']['data'] == (
            standalone.image_elf(Path(geometry['path']).read_bytes())['sections']['.text']['data'])
        observations = []
        with standalone.sealed_objects([library], [sha(library.read_bytes())]) as sealed:
            loaded = ctypes.CDLL(str(sealed['paths'][0]))
            predicate = getattr(loaded, GEOMETRY_EXPORT)
            predicate.argtypes, predicate.restype = [ctypes.c_uint64] * 4, ctypes.c_uint64
            for case in geometry_cases():
                observed = predicate(*case['arguments'])
                report['pure_geometry_host_entries'] += 1
                observations.append(dict(case, observed=observed))
                assert observed == case['expected'], observations[-1]
            standalone.verify_originals([library], sealed['payloads'])
        standalone.write_json(output / 'geometry' / 'cases.json', observations)
        paths = [report['standalone'][name]['path'] for name in OBJECT_NAMES]
        hashes = [report['standalone'][name]['object_sha256'] for name in OBJECT_NAMES]
        with standalone.sealed_objects(paths, hashes) as sealed:
            report['sealed_snapshot'] = dict(object_sha256=hashes, seal_mask=sealed['seals'],
                immutable_memfd_readback_verified=True, duration='verification only; future linker must reseal complete graph')
            standalone.verify_originals(paths, sealed['payloads'])
        assert repository == dict(commit=git('rev-parse', 'HEAD'), tree=git('rev-parse', 'HEAD^{tree}'),
                                  worktree_clean=not git('status', '--porcelain=v1', '--untracked-files=all'))
        report['artifacts'] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
        report['status'] = 'PASS_NATIVE_SOURCE_AND_STACK'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        standalone.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--kernel-compiler-dir', type=Path)
    parser.add_argument('--verify-saved', type=Path)
    args = parser.parse_args()
    if args.verify_saved:
        assert args.output is None and args.kernel_compiler_dir is None
        report = verify(json.loads(args.verify_saved.read_bytes()))
        action = 'SAVED_SOURCE_NATIVE_STACK_READBACK'
    else:
        assert args.output is not None and args.kernel_compiler_dir is not None
        report = build(args.output, args.kernel_compiler_dir)
        action = 'FRESH_BUILD_AND_PURE_GEOMETRY'
    print(json.dumps(dict(status=report['status'], action=action, output=report['output'],
        source_commit=report['repository']['commit'], compiler_invocations=report['compiler_invocations'],
        original_required_stack=report['stacks']['original']['required_stack_bytes'],
        wrapper_required_stack=report['stacks']['wrapper']['required_stack_bytes'],
        pure_geometry_entries_in_original_run=report['pure_geometry_host_entries'],
        new_native_entries_this_verification=0 if args.verify_saved else report['pure_geometry_host_entries'],
        privileged_wrapper_host_entries=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
