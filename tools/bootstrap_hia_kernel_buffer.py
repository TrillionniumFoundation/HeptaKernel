#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the typed kernel compiler and qualify ordinary allocated buffers."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Kernel-buffer qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import hia_kernel_buffer_overlay as overlay
import hia_kernel_segments_overlay as segments
import kernel_buffer_contract as contract
import check_hia_kernel_buffer_stack as stack
from bootstrap_hia_kernel_segments import compile_cli, identity, sha, write_json
from hia_link_scalar_support import SOURCES, elf

PIN = '565ee9bb13c06e6aaf748611747617379b76c4c2'
MASK = (1 << 64) - 1
WEIGHTS = (1, 3, 7, 11, 13, 17)
LENGTHS = (0, 1, 7, 8, 31, 32, 33, 63, 64)
VALUES = (0, 1, 2, 127, 128, 255, 256, 32767, 32768, 65535, 65536,
          0x7fffffff, 0x80000000, 0xffffffff, 0x12345678abcdef12, MASK)
TYPES = {'u64': 1, 'usize': 2, 'u32': 3, 'u8': 4, 'bool': 5,
         'readbuf': 6, 'mutbuf': 7, 'u16': 10, 'i64': 11, 'isize': 12,
         'i32': 13, 'i8': 14, 'i16': 15}


def module(name, parameters, result, body, effects=''):
    signature = ','.join(f'a{i}:{typ}' for i, typ in enumerate(parameters))
    return (f'hia-asm.v1 {overlay.PROFILE} selfhost_elf\nexports({name})\n'
            f'fn {name}({signature}) -> ({result}) effects({effects}) entry(start)\n'
            f'block start({signature})\n' + body + 'end\n').encode()


def register_shapes(remaining=6):
    if remaining == 0:
        return [()]
    result = [('u64',) + tail for tail in register_shapes(remaining - 1)]
    if remaining >= 2:
        result += [('readbuf',) + tail for tail in register_shapes(remaining - 2)]
    return result


def weighted(name, types):
    body = ''
    for i, typ in enumerate(types):
        if typ in ('readbuf', 'mutbuf'):
            body += f'  n{i}:usize = buffer.len(a{i})\n'
            value = f'n{i}'
        else:
            value = f'a{i}'
        body += f'  v{i}:u64 = int.cast({value}) {{"mode":"wrap"}}\n'
        body += f'  w{i}:u64 = const() {{"value":{WEIGHTS[i]}}}\n'
        body += f'  t{i}:u64 = int.mul.wrap(v{i},w{i})\n'
        if i:
            body += f'  s{i}:u64 = int.add.wrap({"t0" if i == 1 else "s" + str(i-1)},t{i})\n'
    body += f'  ret({"t0" if len(types) == 1 else "s" + str(len(types)-1)})\n'
    return module(name, types, 'u64', body)


def scalar_value(raw, typ):
    if typ in ('u64', 'usize', 'i64', 'isize'):
        return raw & MASK
    if typ == 'bool':
        return raw & 1
    bits = int(typ[1:]); value = raw & ((1 << bits) - 1)
    if typ.startswith('i') and value & (1 << (bits - 1)):
        value -= 1 << bits
    return value & MASK


def root_buffer(seed):
    raw = bytes((seed + i * 37 + i // 7) & 255 for i in range(192))
    memory = C.create_string_buffer(raw, len(raw))
    return memory, C.addressof(memory) + 64, raw


def preserve_old(output, compiler, producer, original_kernel):
    fixtures = json.loads((ROOT / 'tests/kernel_segments_reference.json').read_bytes())
    assert len(fixtures['fixtures']) == 35
    records = []
    for row in fixtures['fixtures']:
        source = row['source'].encode(); assert sha(source) == row['source_sha256']
        old = compile_cli(original_kernel, source, output, 'old-' + row['label'])
        assert len(old) == row['original_object_bytes'] and sha(old) == row['original_object_sha256']
        changed = source.replace(segments.PREVIOUS_PROFILE.encode(), segments.PROFILE.encode(), 1)
        new = compile_cli(compiler, changed, output, 'preserved-' + row['label']); assert new == old
        records.append(dict(name=row['label'], bytes=len(new), sha256=sha(new)))
    for segment in ('fs', 'gs'):
        source = segments.program(segment)
        old = compile_cli(producer, source, output, 'selector-prior-' + segment)
        new = compile_cli(compiler, source, output, 'selector-new-' + segment); assert new == old
        records.append(dict(name=segment + '-selector', bytes=len(new), sha256=sha(new)))
    core = []
    for name, expected in (('provider', 0), ('independent', 0), ('default-u64', 2),
                           ('view-export', 2), ('undefined-call', 2)):
        old = compile_cli(producer, SOURCES[name], output, 'core-prior-' + name, expected)
        new = compile_cli(compiler, SOURCES[name], output, 'core-new-' + name, expected); assert new == old
        core.append(dict(name=name, returncode=expected, bytes=len(new), sha256=sha(new)))
    return dict(original_operation_objects=35, original_selector_objects=2,
                original_complete_objects=records, core_outputs_and_refusals=core,
                privileged_subject_executions=0, selector_subject_executions=0)


def qualify_subject(output, compiler, linker, decoder, label, source, exports):
    raw = compile_cli(compiler, source, output, label + '-1')
    assert raw == compile_cli(compiler, source, output, label + '-2')
    observed = contract.inspect_object(raw, exports=exports)
    obj, library = output / (label + '.o'), output / (label + '.so'); obj.write_bytes(raw)
    result = subprocess.run([str(linker), '-shared', '--no-undefined', '-Bsymbolic',
                             '-z', 'noexecstack', '-o', str(library), str(obj)],
                            capture_output=True, timeout=30)
    (output / (label + '-link.stdout')).write_bytes(result.stdout)
    (output / (label + '-link.stderr')).write_bytes(result.stderr)
    assert result.returncode == 0 and not result.stdout and not result.stderr
    linked = library.read_bytes(); binding = contract.linked_binding(raw, linked, exports=exports)
    parsed = elf(linked); section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    instructions = stack.decode(section['data'], section['address'], decoder)
    analyzer = stack.Analyzer(instructions,
        [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    policy = stack.load_policy(); stacks = {}
    for name in exports:
        measured = analyzer.function(symbols[name])
        required = (measured['bytes'] + 8) * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
        assert required <= 65536
        stacks[name] = dict(export_stack_bytes=measured['bytes'], caller_return_bytes=8,
                            required_stack_bytes=required, fixed_stack_bytes=65536,
                            critical_chain=measured['chain'])
    loaded = C.CDLL(str(library)); first = next(iter(exports)); function = getattr(loaded, first)
    offset = C.cast(function, C.c_void_p).value - parsed['symbols'][first]['value']
    address = offset + section['address']
    assert C.string_at(address, section['size']) == section['data']
    functions = {}
    for name, (params, result, effects, calls) in exports.items():
        fn = getattr(loaded, name)
        fn.argtypes = [C.c_uint64] * sum(2 if typ in (6, 7) else 1 for typ in params)
        fn.restype = C.c_uint64; functions[name] = fn
    def reread():
        assert library.read_bytes() == linked and obj.read_bytes() == raw
        assert C.string_at(address, section['size']) == section['data']
    return dict(label=label, source_sha256=sha(source), object=identity(obj),
                library=identity(library), structural_contract=observed,
                linked_binding=binding, stack=stacks), functions, reread, loaded


def normal_subjects(output, compiler, linker, decoder):
    subjects, observations, checks, libraries = [], [], [], []
    def subject(label, source, exports):
        row, functions, reread, loaded = qualify_subject(output, compiler, linker, decoder, label, source, exports)
        subjects.append(row); checks.append(reread); libraries.append(loaded)
        return functions
    probe = subject('probe', (ROOT / 'tests/fixtures/kernel_buffer_probe.hepta').read_bytes(),
                    {'native_kernel_buffer_probe': ([7], 1, 4, 0)})['native_kernel_buffer_probe']
    for seed in (0, 37, 165, 255):
        for length in LENGTHS:
            memory, address, before = root_buffer(seed)
            expected = bytearray(before)
            if length == 32:
                expected[64:96] = b'\x5a' * 32
            code = probe(address, length)
            assert code == (0 if length == 32 else MASK - 21)
            after = memory.raw; assert after == expected
            observations.append(dict(subject='probe', seed=seed, length=length, result=code,
                                     root_before=sha(before), root_after=sha(after)))
    mix = subject('mix', (ROOT / 'tests/fixtures/kernel_buffer_mix.hepta').read_bytes(),
                  {'native_kernel_buffer_mix': ([4, 6, 7, 10], 1, 14, 0)})['native_kernel_buffer_mix']
    for seed, a in enumerate((0, 1, MASK, 0x12345678abcdef12)):
        b = VALUES[-1 - seed]
        for source_length in LENGTHS:
            for destination_length in LENGTHS:
                source, source_address, source_before = root_buffer(seed * 31 + 7)
                destination, destination_address, before = root_buffer(seed * 17 + 143)
                expected = bytearray(before); valid = source_length == destination_length == 32
                if valid:
                    expected[64:96] = bytes(value ^ (a & 255) for value in source_before[64:96])
                code = mix(a, source_address, source_length, destination_address, destination_length, b)
                assert code == ((a & 255) | ((b & 65535) << 8) if valid else MASK - 21)
                assert source.raw == source_before and destination.raw == expected
                observations.append(dict(subject='mix', raw_a=a, raw_b=b,
                    source_length=source_length, destination_length=destination_length, result=code,
                    source_before=sha(source_before), source_after=sha(source.raw),
                    destination_before=sha(before), destination_after=sha(destination.raw)))
    shapes = register_shapes(); assert len(shapes) == 13
    for index, original in enumerate(shapes):
        types = tuple('mutbuf' if typ == 'readbuf' and (index + i) % 2 else typ
                      for i, typ in enumerate(original))
        name = f'native_buffer_lanes_{index}'
        fn = subject('lanes-' + str(index), weighted(name, types),
                     {name: ([TYPES[typ] for typ in types], 1, 0, 0)})[name]
        for iteration in range(len(VALUES)):
            argv, roots, values = [], [], []
            for i, typ in enumerate(types):
                if typ in ('readbuf', 'mutbuf'):
                    memory, address, before = root_buffer(19 * iteration + 53 * i)
                    length = LENGTHS[(iteration + 3 * i) % len(LENGTHS)]
                    roots.append((memory, before)); argv += [address, length]; values.append(length)
                else:
                    value = VALUES[(iteration + i * 5) % len(VALUES)]
                    argv.append(value); values.append(value)
            code = fn(*argv)
            expected = sum(value * WEIGHTS[i] for i, value in enumerate(values)) & MASK
            assert code == expected and all(memory.raw == before for memory, before in roots)
            observations.append(dict(subject='lanes-' + str(index), parameters=list(types),
                logical_values=values, result=code, complete_root_hashes=[sha(before) for _, before in roots]))
    for typ, type_code in TYPES.items():
        if typ in ('readbuf', 'mutbuf'):
            continue
        name = 'native_buffer_scalar_' + typ
        fn = subject('scalar-' + typ, module(name, [typ], typ, '  ret(a0)\n'),
                     {name: ([type_code], type_code, 0, 0)})[name]
        for raw in VALUES:
            code = fn(raw); assert code == scalar_value(raw, typ), (typ, raw, code)
            observations.append(dict(subject='scalar-' + typ, raw=raw, result=code))
    name = 'native_buffer_void'
    fn = subject('void', module(name, [], '', '  ret()\n'), {name: ([], 0, 0, 0)})[name]
    assert fn() == 0; observations.append(dict(subject='void', result=0))
    for reread in checks:
        reread()
    assert len(subjects) == 27 and len(observations) == 745
    write_json(output / 'normal-observations.json', observations)
    return dict(subjects=subjects, native_subject_calls=len(observations),
                complete_loaded_text_before_and_after=True,
                ordinary_complete_allocation_bytes=192, prefix_guard_bytes=64,
                payload_allocation_bytes=64, suffix_guard_bytes=64,
                logical_lengths=list(LENGTHS), observations=identity(output / 'normal-observations.json'),
                protected_memory_probes=0, memory_fault_probes=0, privileged_subject_executions=0,
                guest_executions=0, instruction_bytes_rewritten=False)


def refusal_sources():
    probe = (ROOT / 'tests/fixtures/kernel_buffer_probe.hepta').read_bytes()
    return {
        'seven-register-words': weighted('too_many_words', ['readbuf', 'u64', 'u64', 'u64', 'u64', 'u64']),
        'four-views': weighted('four_views', ['readbuf'] * 4),
        'borrowed-result': module('borrowed_result', ['readbuf'], 'readbuf', '  ret(a0)\n'),
        'flat-module': probe.replace(b' selfhost_elf\n', b' selfhost\n', 1),
        'no-exports': probe.replace(b'exports(native_kernel_buffer_probe)\n', b'', 1),
        'missing-write-effect': probe.replace(b'effects(write)', b'effects()', 1),
        'wrong-profile': probe.replace(overlay.PROFILE.encode(), b'hepta.hia.program.v8', 1),
    }


def run(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    isolated_checker = ROOT / 'tools/check_hia_kernel_buffer_stack.py'
    legacy_checker = ROOT / 'tools/check_disk_init_boot_stack.py'
    assert Path(stack.__file__).resolve() == isolated_checker
    assert sha(isolated_checker.read_bytes()) == '9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49'
    # Canonical REP decoding reviewed at fba02a1034d27ef17ffe0278192a88a1589c9903.
    assert sha(legacy_checker.read_bytes()) == '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
    upstream_root = args.upstream.resolve()
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'rev-parse', 'HEAD'], text=True).strip() == PIN
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'status', '--porcelain', '--untracked-files=normal']) == b''
    sys.path.insert(0, str(upstream_root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    experiment_path = ROOT / 'compatibility/hia-kernel-buffer-experiment.json'
    experiment = json.loads(experiment_path.read_bytes())
    source, shape = overlay.candidate_source(upstream)
    executable_source = source.replace(upstream.HEADER, upstream.HEADER.replace(b'selfhost\n', b'selfhost_exec\n'), 1)
    assert (ROOT / 'src/hia_kernel_buffer_compiler.hepta').read_bytes() == executable_source
    assert sha(source) == experiment['authoring_flat_source_sha256']
    assert sha(executable_source) == experiment['compiler_source_sha256']
    assert shape == experiment['candidate_shape'] and len(executable_source) <= 1048576
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['ops'] <= 11000
    producer, original_kernel = args.producer.resolve(), args.kernel_compiler.resolve()
    producer_id, kernel_id = identity(producer), identity(original_kernel)
    assert producer_id['sha256'] == json.loads((ROOT / 'compatibility/hia-kernel-segments-experiment.json').read_bytes())['compiler_sha256']
    assert kernel_id['sha256'] == json.loads((ROOT / 'compatibility/hia-kernel-toolchain-lock.json').read_bytes())['compiler_sha256']
    tools = {name: Path(shutil.which(name) or '').resolve() for name in ('ld', 'objdump')}
    assert all(path.is_file() for path in tools.values())
    tool_ids = {name: identity(path) for name, path in tools.items()}
    explicit = {Path(__file__).resolve(), experiment_path, ROOT / 'src/hia_kernel_buffer_compiler.hepta',
        ROOT / 'compatibility/hia-kernel-buffer-profile.json', ROOT / 'compatibility/hia-kernel-segments-experiment.json',
        ROOT / 'compatibility/hia-kernel-toolchain-lock.json', ROOT / 'tests/kernel_segments_reference.json',
        ROOT / 'tests/fixtures/kernel_buffer_probe.hepta', ROOT / 'tests/fixtures/kernel_buffer_mix.hepta',
        ROOT / 'tests/test_stack_signed_normalization.py',
        ROOT / 'docs/native-hia-kernel-buffer-qualified.md', ROOT / '.github/workflows/native-hia-kernel-buffer.yml',
        ROOT / 'docs/native-hia-kernel-buffer-stack-isolation.md', legacy_checker,
        *stack.source_paths()}
    for module_object in tuple(sys.modules.values()):
        filename = getattr(module_object, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.suffix == '.py' and (path.is_relative_to(ROOT) or path.is_relative_to(upstream_root)):
                explicit.add(path)
    inputs = {}
    for path in sorted(explicit):
        if path.is_relative_to(upstream_root):
            base, prefix = upstream_root, 'upstream'
        else:
            assert path.is_relative_to(ROOT)
            base, prefix = ROOT, 'project'
        key = prefix + '/' + str(path.relative_to(base)); raw = path.read_bytes()
        target = output / 'inputs' / key; target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
        inputs[key] = dict(original_path=str(path), bytes=len(raw), sha256=sha(raw))
    (output / 'candidate-core.hepta').write_bytes(source)
    (output / 'compiler-input.hepta').write_bytes(executable_source)
    stages, compiler = [], producer
    for generation in range(4):
        blob = compile_cli(compiler, executable_source, output, 'compiler-generation-' + str(generation))
        target = output / ('compiler-' + str(generation)); target.write_bytes(blob); target.chmod(0o755)
        stages.append(dict(producer=identity(compiler), output=identity(target), empty_PATH=True))
        assert sha(blob) == experiment['compiler_sha256'] == stages[0]['output']['sha256']
        assert len(blob) == experiment['compiler_bytes']; compiler = target
    preserved = preserve_old(output, compiler, producer, original_kernel)
    subjects = normal_subjects(output, compiler, tools['ld'], tools['objdump'])
    refusals = []
    for label, malformed in refusal_sources().items():
        compile_cli(compiler, malformed, output, 'refusal-' + label, expected=2); refusals.append(label)
    for key, meta in inputs.items():
        for path in (Path(meta['original_path']), output / 'inputs' / key):
            raw = path.read_bytes(); assert len(raw) == meta['bytes'] and sha(raw) == meta['sha256']
    assert identity(producer) == producer_id and identity(original_kernel) == kernel_id
    assert tool_ids == {name: identity(path) for name, path in tools.items()}
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'status', '--porcelain', '--untracked-files=normal']) == b''
    result = dict(schema='heptakernel.kernel-buffer-qualification.v1', status='PASS', profile=overlay.PROFILE,
        compiler=identity(compiler), stages=stages, candidate_shape=shape, upstream_commit=PIN,
        isolated_stack_checker=identity(isolated_checker), legacy_stack_checker=identity(legacy_checker),
        legacy_stack_checker_byte_identical_to_released=False,
        legacy_stack_checker_reviewed_commit="fba02a1034d27ef17ffe0278192a88a1589c9903",
        all_four_native_compilers_byte_identical=True, source_inputs=inputs, complete_source_input_readback=True,
        preserved=preserved, normal_subjects=subjects, compiler_refusals=refusals, tools=tool_ids,
        instruction_capacity=11000, workspace_bytes=2097152, function_capacity=192, block_capacity=2048,
        relocation_capacity=16000, source_output_limit_bytes=1048576, new_external_seed=False,
        python_machine_code_generation=False, production_locks_changed=False, native_prelink_gate=False,
        mixed_profile_composition_qualified=False, physical_ownership_proved=False, task_identity_proved=False,
        tls_hardware_snapshot_qualified=False, tls_hardware_commit_qualified=False,
        runtime_qualified=False, full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    artifacts = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*')) if path.is_file()}
    write_json(output / 'artifacts.json', artifacts)
    for name, meta in artifacts.items():
        assert identity(output / name) == meta
    result['artifacts'] = identity(output / 'artifacts.json'); result['artifact_files_reread'] = len(artifacts)
    write_json(output / 'report.json', result)
    print(json.dumps(dict(status=result['status'], compiler=result['compiler'], candidate_shape=shape,
        source_inputs=len(inputs), artifact_files_reread=len(artifacts), ordinary_calls=subjects['native_subject_calls'],
        original_objects=37, refusals=len(refusals), runtime_qualified=False, full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('upstream', 'producer', 'kernel-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
