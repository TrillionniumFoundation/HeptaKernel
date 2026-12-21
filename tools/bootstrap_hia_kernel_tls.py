#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify an isolated TLS producer using only ordinary allocated host subjects.

Privileged clear objects are compiled, decoded and bound, never host-loaded.
No released source, capacity, lock, checker or profile is modified.
"""
from __future__ import annotations
import argparse
import ast
import ctypes as C
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Kernel-TLS qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import hia_kernel_tls_overlay as overlay
import hia_kernel_segments_overlay as segments
import kernel_tls_contract as contract
import check_hia_kernel_tls_stack as stack
from bootstrap_hia_kernel_segments import identity, sha, write_json
import bootstrap_hia_kernel_buffer as prior_buffer
import kernel_buffer_contract as prior_contract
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




SCHEMA = 'heptakernel.kernel-tls-qualification.v1'
PROFILE_PATH = ROOT / 'compatibility/hia-kernel-tls-profile.json'
TYPED_CHECKER_SHA = '5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895'
PRIOR_CHECKER_SHA = '9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49'
# Canonical checker reviewed at fba02a1034d27ef17ffe0278192a88a1589c9903:
# exact REP byte/rendering binding; independent archived typed pins are unchanged.
LEGACY_CHECKER_SHA = '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
LOWERINGS = {'fs': bytes.fromhex('31c08ee0'),
             'gs': bytes.fromhex('31c00f01f88ee80faef00f01f8')}
SCOPE = dict(
    new_external_seed=False, python_machine_code_generation=False,
    production_locks_changed=False, capacities_changed=False,
    native_prelink_gate=False, mixed_profile_composition_qualified=False,
    privileged_subject_executions=0, selector_clear_subject_executions=0,
    guest_executions=0, memory_fault_probes=0, protected_memory_probes=0,
    instruction_bytes_rewritten=False, physical_ownership_proved=False,
    asynchronous_or_task_authority_proved=False, task_identity_proved=False,
    tls_hardware_commit_qualified=False, runtime_qualified=False,
    default_syscall_158_connected=False, full_hia_rewrite_complete=False,
    full_linux_acceptance='HOLD')


def compile_cli(exe, source, output, label, expected=0):
    before = identity(exe)
    input_path = output / (label + '.input')
    stdout_path, stderr_path = output / (label + '.stdout'), output / (label + '.stderr')
    input_path.write_bytes(source)
    result = subprocess.run([str(exe)], input=source, capture_output=True,
                            env={'PATH': '', 'LC_ALL': 'C'}, timeout=120)
    stdout_path.write_bytes(result.stdout); stderr_path.write_bytes(result.stderr)
    row = dict(argv=[str(exe)], compiler=before, env={'PATH': '', 'LC_ALL': 'C'},
               returncode=result.returncode, expected_returncode=expected,
               input=identity(input_path), stdout=identity(stdout_path), stderr=identity(stderr_path))
    write_json(output / (label + '.command.json'), row)
    assert result.returncode == expected and not result.stderr, (label, row)
    assert identity(exe) == before
    if expected:
        assert not result.stdout
    return result.stdout


def baseline_cli(exe, source, output, label):
    """Observe the qualified predecessor, without inventing accepted behavior."""
    before = identity(exe)
    input_path = output / (label + '.input')
    stdout_path, stderr_path = output / (label + '.stdout'), output / (label + '.stderr')
    input_path.write_bytes(source)
    result = subprocess.run([str(exe)], input=source, capture_output=True,
                            env={'PATH': '', 'LC_ALL': 'C'}, timeout=120)
    stdout_path.write_bytes(result.stdout); stderr_path.write_bytes(result.stderr)
    row = dict(argv=[str(exe)], compiler=before, env={'PATH': '', 'LC_ALL': 'C'},
        returncode=result.returncode, accepted_returncodes=[0, 2],
        role='qualified-predecessor-header-observation',
        input=identity(input_path), stdout=identity(stdout_path), stderr=identity(stderr_path))
    write_json(output / (label + '.command.json'), row)
    assert result.returncode in (0, 2) and not result.stderr, (label, row)
    assert identity(exe) == before
    if result.returncode == 0:
        assert result.stdout.startswith(b'\x7fELF')
    else:
        assert result.stdout == b''
    return result.returncode, result.stdout


def header_comparison(label, original, code, prior, changed):
    assert changed == prior
    return dict(name=label,
        original_kernel=dict(returncode=0, bytes=len(original), sha256=sha(original)),
        prior_buffer=dict(returncode=code, bytes=len(prior), sha256=sha(prior)),
        new_tls=dict(returncode=code, bytes=len(changed), sha256=sha(changed)),
        complete_output_matches_qualified_predecessor=True,
        differs_from_original_kernel=(code != 0 or prior != original))


def tls_source(raw):
    old = ('hia-asm.v1 ' + prior_buffer.overlay.PROFILE + ' ').encode()
    new = ('hia-asm.v1 ' + overlay.PROFILE + ' ').encode()
    assert raw.startswith(old) and raw.count(old) == 1
    return raw.replace(old, new, 1)


def source_paths(upstream_root):
    """Deterministic AST import closure; no discovery from caller's sys.modules."""
    upstream_root = Path(upstream_root).resolve()
    explicit = {
        Path(__file__).resolve(), PROFILE_PATH,
        ROOT / 'compatibility/hia-kernel-buffer-experiment.json',
        ROOT / 'compatibility/hia-kernel-buffer-profile.json',
        ROOT / 'compatibility/hia-kernel-segments-experiment.json',
        ROOT / 'compatibility/hia-kernel-toolchain-lock.json',
        ROOT / 'src/hia_kernel_buffer_compiler.hepta',
        ROOT / 'tests/kernel_segments_reference.json',
        ROOT / 'tests/fixtures/kernel_buffer_probe.hepta',
        ROOT / 'tests/fixtures/kernel_buffer_mix.hepta',
        ROOT / 'tools/check_disk_init_boot_stack.py',
        ROOT / 'tools/check_hia_kernel_buffer_stack.py',
        *stack.source_paths(),
        *(upstream_root / p for p in overlay.PINNED_UPSTREAM_BLOBS),
        *(ROOT / p for p in overlay.PINNED_PROJECT_BLOBS),
        *(ROOT / 'compatibility').rglob('*toolchain-lock.json'),
    }
    pending = list(explicit); result = set()
    def resolve(name, owner):
        parts = name.split('.')
        if not name or name == 'tools':
            return None
        if parts[0] == 'tools':
            bases_and_parts = [(upstream_root, parts)]
        else:
            bases = ([upstream_root, upstream_root / 'tools', ROOT / 'tools', ROOT / 'tests', ROOT]
                     if owner.is_relative_to(upstream_root)
                     else [ROOT / 'tools', ROOT / 'tests', ROOT, upstream_root, upstream_root / 'tools'])
            bases_and_parts = [(base, parts) for base in bases]
        candidates = [candidate for base, suffix in bases_and_parts
                      for candidate in (base.joinpath(*suffix).with_suffix('.py'),
                                        base.joinpath(*suffix) / '__init__.py')]
        return next((p.resolve() for p in candidates if p.is_file()), None)
    while pending:
        path = pending.pop().resolve()
        assert path.is_file() and (path.is_relative_to(ROOT) or path.is_relative_to(upstream_root)), path
        if path in result:
            continue
        result.add(path)
        if path.suffix != '.py':
            continue
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = path.parent
                    for _ in range(node.level - 1):
                        base = base.parent
                    parent = (node.module or '').split('.') if node.module else []
                    suffixes = [parent, *(parent + [alias.name] for alias in node.names)]
                    for suffix in suffixes:
                        for target in (base.joinpath(*suffix).with_suffix('.py'),
                                       base.joinpath(*suffix) / '__init__.py'):
                            if target.is_file():
                                pending.append(target)
                    continue
                parent = node.module or ''
                names = [parent, *(parent + '.' + alias.name for alias in node.names)]
            for name in names:
                target = resolve(name, path)
                if target is not None:
                    pending.append(target)
    return result


def source_key(path, upstream_root):
    path, upstream_root = Path(path).resolve(), Path(upstream_root).resolve()
    if path.is_relative_to(upstream_root):
        return 'upstream/' + str(path.relative_to(upstream_root))
    assert path.is_relative_to(ROOT)
    return 'project/' + str(path.relative_to(ROOT))


def checked_bytes(row):
    assert identity(row['path']) == row
    return Path(row['path']).read_bytes()


def check_checkers():
    assert Path(stack.__file__).resolve() == ROOT / 'tools/check_hia_kernel_tls_stack.py'
    expected = {
        'tools/check_hia_kernel_tls_stack.py': TYPED_CHECKER_SHA,
        'tools/check_hia_kernel_buffer_stack.py': PRIOR_CHECKER_SHA,
        'tools/check_disk_init_boot_stack.py': LEGACY_CHECKER_SHA,
    }
    for relative, wanted in expected.items():
        assert sha((ROOT / relative).read_bytes()) == wanted, relative
    policy = stack.load_policy()
    assert policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
    return {p: identity(ROOT / p) for p in expected}

def preserve_old(output, compiler, producer, original_kernel):
    fixtures = json.loads((ROOT / 'tests/kernel_segments_reference.json').read_bytes())
    assert len(fixtures['fixtures']) == 35
    records, kernel_header_rows = [], []
    for row in fixtures['fixtures']:
        source = row['source'].encode(); assert sha(source) == row['source_sha256']
        old = compile_cli(original_kernel, source, output, 'old-' + row['label'])
        assert len(old) == row['original_object_bytes'] and sha(old) == row['original_object_sha256']
        changed = source.replace(segments.PREVIOUS_PROFILE.encode(), segments.PROFILE.encode(), 1)
        new = compile_cli(compiler, changed, output, 'preserved-' + row['label']); assert new == old
        baseline_code, baseline_output = baseline_cli(producer, source, output,
            'prior-original-profile-' + row['label'])
        original_profile = compile_cli(compiler, source, output,
            'preserved-original-profile-' + row['label'], expected=baseline_code)
        kernel_header_rows.append(header_comparison(row['label'], old, baseline_code,
                                                   baseline_output, original_profile))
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
                prior_kernel_header_comparisons=kernel_header_rows,
                privileged_subject_executions=0, selector_subject_executions=0)



def qualify_subject(output, compiler, linker, decoder, label, source, exports, *, ordinary=True):
    raw = compile_cli(compiler, source, output, label + '-1')
    assert raw == compile_cli(compiler, source, output, label + '-2')
    observed = contract.inspect_object(raw, exports=exports)
    obj, library = output / (label + '.o'), output / (label + '.so'); obj.write_bytes(raw)
    result = subprocess.run([str(linker), '-shared', '--no-undefined', '-Bsymbolic',
                             '-z', 'noexecstack', '-o', str(library), str(obj)],
                            capture_output=True, timeout=30)
    (output / (label + '-link.stdout')).write_bytes(result.stdout)
    (output / (label + '-link.stderr')).write_bytes(result.stderr)
    write_json(output / (label + '-link.command.json'), dict(
        argv=[str(linker), '-shared', '--no-undefined', '-Bsymbolic',
              '-z', 'noexecstack', '-o', str(library), str(obj)], returncode=result.returncode))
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
        assert policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
        assert measured['return_sites'] > 0 and not analyzer.handoff_sites
        assert required <= 65536
        stacks[name] = dict(export_stack_bytes=measured['bytes'], caller_return_bytes=8,
                            required_stack_bytes=required, fixed_stack_bytes=65536,
                            critical_chain=measured['chain'])
    base_row = dict(label=label, source_sha256=sha(source), source_bytes=len(source),
                    object=identity(obj), library=identity(library),
                    structural_contract=observed, linked_binding=binding, stack=stacks)
    if not ordinary:
        return base_row, None, None, None
    require_ordinary(instructions)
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
    return base_row, functions, reread, loaded



def normal_subjects(output, compiler, linker, decoder):
    subjects, observations, checks, libraries = [], [], [], []
    def subject(label, source, exports):
        row, functions, reread, loaded = qualify_subject(output, compiler, linker, decoder, label, source, exports)
        subjects.append(row); checks.append(reread); libraries.append(loaded)
        return functions
    probe = subject('probe', tls_source((ROOT / 'tests/fixtures/kernel_buffer_probe.hepta').read_bytes()),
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
    mix = subject('mix', tls_source((ROOT / 'tests/fixtures/kernel_buffer_mix.hepta').read_bytes()),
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




def ordinary_inventory():
    """Original profile sources, also used byte-for-byte after a header change."""
    rows = [
        ('probe', (ROOT / 'tests/fixtures/kernel_buffer_probe.hepta').read_bytes(),
         {'native_kernel_buffer_probe': ([7], 1, 4, 0)}),
        ('mix', (ROOT / 'tests/fixtures/kernel_buffer_mix.hepta').read_bytes(),
         {'native_kernel_buffer_mix': ([4, 6, 7, 10], 1, 14, 0)}),
    ]
    for index, original in enumerate(register_shapes()):
        types = tuple('mutbuf' if typ == 'readbuf' and (index + i) % 2 else typ
                      for i, typ in enumerate(original))
        name = f'native_buffer_lanes_{index}'
        rows.append(('lanes-' + str(index), prior_buffer.weighted(name, types),
                     {name: ([TYPES[typ] for typ in types], 1, 0, 0)}))
    for typ, type_code in TYPES.items():
        if typ in ('readbuf', 'mutbuf'):
            continue
        name = 'native_buffer_scalar_' + typ
        rows.append(('scalar-' + typ,
            prior_buffer.module(name, [typ], typ, '  ret(a0)\n'),
            {name: ([type_code], type_code, 0, 0)}))
    name = 'native_buffer_void'
    rows.append(('void', prior_buffer.module(name, [], '', '  ret()\n'),
                 {name: ([], 0, 0, 0)}))
    assert len(rows) == 27
    return rows


def preserve_buffer_objects(output, compiler, producer):
    rows = []
    for label, source, exports in ordinary_inventory():
        old = compile_cli(producer, source, output, 'buffer-prior-' + label)
        new = compile_cli(compiler, source, output, 'buffer-preserved-' + label)
        assert new == old
        observed = prior_contract.inspect_object(new, exports=exports)
        rows.append(dict(label=label, source_sha256=sha(source),
                         bytes=len(new), sha256=sha(new), structural_contract=observed))
    refusals = []
    for label, source in prior_buffer.refusal_sources().items():
        compile_cli(compiler, source, output, 'buffer-prior-refusal-' + label, expected=2)
        refusals.append(label)
    return dict(original_complete_objects=rows, object_count=len(rows),
                preserved_profile_refusals=refusals, subject_executions=0)


def zero_source(segment, *, profile=None, effects=None, operand=False, result=False):
    name = 'native_tls_zero_' + segment
    operation = overlay.WORDS[0 if segment == 'fs' else 1]
    wanted_effects = 'privilege,trap' if segment == 'fs' else 'privilege,atomic,trap'
    body = ('  zero:u64 = const() {"value":0}\n' if operand else '')
    body += ('  value:u64' if result else '  _') + ' = ' + operation + '(' + ('zero' if operand else '') + ')\n'
    body += '  ret()\n'
    source = module(name, [], '', body, wanted_effects if effects is None else effects)
    return source.replace(overlay.PROFILE.encode(), (profile or overlay.PROFILE).encode(), 1)


def lowering_sites(instructions, lower, upper, *, fs_count, gs_count):
    """Decode-bound exact sequences, not a raw byte substring acceptance."""
    selected = [i for address, i in sorted(instructions.items()) if lower <= address < upper]
    assert selected and all(i.following <= upper for i in selected)
    by_address = {i.address: i for i in selected}
    result = {}
    for segment, wanted in LOWERINGS.items():
        windows = []
        for instruction in selected:
            if instruction.raw != bytes.fromhex('31c0'):
                continue
            cursor, parts, raw = instruction.address, [], b''
            while len(raw) < len(wanted):
                item = by_address.get(cursor)
                if item is None:
                    break
                parts.append(item); raw += item.raw; cursor = item.following
            if raw != wanted:
                continue
            assert all(i.operation not in ('call', 'jmp', 'push', 'pop', 'ret')
                       and '[' not in i.operands and ']' not in i.operands for i in parts)
            windows.append(dict(address=instruction.address, bytes=raw.hex(),
                instructions=[dict(address=i.address, bytes=i.raw.hex(),
                                   operation=i.operation, operands=i.operands) for i in parts]))
        assert len(windows) == (fs_count if segment == 'fs' else gs_count), segment
        result[segment] = windows
    writes = [i for i in selected if i.operation == 'mov'
              and i.operands.replace(' ', '').split(',', 1)[0] in ('fs', 'gs')]
    assert len(writes) == fs_count + gs_count
    assert sum(i.raw == bytes.fromhex('8ee0') for i in writes) == fs_count
    assert sum(i.raw == bytes.fromhex('8ee8') for i in writes) == gs_count
    assert sum(i.operation == 'swapgs' for i in selected) == 2 * gs_count
    assert all(i.raw == bytes.fromhex('0f01f8') for i in selected if i.operation == 'swapgs')
    return dict(exact_sequences=result, fs_operations=fs_count, gs_operations=gs_count,
                swapgs_instructions=2 * gs_count, zero_synchronous_stack_bytes=True,
                no_memory_call_stack_or_branch_inside_gs_window=True,
                asynchronous_exclusion_proved=False, execution_counts=False)


def qualify_lowerings(output, compiler, linker, decoder):
    rows = []
    for segment, effect in (('fs', 24), ('gs', 56)):
        source = zero_source(segment); name = 'native_tls_zero_' + segment
        row, functions, reread, loaded = qualify_subject(
            output, compiler, linker, decoder, 'zero-' + segment, source,
            {name: ([], 0, effect, 0)}, ordinary=False)
        assert functions is reread is loaded is None
        linked = checked_bytes(row['library']); parsed = elf(linked)
        section = parsed['sections']['.text']
        instructions = stack.decode(section['data'], section['address'], decoder)
        row['lowering'] = lowering_sites(instructions, section['address'],
            section['address'] + section['size'], fs_count=int(segment == 'fs'), gs_count=int(segment == 'gs'))
        row['subject_loaded_in_host'] = False
        row['subject_executions'] = 0
        rows.append(row)
    return rows


def refusal_sources():
    refusals = {label: tls_source(source) if source.startswith(
        ('hia-asm.v1 ' + prior_buffer.overlay.PROFILE + ' ').encode()) else source
        for label, source in prior_buffer.refusal_sources().items()}
    for segment in ('fs', 'gs'):
        for label, profile in (
                ('core', 'hepta.hia.program.v8'),
                ('kernel', segments.PREVIOUS_PROFILE),
                ('segments', segments.PROFILE),
                ('buffer', prior_buffer.overlay.PROFILE)):
            refusals[segment + '-old-' + label] = zero_source(segment, profile=profile)
        refusals[segment + '-operand'] = zero_source(segment, operand=True)
        refusals[segment + '-result'] = zero_source(segment, result=True)
    refusals['fs-missing-trap'] = zero_source('fs', effects='privilege')
    refusals['gs-missing-atomic'] = zero_source('gs', effects='privilege,trap')
    refusals['gs-missing-trap'] = zero_source('gs', effects='privilege,atomic')
    refusals['gs-missing-privilege'] = zero_source('gs', effects='atomic,trap')
    return refusals


def replay_normal(observations):
    expected_rows = []
    def data(seed):
        return bytes((seed + i * 37 + i // 7) & 255 for i in range(192))
    for seed in (0, 37, 165, 255):
        for length in LENGTHS:
            before = data(seed); after = bytearray(before)
            if length == 32:
                after[64:96] = b'\x5a' * 32
            expected_rows.append(dict(subject='probe', seed=seed, length=length,
                result=0 if length == 32 else MASK - 21,
                root_before=sha(before), root_after=sha(after)))
    for seed, a in enumerate((0, 1, MASK, 0x12345678abcdef12)):
        b = VALUES[-1 - seed]
        for source_length in LENGTHS:
            for destination_length in LENGTHS:
                source = data(seed * 31 + 7); before = data(seed * 17 + 143)
                after = bytearray(before); valid = source_length == destination_length == 32
                if valid:
                    after[64:96] = bytes(value ^ (a & 255) for value in source[64:96])
                expected_rows.append(dict(subject='mix', raw_a=a, raw_b=b,
                    source_length=source_length, destination_length=destination_length,
                    result=((a & 255) | ((b & 65535) << 8)) if valid else MASK - 21,
                    source_before=sha(source), source_after=sha(source),
                    destination_before=sha(before), destination_after=sha(after)))
    for index, original in enumerate(register_shapes()):
        types = tuple('mutbuf' if typ == 'readbuf' and (index + i) % 2 else typ
                      for i, typ in enumerate(original))
        for iteration in range(len(VALUES)):
            roots, values = [], []
            for i, typ in enumerate(types):
                if typ in ('readbuf', 'mutbuf'):
                    roots.append(sha(data(19 * iteration + 53 * i)))
                    values.append(LENGTHS[(iteration + 3 * i) % len(LENGTHS)])
                else:
                    values.append(VALUES[(iteration + i * 5) % len(VALUES)])
            expected_rows.append(dict(subject='lanes-' + str(index), parameters=list(types),
                logical_values=values, result=sum(v * WEIGHTS[i] for i, v in enumerate(values)) & MASK,
                complete_root_hashes=roots))
    for typ in TYPES:
        if typ in ('readbuf', 'mutbuf'):
            continue
        for raw in VALUES:
            expected_rows.append(dict(subject='scalar-' + typ, raw=raw, result=scalar_value(raw, typ)))
    expected_rows.append(dict(subject='void', result=0))
    assert observations == expected_rows and len(observations) == 745
    return len(observations)


def require_ordinary(instructions):
    allowed = {'mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'lea', 'add', 'sub',
        'and', 'or', 'xor', 'imul', 'shl', 'shr', 'inc', 'cmp', 'test',
        'sete', 'setne', 'setb', 'setbe', 'seta', 'setae', 'cmovne', 'nop',
        'push', 'pop', 'call', 'ret', 'jmp', 'je', 'jne', 'jb', 'jbe', 'ja',
        'jae', 'jl', 'jle', 'jg', 'jge', 'js', 'jns', 'ud2'}
    for i in instructions.values():
        # These three exact encodings occur in the qualified ordinary predecessor
        # objects. Analyzer has already checked the complete canonical frames.
        if i.operation == 'cld':
            assert i.raw == bytes.fromhex('fc') and i.operands == ''
            continue
        if i.operation == 'leave':
            assert i.raw == bytes.fromhex('c9') and i.operands == ''
            continue
        if i.operation == 'rep':
            assert i.raw == bytes.fromhex('f3aa')
            assert i.operands == 'stos BYTE PTR es:[rdi],al'
            continue
        assert i.operation in allowed, (i.address, i.operation, i.operands)
        tokens = i.operands.lower().replace(',', ' ').replace('[', ' ').replace(']', ' ').replace(':', ' ').split()
        assert not any(t in ('cs', 'ds', 'es', 'fs', 'gs', 'ss') or
                       (t.startswith(('cr', 'dr')) and t[2:].isdigit()) for t in tokens)


def rebind_subject(row, source, exports, decoder, *, ordinary):
    raw = checked_bytes(row['object']); linked = checked_bytes(row['library'])
    assert row['source_sha256'] == sha(source) and row['source_bytes'] == len(source)
    assert row['structural_contract'] == contract.inspect_object(raw, exports=exports)
    assert row['linked_binding'] == contract.linked_binding(raw, linked, exports=exports)
    parsed = elf(linked); section = parsed['sections']['.text']
    symbols = {name: value['value'] for name, value in parsed['symbols'].items()}
    instructions = stack.decode(section['data'], section['address'], decoder)
    analyzer = stack.Analyzer(instructions,
        [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    measured_rows = {}
    for name in exports:
        measured = analyzer.function(symbols[name])
        required = (measured['bytes'] + 8) * 3 + 4096
        assert measured['return_sites'] > 0 and not analyzer.handoff_sites and required <= 65536
        measured_rows[name] = dict(export_stack_bytes=measured['bytes'], caller_return_bytes=8,
            required_stack_bytes=required, fixed_stack_bytes=65536, critical_chain=measured['chain'])
    assert row['stack'] == measured_rows
    if ordinary:
        require_ordinary(instructions)
    return instructions, section


def verify_command(output, label, compiler, source, expected, stdout=None):
    record = json.loads((output / (label + '.command.json')).read_bytes())
    assert record['argv'] == [compiler['path']] and record['compiler'] == compiler
    assert record['env'] == {'PATH': '', 'LC_ALL': 'C'}
    assert record['returncode'] == record['expected_returncode'] == expected
    assert checked_bytes(record['input']) == source
    actual = checked_bytes(record['stdout'])
    assert checked_bytes(record['stderr']) == b''
    assert stdout is None or actual == stdout
    assert expected == 0 or actual == b''
    return actual


def verify_baseline(output, label, compiler, source):
    record = json.loads((output / (label + '.command.json')).read_bytes())
    assert record['argv'] == [compiler['path']] and record['compiler'] == compiler
    assert record['env'] == {'PATH': '', 'LC_ALL': 'C'}
    assert record['accepted_returncodes'] == [0, 2]
    assert record['role'] == 'qualified-predecessor-header-observation'
    code = record['returncode']; assert code in (0, 2)
    assert checked_bytes(record['input']) == source
    actual = checked_bytes(record['stdout'])
    assert checked_bytes(record['stderr']) == b''
    if code == 0:
        assert actual.startswith(b'\x7fELF')
    else:
        assert actual == b''
    return code, actual


def verify(report_path):
    """Reread and recompute static/ordinary evidence; no subject is called."""
    report_path = Path(report_path).resolve(); report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes); output = report_path.parent
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert report['profile'] == overlay.PROFILE and report['upstream_commit'] == PIN
    assert report['complete_source_input_readback'] is True
    assert report['old_producer_new_header_refusals'] == ['fs', 'gs']
    assert report['checkers'] == check_checkers()
    for name, expected in SCOPE.items():
        assert type(report[name]) is type(expected) and report[name] == expected, name
    assert report['capacities'] == dict(workspace_bytes=2097152, functions=192, blocks=2048,
        instructions=11000, relocations=16000, exports=128, source_output_bytes=1048576)
    upstream_root = Path(report['upstream_root']).resolve()
    paths = source_paths(upstream_root)
    assert set(report['source_inputs']) == {source_key(p, upstream_root) for p in paths}
    for key, row in report['source_inputs'].items():
        path = (upstream_root if key.startswith('upstream/') else ROOT) / key.split('/', 1)[1]
        assert identity(path) == row['original']
        assert checked_bytes(row['original']) == checked_bytes(row['saved'])
        assert Path(row['saved']['path']).resolve() == output / 'inputs' / key
    assert {str(p.relative_to(ROOT)): identity(p) for p in (ROOT / 'compatibility').rglob('*toolchain-lock.json')} == report['preserved_locks']
    experiment = json.loads((ROOT / 'compatibility/hia-kernel-buffer-experiment.json').read_bytes())
    seed = report['producer']; kernel = report['original_kernel']
    assert seed['sha256'] == experiment['compiler_sha256'] and seed['bytes'] == experiment['compiler_bytes']
    assert sha((ROOT / experiment['compiler_source']).read_bytes()) == experiment['compiler_source_sha256']
    assert kernel['sha256'] == json.loads((ROOT / 'compatibility/hia-kernel-toolchain-lock.json').read_bytes())['compiler_sha256']
    checked_bytes(seed); checked_bytes(kernel)
    flat = checked_bytes(report['flat_source']); executable = checked_bytes(report['compiler_source'])
    header = b'hia-asm.v1 hepta.hia.program.v8 selfhost\n'
    assert flat.startswith(header)
    assert executable == flat.replace(header, header.replace(b'selfhost\n', b'selfhost_exec\n'), 1)
    shape = report['candidate_shape']
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['ops'] <= 11000
    assert len(flat) <= 1048576 and len(executable) <= 1048576
    stages = report['stages']; assert len(stages) == 4
    compiler_bytes, previous = None, seed
    for index, row in enumerate(stages):
        assert row['producer'] == previous and row['empty_PATH'] is True
        raw = checked_bytes(row['output'])
        assert Path(row['output']['path']).resolve() == output / ('compiler-' + str(index))
        assert raw[:7] == b'\x7fELF\x02\x01\x01'
        assert compiler_bytes is None or raw == compiler_bytes
        verify_command(output, 'compiler-generation-' + str(index), previous, executable, 0, raw)
        compiler_bytes, previous = raw, row['output']
    assert report['compiler'] == previous and report['all_four_native_compilers_byte_identical'] is True
    compiler = report['compiler']
    fixtures = json.loads((ROOT / 'tests/kernel_segments_reference.json').read_bytes())
    assert len(fixtures['fixtures']) == 35
    preserved_rows, kernel_header_rows = [], []
    for row in fixtures['fixtures']:
        source = row['source'].encode(); assert sha(source) == row['source_sha256']
        old = verify_command(output, 'old-' + row['label'], kernel, source, 0)
        assert len(old) == row['original_object_bytes'] and sha(old) == row['original_object_sha256']
        changed = source.replace(segments.PREVIOUS_PROFILE.encode(), segments.PROFILE.encode(), 1)
        verify_command(output, 'preserved-' + row['label'], compiler, changed, 0, old)
        baseline_code, baseline_output = verify_baseline(output,
            'prior-original-profile-' + row['label'], seed, source)
        original_profile = verify_command(output, 'preserved-original-profile-' + row['label'],
            compiler, source, baseline_code, baseline_output)
        kernel_header_rows.append(header_comparison(row['label'], old, baseline_code,
                                                   baseline_output, original_profile))
        preserved_rows.append(dict(name=row['label'], bytes=len(old), sha256=sha(old)))
    for segment in ('fs', 'gs'):
        source = segments.program(segment)
        old = verify_command(output, 'selector-prior-' + segment, seed, source, 0)
        verify_command(output, 'selector-new-' + segment, compiler, source, 0, old)
        preserved_rows.append(dict(name=segment + '-selector', bytes=len(old), sha256=sha(old)))
    assert report['preserved']['original_complete_objects'] == preserved_rows
    assert report['preserved']['prior_kernel_header_comparisons'] == kernel_header_rows
    assert len(kernel_header_rows) == 35
    assert report['preserved']['original_operation_objects'] == 35
    assert report['preserved']['original_selector_objects'] == 2
    assert report['preserved']['privileged_subject_executions'] == 0
    assert report['preserved']['selector_subject_executions'] == 0
    core_rows = []
    for name, expected in (('provider', 0), ('independent', 0), ('default-u64', 2),
                           ('view-export', 2), ('undefined-call', 2)):
        raw = verify_command(output, 'core-prior-' + name, seed, SOURCES[name], expected)
        verify_command(output, 'core-new-' + name, compiler, SOURCES[name], expected, raw)
        core_rows.append(dict(name=name, returncode=expected, bytes=len(raw), sha256=sha(raw)))
    assert report['preserved']['core_outputs_and_refusals'] == core_rows
    ordinary = ordinary_inventory(); prior_rows = []
    subject_rows = report['normal_subjects']['subjects']
    assert len(subject_rows) == len(ordinary) == 27
    decoder = report['tools']['objdump']['path']
    assert set(report['tools']) == {'ld', 'objdump'}
    for name, tool in report['tools'].items():
        assert name in ('ld', 'objdump'); checked_bytes(tool)
    for (label, old_source, exports), subject in zip(ordinary, subject_rows, strict=True):
        old = verify_command(output, 'buffer-prior-' + label, seed, old_source, 0)
        verify_command(output, 'buffer-preserved-' + label, compiler, old_source, 0, old)
        prior_rows.append(dict(label=label, source_sha256=sha(old_source), bytes=len(old),
            sha256=sha(old), structural_contract=prior_contract.inspect_object(old, exports=exports)))
        source = tls_source(old_source)
        assert subject['label'] == label
        raw = checked_bytes(subject['object'])
        verify_command(output, label + '-1', compiler, source, 0, raw)
        verify_command(output, label + '-2', compiler, source, 0, raw)
        rebind_subject(subject, source, exports, decoder, ordinary=True)
    assert report['preserved_buffer']['original_complete_objects'] == prior_rows
    assert report['preserved_buffer']['object_count'] == 27
    assert report['preserved_buffer']['subject_executions'] == 0
    old_refusals = prior_buffer.refusal_sources()
    assert report['preserved_buffer']['preserved_profile_refusals'] == list(old_refusals)
    for label, source in old_refusals.items():
        verify_command(output, 'buffer-prior-refusal-' + label, compiler, source, 2)
    observations = json.loads(checked_bytes(report['normal_subjects']['observations']))
    assert replay_normal(observations) == report['normal_subjects']['native_subject_calls']
    normal = report['normal_subjects']
    for name, wanted in dict(complete_loaded_text_before_and_after=True,
        ordinary_complete_allocation_bytes=192, prefix_guard_bytes=64,
        payload_allocation_bytes=64, suffix_guard_bytes=64,
        logical_lengths=list(LENGTHS), protected_memory_probes=0, memory_fault_probes=0,
        privileged_subject_executions=0, guest_executions=0, instruction_bytes_rewritten=False).items():
        assert type(normal[name]) is type(wanted) and normal[name] == wanted
    assert len(report['compiled_zero_operations']) == 2
    for row, segment, effect in zip(report['compiled_zero_operations'], ('fs', 'gs'), (24, 56), strict=True):
        source = zero_source(segment); name = 'native_tls_zero_' + segment
        raw = checked_bytes(row['object'])
        verify_command(output, 'zero-' + segment + '-1', compiler, source, 0, raw)
        verify_command(output, 'zero-' + segment + '-2', compiler, source, 0, raw)
        instructions, section = rebind_subject(row, source, {name: ([], 0, effect, 0)}, decoder, ordinary=False)
        assert row['lowering'] == lowering_sites(instructions, section['address'],
            section['address'] + section['size'], fs_count=int(segment == 'fs'), gs_count=int(segment == 'gs'))
        assert row['subject_loaded_in_host'] is False and row['subject_executions'] == 0
        verify_command(output, 'old-producer-new-header-' + segment, seed, source, 2)
    refusals = refusal_sources()
    assert report['compiler_refusals'] == list(refusals)
    for label, source in refusals.items():
        verify_command(output, 'refusal-' + label, compiler, source, 2)
    assert Path(report['artifacts']['path']).resolve() == output / 'artifacts.json'
    inventory = json.loads(checked_bytes(report['artifacts']))
    current = {str(p.relative_to(output)) for p in output.rglob('*')
               if p.is_file() and p not in (report_path, output / 'artifacts.json')}
    assert set(inventory) == current and len(inventory) == report['artifact_files_reread']
    for relative, row in inventory.items():
        assert Path(row['path']).resolve() == output / relative
        checked_bytes(row)
    assert report_path.read_bytes() == report_bytes
    return report


def validate_compiler(directory):
    report = verify(Path(directory) / 'report.json')
    return Path(report['compiler']['path'])


def run(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    checkers = check_checkers()
    upstream_root = args.upstream.resolve()
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'rev-parse', 'HEAD'], text=True).strip() == PIN
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'status', '--porcelain', '--untracked-files=normal']) == b''
    sys.path.insert(0, str(upstream_root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    assert source.startswith(upstream.HEADER)
    executable_source = source.replace(upstream.HEADER,
        upstream.HEADER.replace(b'selfhost\n', b'selfhost_exec\n'), 1)
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['ops'] <= 11000
    assert len(source) <= 1048576 and len(executable_source) <= 1048576
    spec = json.loads(PROFILE_PATH.read_bytes())
    assert spec['profile'] == overlay.PROFILE and spec['metadata']['contract'] == 8
    assert spec['capacities'] == dict(workspace_bytes=2097152, functions=192, blocks=2048,
        instructions=11000, relocations=16000, exports=128, source_output_bytes=1048576)
    producer, original_kernel = args.producer.resolve(), args.kernel_compiler.resolve()
    producer_id, kernel_id = identity(producer), identity(original_kernel)
    experiment = json.loads((ROOT / 'compatibility/hia-kernel-buffer-experiment.json').read_bytes())
    assert producer_id['sha256'] == experiment['compiler_sha256']
    assert producer_id['bytes'] == experiment['compiler_bytes']
    assert sha((ROOT / experiment['compiler_source']).read_bytes()) == experiment['compiler_source_sha256']
    assert kernel_id['sha256'] == json.loads((ROOT / 'compatibility/hia-kernel-toolchain-lock.json').read_bytes())['compiler_sha256']
    tools = {name: Path(shutil.which(name) or '').resolve() for name in ('ld', 'objdump')}
    assert all(path.is_file() for path in tools.values())
    tool_ids = {name: identity(path) for name, path in tools.items()}
    paths = source_paths(upstream_root)
    for module_object in tuple(sys.modules.values()):
        filename = getattr(module_object, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.suffix == '.py' and (path.is_relative_to(ROOT) or path.is_relative_to(upstream_root)):
                assert path in paths, ('missing actual import from deterministic closure', str(path))
    inputs = {}
    for path in sorted(paths):
        key = source_key(path, upstream_root); raw = path.read_bytes()
        target = output / 'inputs' / key
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
        inputs[key] = dict(original=identity(path), saved=identity(target))
    locks = {str(p.relative_to(ROOT)): identity(p)
             for p in (ROOT / 'compatibility').rglob('*toolchain-lock.json')}
    flat_path, compiler_source = output / 'candidate-core.hepta', output / 'compiler-input.hepta'
    flat_path.write_bytes(source); compiler_source.write_bytes(executable_source)
    stages, compiler, first_bytes = [], producer, None
    for generation in range(4):
        blob = compile_cli(compiler, executable_source, output, 'compiler-generation-' + str(generation))
        assert blob[:7] == b'\x7fELF\x02\x01\x01'
        target = output / ('compiler-' + str(generation))
        target.write_bytes(blob); target.chmod(0o755)
        assert first_bytes is None or blob == first_bytes, ('native generation differs', generation)
        first_bytes = blob
        stages.append(dict(producer=identity(compiler), output=identity(target), empty_PATH=True))
        compiler = target
    preserved = preserve_old(output, compiler, producer, original_kernel)
    preserved_buffer = preserve_buffer_objects(output, compiler, producer)
    subjects = normal_subjects(output, compiler, tools['ld'], tools['objdump'])
    observations = json.loads(checked_bytes(subjects['observations']))
    assert replay_normal(observations) == subjects['native_subject_calls']
    zero_objects = qualify_lowerings(output, compiler, tools['ld'], tools['objdump'])
    for segment in ('fs', 'gs'):
        compile_cli(producer, zero_source(segment), output, 'old-producer-new-header-' + segment, expected=2)
    refusals = []
    for label, malformed in refusal_sources().items():
        compile_cli(compiler, malformed, output, 'refusal-' + label, expected=2)
        refusals.append(label)
    for row in inputs.values():
        assert checked_bytes(row['original']) == checked_bytes(row['saved'])
    assert identity(producer) == producer_id and identity(original_kernel) == kernel_id
    assert tool_ids == {name: identity(path) for name, path in tools.items()}
    assert subprocess.check_output(['git', '-C', str(upstream_root), 'status', '--porcelain', '--untracked-files=normal']) == b''
    result = dict(schema=SCHEMA, status='PASS', profile=overlay.PROFILE,
        compiler=identity(compiler), stages=stages, candidate_shape=shape,
        flat_source=identity(flat_path), compiler_source=identity(compiler_source),
        producer=producer_id, original_kernel=kernel_id, checkers=checkers,
        upstream_commit=PIN, upstream_root=str(upstream_root),
        source_inputs=inputs, preserved_locks=locks, complete_source_input_readback=True,
        all_four_native_compilers_byte_identical=True,
        preserved=preserved, preserved_buffer=preserved_buffer,
        normal_subjects=subjects, compiled_zero_operations=zero_objects,
        compiler_refusals=refusals, old_producer_new_header_refusals=['fs', 'gs'],
        tools=tool_ids, capacities=spec['capacities'], **SCOPE)
    artifacts = {str(path.relative_to(output)): identity(path)
                 for path in sorted(output.rglob('*')) if path.is_file()}
    write_json(output / 'artifacts.json', artifacts)
    for name, meta in artifacts.items():
        assert identity(output / name) == meta
    result['artifacts'] = identity(output / 'artifacts.json')
    result['artifact_files_reread'] = len(artifacts)
    write_json(output / 'report.json', result)
    verify(output / 'report.json')
    print(json.dumps(dict(status=result['status'], compiler=result['compiler'],
        candidate_shape=shape, source_inputs=len(inputs), artifact_files_reread=len(artifacts),
        ordinary_calls=subjects['native_subject_calls'], original_privileged_objects=37,
        original_buffer_objects=27, compiled_zero_operations=2,
        source_refusals=len(refusals), old_profile_refusal_objects=8,
        privileged_subject_executions=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD'), sort_keys=True))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('upstream', 'producer', 'kernel-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
