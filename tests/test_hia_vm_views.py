#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify exact VM imports, transitive effects and disjoint view transport.

Privileged terminal implementations are never executed on the host. Explicit
arithmetic-only native HIA test doubles check six register words; they establish
compiler transport, not VM publication, zeroing or physical ownership.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('VM-view qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import vm_views_contract as contract
import hia_link_disjoint_support as disjoint
import hia_link_subviews_support as subviews
import hia_link_views_support as views
from hia_link_scalar_support import gate_call
from hia_view_prelink24 import load_gate

sha = lambda raw: hashlib.sha256(raw).hexdigest()
PROFILE = 'hepta.hia.program.vmviews.v1'
COMPILER_PROFILE = 'hepta.hia.vmview-compiler.v1'
PUBLISH = 'native_disk_init_anon_publish'
ZERO = 'native_disk_init_anon_zero'
EFFECTS = 'privilege,read,write,trap'
IMPORTS = {PUBLISH: ([6, 7, 6], 1, 30, 1), ZERO: ([6, 6, 6], 1, 30, 1),
           'subview_copy_provider': ([6, 7], 1, 14, 1)}
EXPORTS = {'vm_views_probe': ([7, 6, 7], 1, 30, 0)}
WEIGHTS = (1, 3, 7, 11, 13, 17)
OLD_SOURCES = (
    ('map-model', 'src/guest_anon_map.hepta', 'core'),
    ('write-preflight', 'src/x86_vfs_write_preflight.hepta', 'views'),
    ('write-commit', 'src/x86_vfs_write_commit.hepta', 'subviews'),
    ('pmm-coordinator', 'src/disk_init_pmm.hepta', 'disjoint'),
    ('user-memory-claim', 'src/disk_init_user_memory_claim.hepta', 'disjoint'),
)


def probe_source():
    return ('''hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf
exports(vm_views_probe)
import native_disk_init_anon_publish(readbuf,mutbuf,readbuf) -> (u64) effects(privilege,read,write,trap)
import native_disk_init_anon_zero(readbuf,readbuf,readbuf) -> (u64) effects(privilege,read,write,trap)
import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn vm_views_probe(state:mutbuf,source:readbuf,destination:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(state:mutbuf,source:readbuf,destination:mutbuf)
  at0:usize = const() {"value":0}
  at128:usize = const() {"value":128}
  at4224:usize = const() {"value":4224}
  page:usize = const() {"value":4096}
  request:readbuf = borrow.read_range(state,at0,at128)
  current:mutbuf = borrow.mut_range(state,at128,page)
  candidate:readbuf = borrow.read_range(state,at4224,page)
  published:u64 = call(request,current,candidate) {"function":"native_disk_init_anon_publish"}
  _ = loan.end(candidate)
  _ = loan.end(current)
  _ = loan.end(request)
  at64:usize = const() {"value":64}
  zero_request:readbuf = borrow.read_range(state,at0,at64)
  before:readbuf = borrow.read_range(state,at64,at64)
  after:readbuf = borrow.read_range(state,at128,at64)
  used:usize = buffer.len(source)
  zeroed:u64 = call(zero_request,before,after,used) {"function":"vm_zero_prefix"}
  _ = loan.end(after)
  _ = loan.end(before)
  _ = loan.end(zero_request)
  copied:u64 = call(source,destination) {"function":"subview_copy_provider"}
  both:u64 = bit.xor(published,zeroed)
  result:u64 = bit.xor(both,copied)
  ret(result)
end
fn vm_zero_prefix(request:readbuf,before:readbuf,after:readbuf,used:usize) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(request:readbuf,before:readbuf,after:readbuf,used:usize)
  zero:usize = const() {"value":0}
  before_exact:readbuf = borrow.read_range(before,zero,used)
  after_exact:readbuf = borrow.read_range(after,zero,used)
  result:u64 = call(request,before_exact,after_exact) {"function":"native_disk_init_anon_zero"}
  _ = loan.end(after_exact)
  _ = loan.end(before_exact)
  ret(result)
end
''').encode()


def transport_terminal_source():
    params = ','.join(f'a{i}:u64' for i in range(6))
    body = []
    for i, weight in enumerate(WEIGHTS):
        body += [f'  w{i}:u64 = const() {{"value":{weight}}}',
                 f'  t{i}:u64 = int.mul.wrap(a{i},w{i})']
        if i:
            body.append(f'  s{i}:u64 = int.add.wrap({"t0" if i == 1 else "s"+str(i-1)},t{i})')
    return (f'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
            f'fn f0({params}) -> (u64) effects(privilege,read,write,trap) entry(start)\n'
            f'block start({params})\n' + '\n'.join(body) + '\n  ret(s5)\nend\n').encode()


def refusals():
    source = probe_source().decode()
    rows = {}
    for profile in ('hepta.hia.program.v8', 'hepta.hia.program.link-scalar.v1',
                    'hepta.hia.program.link-views.v1', 'hepta.hia.program.subviews.v1',
                    'hepta.hia.program.disjoint.v1', COMPILER_PROFILE):
        rows['wrong-profile-' + profile.split('.')[-2]] = source.replace(PROFILE, profile, 1)
    rows['vm-payload-executable'] = source.replace(' selfhost_elf\n', ' selfhost_exec\n', 1)
    for name, params in ((PUBLISH, 'readbuf,mutbuf,readbuf'), (ZERO, 'readbuf,readbuf,readbuf')):
        declaration = f'import {name}({params}) -> (u64) effects({EFFECTS})'
        for effect in EFFECTS.split(','):
            remaining = ','.join(x for x in EFFECTS.split(',') if x != effect)
            rows[name + '-missing-' + effect] = source.replace(declaration, declaration.replace(EFFECTS, remaining), 1)
        for i, typ in enumerate(params.split(',')):
            wrong = params.split(','); wrong[i] = 'readbuf' if typ == 'mutbuf' else 'mutbuf'
            rows[name + '-parameter-' + str(i)] = source.replace(declaration, declaration.replace(params, ','.join(wrong)), 1)
        for label, changed in (
            ('scalar-addresses', declaration.replace(params, 'u64,u64,u64')),
            ('result-width', declaration.replace('-> (u64)', '-> (u32)')),
            ('arity-short', declaration.replace(params, ','.join(params.split(',')[:2]))),
            ('arity-long', declaration.replace(params, params + ',u64')),
            ('unknown-name', declaration.replace(name, name + '_other')),
            ('duplicate-privilege', declaration.replace('privilege,read', 'privilege,privilege,read')),
            ('allocation', declaration.replace('privilege,read', 'alloc,privilege,read')),
            ('atomic', declaration.replace('privilege,read', 'atomic,privilege,read'))):
            rows[name + '-' + label] = source.replace(declaration, changed, 1)
    for name in ('vm_views_probe', 'vm_zero_prefix'):
        declaration = next(line for line in source.splitlines() if line.startswith('fn ' + name + '('))
        for effect in EFFECTS.split(','):
            remaining = ','.join(x for x in EFFECTS.split(',') if x != effect)
            rows[name + '-missing-' + effect] = source.replace(declaration, declaration.replace(EFFECTS, remaining), 1)
    rows['old-usercopy-privilege-not-added'] = source.replace(PUBLISH, 'native_usercopy')
    rows['raw-hardware-operation'] = source + '''fn raw_hardware() -> (u64) effects(privilege,read,write,trap) entry(start)
block start()
  root:u64 = x86.cr3.read()
  ret(root)
end
'''
    rows['ordinary-transitive-proxy'] = source + '''fn ordinary_proxy(a:mutbuf,b:readbuf,c:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(a:mutbuf,b:readbuf,c:mutbuf)
  result:u64 = call(a,b,c) {"function":"vm_views_probe"}
  ret(result)
end
'''
    for name, raw in disjoint.refusals().items():
        rows['loan-' + name] = raw.decode().replace('hepta.hia.program.disjoint.v1', PROFILE, 1)
    assert all(text != source for text in rows.values())
    return {name: text.encode() for name, text in rows.items()}


def pressure_source(instructions, *, profile, executable=False):
    """Exact assignment count; function and SSA limits stay below their caps."""
    count = 128 if instructions <= 8193 else 160
    base, rest = divmod(instructions, count)
    lines = ['hia-asm.v1 ' + profile + (' selfhost_exec' if executable else ' selfhost_elf')]
    if not executable:
        lines.append('exports(f0)')
    for index in range(count):
        params = 's:readbuf,o:mutbuf,w:mutbuf' if index == 0 else ''
        typ = 'u32' if index == 0 else 'u64'
        lines += [f'fn f{index}({params}) -> ({typ}) effects() entry(start)', f'block start({params})']
        for i in range(base + (index < rest)):
            lines.append(f'  v{i}:{typ} = const() {{"value":{i}}}')
        lines += ['  ret(v0)', 'end']
    raw = ('\n'.join(lines) + '\n').encode()
    assert sum(line.startswith('  v') for line in lines) == instructions
    return raw


def compile_one(directory, name, compiler, source, *, accepted):
    prefix = Path(directory) / name
    prefix.with_suffix('.hepta').write_bytes(source)
    process = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=180)
    prefix.with_suffix('.stdout').write_bytes(process.stdout)
    prefix.with_suffix('.stderr').write_bytes(process.stderr)
    receipt = dict(name=name, source_sha256=sha(source), compiler_sha256=sha(Path(compiler).read_bytes()),
                   exit=process.returncode, output_bytes=len(process.stdout),
                   output_sha256=sha(process.stdout), empty_path=True)
    if accepted:
        assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF'), receipt
        prefix.with_suffix('.o').write_bytes(process.stdout)
    else:
        assert process.returncode == 2 and not process.stdout, receipt
    return process.stdout, receipt


class Guarded:
    def __init__(self, data, marker):
        self.size = len(data)
        self.guard = bytes([marker]) * 32
        value = self.guard + data + self.guard
        self.storage = C.create_string_buffer(value, len(value))
        self.pointer = C.addressof(self.storage) + 32

    def read(self):
        raw = self.storage.raw
        assert raw[:32] == raw[-32:] == self.guard
        return raw[32:32 + self.size]


def transport(directory, paths, caller_raw, provider_raw):
    directory.mkdir()
    raw, compiled = compile_one(directory, 'arithmetic-terminal', paths['kernel'],
                                transport_terminal_source(), accepted=True)
    named_paths = []
    for target in (PUBLISH, ZERO):
        output = directory / (target + '.o')
        subprocess.run([shutil.which('objcopy'), '--redefine-sym', 'f0=' + target,
                        str(directory / 'arithmetic-terminal.o'), str(output)], check=True, capture_output=True)
        named = contract.elf(output.read_bytes())
        assert named['sections']['.text']['data'] == contract.elf(raw)['sections']['.text']['data']
        assert target in named['symbols'] and 'f0' not in named['symbols']
        named_paths.append(output)
    caller = directory / 'caller.o'; caller.write_bytes(caller_raw)
    provider = directory / 'ordinary-provider.o'; provider.write_bytes(provider_raw)
    shared = directory / 'transport.so'
    subprocess.run([shutil.which('ld'), '-shared', '-Bsymbolic', '-z', 'noexecstack',
                    '-o', str(shared), str(caller), str(provider), *map(str, named_paths)], check=True, capture_output=True)
    linked = contract.linked_binding(caller_raw, shared, imports=IMPORTS, exports=EXPORTS)
    library = C.CDLL(str(shared))
    function = library.vm_views_probe
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    rows = []
    total = 0
    for n in (0, 1, 7, 31, 32, 63, 64):
        for m in (0, n + 3):
            state = bytes((i * 19 + n) & 255 for i in range(8320))
            source = bytes((i * 37 + 11) & 255 for i in range(n))
            destination = bytes((i * 13 + 101) & 255 for i in range(m))
            a, b, c = Guarded(state, 0x91), Guarded(source, 0x37), Guarded(destination, 0xd5)
            published_args = (a.pointer, 128, a.pointer + 128, 4096, a.pointer + 4224, 4096)
            zero_args = (a.pointer, 64, a.pointer + 64, n, a.pointer + 128, n)
            weighted = lambda values: sum(x * weight for x, weight in zip(values, WEIGHTS)) & ((1 << 64) - 1)
            expected_result = weighted(published_args) ^ weighted(zero_args) ^ (n + 3 * m)
            expected_destination = source[:min(n, m)] + destination[min(n, m):]
            observed = function(a.pointer, a.size, b.pointer, b.size, c.pointer, c.size)
            assert observed == expected_result
            assert (a.read(), b.read(), c.read()) == (state, source, expected_destination)
            total += len(state) + n + m
            rows.append(dict(source_bytes=n, destination_bytes=m, result=observed,
                             expected_result=expected_result, exact_root_bytes=8320+n+m,
                             complete_state_sha256=sha(a.read()), complete_source_sha256=sha(b.read()),
                             complete_destination_sha256=sha(c.read()), guard_bytes=192))
    (directory / 'observations.json').write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n')
    assert shared.read_bytes() and caller.read_bytes() == caller_raw and provider.read_bytes() == provider_raw
    return dict(native_probe_calls=len(rows), arithmetic_terminal_test_double_calls=2*len(rows),
                actual_privileged_terminal_calls=0, exact_root_bytes_compared=total,
                guard_bytes_checked=192*len(rows), compiled_test_double=compiled,
                linked_binding=linked, dynamic_exact_prefixes=True,
                literal_disjoint_read_mut_read_siblings=True,
                test_doubles_are_not_vm_publication_or_zeroing=True)


def terminal_source_binding():
    path = ROOT / 'compatibility/disk-init-anon-privileged-abi.json'
    abi = json.loads(path.read_bytes())
    expected = {PUBLISH: ['readbuf', 'mutbuf', 'readbuf'], ZERO: ['readbuf'] * 3}
    assert abi['schema'] == 'heptakernel.disk-init-anon-privileged-abi.v1'
    assert abi['view_imports'] == {name: dict(parameters=params, result='u64', effects=30, scalar_words=6)
                                  for name, params in expected.items()}
    rows = {}
    for entry in abi['entries'].values():
        name = entry['linked_export']; assert name in expected
        raw = (ROOT / entry['source']).read_bytes()
        assert sha(raw) == entry['source_sha256']
        assert raw.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n')
        params = entry['argument'].split(',')
        assert len(params) == 6 and all(x.endswith(':u64') for x in params)
        declaration = ('fn f0(' + entry['argument'] + ') -> (u64) effects(' + EFFECTS + ') entry(start)\n').encode()
        assert raw.count(declaration) == 1
        assert entry['view_parameters'] == expected[name] and entry['effect_mask'] == 30
        assert entry['scalar_words'] == 6 and entry['public_symbol_rename_only']
        assert b'cmpxchg' not in raw and b'atomic.' not in raw
        rows[name] = dict(source=entry['source'], source_sha256=sha(raw),
                          view_parameters=expected[name], scalar_words=6, effects=30)
    assert set(rows) == set(expected)
    return dict(abi_sha256=sha(path.read_bytes()), terminals=rows,
                physical_ownership_proved_by_compiler=False)


def metadata_controls(raw):
    parsed = contract.elf(raw)
    metadata = parsed['sections'][contract.SECTION]['offset']
    changes = [('magic', metadata, 1), ('version', metadata+8, 2),
               ('record-count', metadata+16, 0), ('record-size', metadata+24, 319)]
    for i in range(len(IMPORTS) + len(EXPORTS)):
        base = metadata + 32 + i * 320
        for name, offset in (('kind', 0), ('arity', 16), ('result', 24), ('effects', 32),
                             ('first-parameter', 40), ('unused-parameter', 40+8*6),
                             ('symbol-index', 296), ('calls', 304), ('contract', 312)):
            value = struct.unpack_from('<Q', raw, base+offset)[0] ^ 1
            changes.append((f'record-{i}-{name}', base+offset, value))
    rel = parsed['sections']['.rela.text']
    for i in range(rel['size']//24):
        changes.append((f'relocation-{i}-addend', rel['offset']+i*24+16, (1 << 64)-3))
    results = []
    for name, at, value in changes:
        changed = bytearray(raw); struct.pack_into('<Q', changed, at, value)
        try:
            contract.inspect_object(bytes(changed), imports=IMPORTS, exports=EXPORTS)
        except (AssertionError, ValueError, IndexError, UnicodeError, struct.error):
            results.append(name)
        else:
            raise AssertionError(('altered metadata accepted', name))
    return dict(host_copy_controls_rejected=len(results), controls=results,
                altered_objects_executed=False)


def real_terminal_link(directory, paths, caller_raw, provider_raw, binding):
    """Link actual privileged implementations, without loading or executing them."""
    directory.mkdir()
    objects, rows = [], {}
    for name, row in binding['terminals'].items():
        source = (ROOT / row['source']).read_bytes()
        raw, compiled = compile_one(directory, name + '-first', paths['kernel'], source, accepted=True)
        repeat, _ = compile_one(directory, name + '-repeat', paths['kernel'], source, accepted=True)
        assert raw == repeat
        named = directory / (name + '.o')
        subprocess.run([shutil.which('objcopy'), '--redefine-sym', 'f0=' + name,
                        str(directory / (name + '-first.o')), str(named)], check=True, capture_output=True)
        assert contract.elf(raw)['sections']['.text']['data'] == contract.elf(named.read_bytes())['sections']['.text']['data']
        objects.append(named)
        rows[name] = dict(source_sha256=sha(source), object_sha256=sha(named.read_bytes()),
                         raw_object_sha256=sha(raw), raw_compile=compiled, identical_compiles=2,
                         public_symbol_rename_only=True)
    caller = directory / 'caller.o'; caller.write_bytes(caller_raw)
    provider = directory / 'ordinary.o'; provider.write_bytes(provider_raw)
    linked = directory / 'not-executed.so'
    subprocess.run([shutil.which('ld'), '-shared', '-Bsymbolic', '-z', 'noexecstack',
                    '-o', str(linked), str(caller), str(provider), *map(str, objects)], check=True, capture_output=True)
    observed = contract.linked_binding(caller_raw, linked, imports=IMPORTS, exports=EXPORTS)
    final = contract.elf(linked.read_bytes())
    for name, path in zip(binding['terminals'], objects):
        original = contract.elf(path.read_bytes())
        base = final['symbols'][name]['value'] - original['symbols'][name]['value']
        at = base - final['sections']['.text']['address']
        text = original['sections']['.text']['data']
        assert final['sections']['.text']['data'][at:at+len(text)] == text
    return dict(objects=rows, caller_binding=observed, entire_real_terminal_text_bound=True,
                linked_sha256=sha(linked.read_bytes()), actual_privileged_terminal_calls=0,
                linked_image_loaded_on_host=False)


def qualify(directory, paths):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    paths = {name: Path(value).resolve() for name, value in paths.items()}
    report = dict(schema='heptakernel.vm-view-qualification.v1', status='FAIL',
                  guest_executions=0, actual_privileged_terminal_calls=0,
                  source_refusals=[], old_profile_objects={}, capacity_cases=[],
                  no_subject_or_compiler_binary_mutations=True,
                  ordinary_native_gate_unchanged=True, unified_mixed_gate_qualified=False,
                  physical_ownership_proved=False, full_linux_acceptance='HOLD')
    def save():
        (directory / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        source = probe_source()
        first, row = compile_one(directory, 'probe', paths['compiler'], source, accepted=True)
        repeat, row2 = compile_one(directory, 'probe-repeat', paths['compiler'], source, accepted=True)
        assert first == repeat
        report.update(probe=contract.inspect_object(first, imports=IMPORTS, exports=EXPORTS),
                      identical_probe_compiles=[row, row2], terminal_source_binding=terminal_source_binding())
        save()
        for name, invalid in refusals().items():
            _, row = compile_one(directory, 'refuse-' + name, paths['compiler'], invalid, accepted=False)
            report['source_refusals'].append(row)
        for name in ('bridge', 'kernel', 'views', 'subviews', 'disjoint', 'core'):
            _, row = compile_one(directory, 'old-compiler-refuses-' + name, paths[name], source, accepted=False)
            report['source_refusals'].append(row)
        for effects in ('read,privilege,write,trap', 'read,write,privilege,trap', 'trap,write,read,privilege'):
            observed, row = compile_one(directory, 'effect-order-' + str(len(report.get('effect_orders', []))),
                                        paths['compiler'], source.replace(EFFECTS.encode(), effects.encode()), accepted=True)
            assert observed == first
            report.setdefault('effect_orders', []).append(row)
        for name, relative, profile in OLD_SOURCES:
            original = (ROOT / relative).read_bytes()
            baseline, old = compile_one(directory, name + '-old', paths[profile], original, accepted=True)
            observed, new = compile_one(directory, name + '-new', paths['compiler'], original, accepted=True)
            assert baseline == observed, ('old profile output changed', name)
            report['old_profile_objects'][name] = dict(source=relative, source_sha256=sha(original),
                                                      object_sha256=sha(observed), old=old, new=new)
        old_source = paths['disjoint_source'].read_bytes()
        old_image, row = compile_one(directory, 'old-disjoint-self-rebuild', paths['compiler'], old_source, accepted=True)
        assert old_image == paths['disjoint'].read_bytes()
        report['old_disjoint_self_rebuild'] = row
        save()
        cases = [
            ('new-payload-limit', 'compiler', PROFILE, 8192, False, True),
            ('new-payload-over', 'compiler', PROFILE, 8193, False, False),
            ('old-payload-limit', 'compiler', 'hepta.hia.program.disjoint.v1', 8192, False, True),
            ('old-payload-over', 'compiler', 'hepta.hia.program.disjoint.v1', 8193, False, False),
            ('new-compiler-limit', 'compiler', COMPILER_PROFILE, 10240, True, True),
            ('new-compiler-over', 'compiler', COMPILER_PROFILE, 10241, True, False),
            ('bridge-new-limit', 'bridge', COMPILER_PROFILE, 10240, True, True),
            ('bridge-new-over', 'bridge', COMPILER_PROFILE, 10241, True, False),
            ('bridge-old-over', 'bridge', 'hepta.hia.disjoint-compiler.v1', 10001, True, False),
        ]
        for old_profile in ('hepta.hia.link-compiler.v1', 'hepta.hia.view-link-compiler.v1',
                            'hepta.hia.subview-compiler.v1', 'hepta.hia.disjoint-compiler.v1'):
            for count, accepted in ((10000, True), (10001, False)):
                cases.append((old_profile.split('.')[-2] + '-' + str(count), 'compiler', old_profile, count, True, accepted))
        for name, selected, profile, count, executable, accepted in cases:
            _, row = compile_one(directory, 'capacity-' + name, paths[selected],
                                 pressure_source(count, profile=profile, executable=executable), accepted=accepted)
            report['capacity_cases'].append(dict(row, profile=profile, instructions=count, accepted=accepted))
        provider_source = subviews.copy_provider()
        provider, old = compile_one(directory, 'ordinary-provider-old', paths['views'], provider_source, accepted=True)
        observed, new = compile_one(directory, 'ordinary-provider-new', paths['compiler'], provider_source, accepted=True)
        assert observed == provider
        report['old_profile_objects']['copy-provider'] = dict(source='authored-copy-fixture', source_sha256=sha(provider_source),
                                                            object_sha256=sha(provider), old=old, new=new)
        from hia_link_scalar_support import PROVIDER
        scalar, old = compile_one(directory, 'scalar-provider-old', paths['views'], PROVIDER, accepted=True)
        observed, new = compile_one(directory, 'scalar-provider-new', paths['compiler'], PROVIDER, accepted=True)
        assert scalar == observed
        report['old_profile_objects']['scalar-provider'] = dict(source='authored-scalar-fixture', source_sha256=sha(PROVIDER),
                                                              object_sha256=sha(scalar), old=old, new=new)
        identifier = views.module('privilege', ['readbuf'], 'u64',
            '  length:usize = buffer.len(a0)\n  answer:u64 = int.cast(length) {"mode":"wrap"}\n  ret(answer)\n',
            effects='read').replace(b'a0', b'privilege')
        before, old = compile_one(directory, 'old-identifier-old', paths['views'], identifier, accepted=True)
        after, new = compile_one(directory, 'old-identifier-new', paths['compiler'], identifier, accepted=True)
        assert before == after
        report['old_profile_objects']['old-privilege-identifier'] = dict(source='authored-old-identifier',
            source_sha256=sha(identifier), object_sha256=sha(after), old=old, new=new)
        records = views.abi_records(directory / 'ordinary-provider-new.o')
        report['ordinary_provider_binding'] = contract.bind_ordinary_providers(report['probe'], records)
        report['transport'] = transport(directory / 'transport', paths, first, provider)
        report['actual_terminal_static_link'] = real_terminal_link(directory / 'actual-terminal-link', paths,
                                                                  first, provider, report['terminal_source_binding'])
        report['metadata_controls'] = metadata_controls(first)
        save()
        vm_provider, _ = compile_one(directory, 'vm-format-only-provider', paths['compiler'],
                                    provider_source.replace(b'hepta.hia.program.link-views.v1', PROFILE.encode(), 1), accepted=True)
        assert contract.elf(vm_provider)['sections']['.text']['data'] == contract.elf(provider)['sections']['.text']['data']
        gate_dir = directory / 'ordinary-gate'; gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, paths['core'])
        observations = []
        for name, objects, accepted in (('ordinary-provider', [provider], True),
                                        ('new-format-without-imports', [vm_provider], False),
                                        ('privileged-probe', [first], False)):
            payload = views.bundle(objects)
            code, answer, workspace = gate_call(gate, payload)
            (gate_dir / (name + '.input')).write_bytes(payload)
            (gate_dir / (name + '.output')).write_bytes(answer)
            (gate_dir / (name + '.workspace')).write_bytes(workspace)
            assert (code == 0) == accepted
            if not accepted:
                assert answer == b'\xa5' * 256
            observations.append(dict(name=name, code=code, input_sha256=sha(payload),
                                     output_sha256=sha(answer), workspace_sha256=sha(workspace)))
        assert terminal_source_binding() == report['terminal_source_binding']
        report.update(status='PASS', ordinary_gate=gate_receipt, gate_observations=observations,
                      compiler_source_refusals=len(report['source_refusals']),
                      capacity_refusals=sum(not row['accepted'] for row in report['capacity_cases']),
                      old_profile_objects_byte_identical=len(report['old_profile_objects']),
                      old_disjoint_compiler_byte_identical=True,
                      old_payload_limit=8192, old_compiler_source_limit=10000,
                      new_payload_limit=8192, new_compiler_source_limit=10240,
                      actual_privileged_terminal_calls=0)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'kernel-compiler-dir', 'views-compiler-dir',
                 'subviews-compiler-dir', 'disjoint-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    import bootstrap_hia_vm_views as bootstrap
    selected = bootstrap.validate_compiler(args.compiler_dir)
    paths = dict(compiler=args.compiler_dir/'compiler-rebuilt-2', bridge=args.compiler_dir/'bridge/compiler-rebuilt',
                 kernel=args.kernel_compiler_dir/'compiler-rebuilt-2', views=args.views_compiler_dir/'compiler-rebuilt-2',
                 subviews=args.subviews_compiler_dir/'compiler-rebuilt-2', disjoint=args.disjoint_compiler_dir/'compiler-rebuilt-2',
                 disjoint_source=args.disjoint_compiler_dir/'candidate/candidate-self.hepta', core=args.core_compiler)
    sources = bootstrap.identities()
    compiler_ids = {name: sha(path.read_bytes()) for name, path in paths.items()}
    report = qualify(args.output, paths)
    assert sources == bootstrap.identities()
    assert compiler_ids == {name: sha(path.read_bytes()) for name, path in paths.items()}
    assert selected == bootstrap.validate_compiler(args.compiler_dir)
    print(json.dumps(dict(status=report['status'], compiler_source_refusals=report['compiler_source_refusals'],
                          capacity_refusals=report['capacity_refusals'],
                          native_probe_calls=report['transport']['native_probe_calls']), sort_keys=True))


if __name__ == '__main__':
    main()
