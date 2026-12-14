#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the exact five-terminal boot coordinator compiler without privilege.

Arithmetic-only native HIA doubles establish scalar widths, argument order,
ordinary disjoint byte transport and complete u64 results. Actual activation
objects are statically linked and inspected but never loaded or run here.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-call qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootcall_contract as contract
import hia_bootcall_overlay as overlay
import test_hia_vm_views as base
import test_hia_anoncall as old_anoncall
import hia_link_disjoint_support as disjoint
import hia_link_subviews_support as subviews
import hia_link_views_support as views
from hia_link_scalar_support import gate_call, PROVIDER as SCALAR_PROVIDER
from hia_view_prelink24 import load_gate
from hia_object_snapshot import sealed_objects, verify_originals

sha = lambda raw: hashlib.sha256(raw).hexdigest()
MASK = (1 << 64) - 1
MARKER = 0x8000000100000000
PROFILE, COMPILER_PROFILE = overlay.PROFILE, overlay.COMPILER_PROFILE
EFFECTS = 'privilege,read,write,trap'
TERMINALS = {
    'native_disk_init_idt_activate':
        ('idt_activate', 'src/x86_idt_activate.hepta', 'descriptor:u64', 'privilege,read,trap'),
    'native_disk_init_tss_activate':
        ('tss_activate', 'src/x86_tss_activate.hepta', 'selector:u16', 'privilege,trap'),
    'native_disk_init_cr3_reload':
        ('paging_reload', 'src/x86_cr3_switch.hepta', 'expected:u64,candidate:u64,phys_bits:u64', 'privilege,trap'),
    'native_disk_init_pic_mask_all':
        ('pic_mask', 'src/x86_pic_mask_all.hepta', '', 'privilege'),
    'native_disk_init_stop_report':
        ('stop_report', 'src/disk_init_stop_report.hepta', 'phase:u64,status:u64', 'privilege,trap'),
}
IMPORTS = {name: (list(types), 1, effects, 1)
           for name, (types, _, effects) in contract.TERMINALS.items()}
IMPORTS['subview_copy_provider'] = ([6, 7], 1, 14, 1)
EXPORTS = {'bootcall_probe': ([7, 7], 1, 30, 0)}
OLD_SOURCES = base.OLD_SOURCES
WEIGHTS = (3, 7, 11)
compile_one = base.compile_one


def probe_source():
    return b'''hia-asm.v1 hepta.hia.program.bootcall.v1 selfhost_elf
exports(bootcall_probe)
import native_disk_init_idt_activate(u64) -> (u64) effects(privilege,read,trap)
import native_disk_init_tss_activate(u16) -> (u64) effects(privilege,trap)
import native_disk_init_cr3_reload(u64,u64,u64) -> (u64) effects(privilege,trap)
import native_disk_init_pic_mask_all() -> (u64) effects(privilege)
import native_disk_init_stop_report(u64,u64) -> (u64) effects(privilege,trap)
import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn bootcall_probe(state:mutbuf,destination:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(state:mutbuf,destination:mutbuf)
  zero:usize = const() {"value":0}
  eight:usize = const() {"value":8}
  sixteen:usize = const() {"value":16}
  twenty_four:usize = const() {"value":24}
  thirty_two:usize = const() {"value":32}
  forty:usize = const() {"value":40}
  forty_eight:usize = const() {"value":48}
  sixty_four:usize = const() {"value":64}
  request:readbuf = borrow.read_range(state,zero,sixty_four)
  receipt:mutbuf = borrow.mut_range(state,sixty_four,sixty_four)
  descriptor:u64 = call(request,zero) {"function":"bootcall_read_word"}
  selector_word:u64 = call(request,eight) {"function":"bootcall_read_word"}
  selector:u16 = int.cast(selector_word) {"mode":"wrap"}
  expected:u64 = call(request,sixteen) {"function":"bootcall_read_word"}
  candidate:u64 = call(request,twenty_four) {"function":"bootcall_read_word"}
  phys_bits:u64 = call(request,thirty_two) {"function":"bootcall_read_word"}
  phase:u64 = call(request,forty) {"function":"bootcall_read_word"}
  status:u64 = call(request,forty_eight) {"function":"bootcall_read_word"}
  idt:u64 = call(descriptor) {"function":"native_disk_init_idt_activate"}
  idt_saved:u32 = call(receipt,zero,idt) {"function":"bootcall_write_word"}
  tss:u64 = call(selector) {"function":"native_disk_init_tss_activate"}
  tss_saved:u32 = call(receipt,eight,tss) {"function":"bootcall_write_word"}
  reloaded:u64 = call(expected,candidate,phys_bits) {"function":"bootcall_reload"}
  reload_saved:u32 = call(receipt,sixteen,reloaded) {"function":"bootcall_write_word"}
  pic:u64 = call() {"function":"native_disk_init_pic_mask_all"}
  pic_saved:u32 = call(receipt,twenty_four,pic) {"function":"bootcall_write_word"}
  stopped:u64 = call(phase,status) {"function":"native_disk_init_stop_report"}
  stop_saved:u32 = call(receipt,thirty_two,stopped) {"function":"bootcall_write_word"}
  copied:u64 = call(request,destination) {"function":"subview_copy_provider"}
  _ = loan.end(receipt)
  _ = loan.end(request)
  first:u64 = bit.xor(idt,tss)
  second:u64 = bit.xor(first,reloaded)
  third:u64 = bit.xor(second,pic)
  fourth:u64 = bit.xor(third,stopped)
  result:u64 = bit.xor(fourth,copied)
  ret(result)
end
fn bootcall_reload(expected:u64,candidate:u64,bits:u64) -> (u64) effects(privilege,trap) entry(start)
block start(expected:u64,candidate:u64,bits:u64)
  result:u64 = call(expected,candidate,bits) {"function":"native_disk_init_cr3_reload"}
  ret(result)
end
fn bootcall_read_word(work:readbuf,at:usize) -> (u64) effects(read,trap) entry(start)
block start(work:readbuf,at:usize)
  bootcall_v147:usize = const() {"value":0}
  bootcall_v148:u64 = const() {"value":0}
  jump loop(work,at,bootcall_v147,bootcall_v148)
block loop(bootcall_loop_work:readbuf,bootcall_loop_at:usize,bootcall_loop_index:usize,bootcall_loop_word:u64)
  bootcall_v149:usize = const() {"value":8}
  bootcall_v150:bool = compare.lt(bootcall_loop_index,bootcall_v149)
  branch bootcall_v150 byte(bootcall_loop_work,bootcall_loop_at,bootcall_loop_index,bootcall_loop_word) done(bootcall_loop_word)
block byte(bootcall_byte_work:readbuf,bootcall_byte_at:usize,bootcall_byte_index:usize,bootcall_byte_word:u64)
  bootcall_v151:usize = int.add.wrap(bootcall_byte_at,bootcall_byte_index)
  bootcall_v152:usize = const() {"value":8}
  bootcall_v153:usize = int.mul.wrap(bootcall_byte_index,bootcall_v152)
  bootcall_v154:u64 = int.cast(bootcall_v153) {"mode":"wrap"}
  bootcall_v155:u8 = buffer.load(bootcall_byte_work,bootcall_v151)
  bootcall_v156:u64 = int.cast(bootcall_v155) {"mode":"wrap"}
  bootcall_v157:u64 = int.shl.checked(bootcall_v156,bootcall_v154)
  bootcall_v158:u64 = bit.or(bootcall_byte_word,bootcall_v157)
  bootcall_v159:usize = const() {"value":1}
  bootcall_v160:usize = int.add.wrap(bootcall_byte_index,bootcall_v159)
  jump loop(bootcall_byte_work,bootcall_byte_at,bootcall_v160,bootcall_v158)
block done(bootcall_done_word:u64)
  ret(bootcall_done_word)
end
fn bootcall_write_word(work:mutbuf,at:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(work:mutbuf,at:usize,value:u64)
  bootcall_v161:usize = const() {"value":0}
  jump loop(work,at,bootcall_v161,value)
block loop(bootcall_loop_work:mutbuf,bootcall_loop_at:usize,bootcall_loop_index:usize,bootcall_loop_word:u64)
  bootcall_v162:usize = const() {"value":8}
  bootcall_v163:bool = compare.lt(bootcall_loop_index,bootcall_v162)
  branch bootcall_v163 byte(bootcall_loop_work,bootcall_loop_at,bootcall_loop_index,bootcall_loop_word) done(bootcall_loop_word)
block byte(bootcall_byte_work:mutbuf,bootcall_byte_at:usize,bootcall_byte_index:usize,bootcall_byte_word:u64)
  bootcall_v164:usize = int.add.wrap(bootcall_byte_at,bootcall_byte_index)
  bootcall_v165:usize = const() {"value":8}
  bootcall_v166:usize = int.mul.wrap(bootcall_byte_index,bootcall_v165)
  bootcall_v167:u64 = int.cast(bootcall_v166) {"mode":"wrap"}
  bootcall_v168:u64 = int.shr.checked(bootcall_byte_word,bootcall_v167)
  bootcall_v169:u8 = int.cast(bootcall_v168) {"mode":"wrap"}
  _ = buffer.store(bootcall_byte_work,bootcall_v164,bootcall_v169)
  bootcall_v170:usize = const() {"value":1}
  bootcall_v171:usize = int.add.wrap(bootcall_byte_index,bootcall_v170)
  jump loop(bootcall_byte_work,bootcall_byte_at,bootcall_v171,bootcall_byte_word)
block done(bootcall_done_word:u64)
  bootcall_v172:u32 = const() {"value":0}
  ret(bootcall_v172)
end
'''


def terminal_source_binding():
    abi_path = ROOT / 'compatibility/disk-init-activation-abi.json'
    abi = json.loads(abi_path.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-activation-abi.v1'
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert set(abi['entries']) == {row[0] for row in TERMINALS.values()}
    rows = {}
    bits = dict(privilege=16, read=2, write=4, trap=8)
    for name, (key, relative, parameters, effects) in TERMINALS.items():
        raw = (ROOT / relative).read_bytes()
        assert raw.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n')
        signature = f'fn f0({parameters}) -> (u64) effects({effects}) entry(start)\n'.encode()
        assert raw.count(signature) == 1
        assert not re.findall(rb'^import ', raw, re.M)
        assert abi['entries'][key] == dict(source=relative, source_sha256=sha(raw),
            native_export='f0', linked_export=name, argument=parameters, result='u64',
            public_symbol_rename_only=True)
        types, result, mask = contract.TERMINALS[name]
        declared = [part.split(':')[1] for part in parameters.split(',')] if parameters else []
        assert [{'u64': 1, 'u16': 10}[typ] for typ in declared] == types
        assert tuple(types) == overlay.PRIVILEGED_IMPORTS[name]
        assert result == overlay.PRIVILEGED_RESULTS[name] == 1
        assert sum(bits[effect] for effect in effects.split(',')) == mask == overlay.PRIVILEGED_EFFECTS[name]
        rows[name] = dict(source=relative, source_sha256=sha(raw), parameters=types,
                         result=result, effects=mask, scalar_words=len(types),
                         native_export='f0', linked_export=name, public_symbol_rename_only=True)
    return dict(profile=PROFILE, activation_abi_sha256=sha(abi_path.read_bytes()),
        terminals=rows, actual_terminal_bodies_bound_here=True,
        privileged_execution_qualified=False, physical_ownership_proved_by_compiler=False,
        runtime_binding_required=True)
def refusals():
    source = probe_source().decode()
    rows = {}
    for profile in ('hepta.hia.program.v8', 'hepta.hia.program.link-scalar.v1',
                    'hepta.hia.program.link-views.v1', 'hepta.hia.program.subviews.v1',
                    'hepta.hia.program.disjoint.v1', 'hepta.hia.program.kernel-tlb.v1',
                    'hepta.hia.program.vmviews.v1', 'hepta.hia.program.userviews.v1',
                    'hepta.hia.program.anoncall.v1', COMPILER_PROFILE):
        rows['wrong-profile-' + profile.split('.')[-2]] = source.replace(PROFILE, profile, 1)
    rows['payload-executable'] = source.replace(' selfhost_elf\n', ' selfhost_exec\n', 1)
    for name, (_, _, parameters, effects) in TERMINALS.items():
        types = [part.split(':')[1] for part in parameters.split(',')] if parameters else []
        def declaration(*, selected=types, result='u64', selected_effects=effects):
            return f'import {name}({",".join(selected)}) -> ({result}) effects({selected_effects})'
        original = declaration()
        assert source.count(original) == 1
        for effect in effects.split(','):
            remaining = ','.join(item for item in effects.split(',') if item != effect)
            rows[name + '-missing-' + effect] = source.replace(original,
                declaration(selected_effects=remaining), 1)
        for effect in ('read', 'write', 'trap'):
            if effect not in effects.split(','):
                rows[name + '-extra-' + effect] = source.replace(original,
                    declaration(selected_effects=effects + ',' + effect), 1)
        for index, typ in enumerate(types):
            wrong = list(types); wrong[index] = 'u32' if typ == 'u64' else 'u64'
            rows[name + '-parameter-' + str(index)] = source.replace(original,
                declaration(selected=wrong), 1)
        if types:
            rows[name + '-arity-short'] = source.replace(original,
                declaration(selected=types[:-1]), 1)
        rows[name + '-arity-long'] = source.replace(original,
            declaration(selected=[*types, 'u64']), 1)
        for result in ('u32', ''):
            rows[name + '-result-' + (result or 'unit')] = source.replace(original,
                declaration(result=result), 1)
        for label, selected in (('duplicate-privilege', effects + ',privilege'),
                                ('allocation', 'alloc,' + effects),
                                ('atomic', 'atomic,' + effects)):
            rows[name + '-' + label] = source.replace(original,
                declaration(selected_effects=selected), 1)
        rows[name + '-unknown-name'] = source.replace(name, name + '_x')
        rows[name + '-same-length-name'] = source.replace(name, name[:-1] + 'X')
    caller = next(line for line in source.splitlines() if line.startswith('fn bootcall_probe('))
    for effect in EFFECTS.split(','):
        remaining = ','.join(item for item in EFFECTS.split(',') if item != effect)
        rows['caller-missing-' + effect] = source.replace(caller,
            caller.replace(EFFECTS, remaining), 1)
    helper = 'fn bootcall_reload(expected:u64,candidate:u64,bits:u64) -> (u64) effects(privilege,trap)'
    rows['transitive-helper-without-privilege'] = source.replace(helper,
        helper.replace('privilege,trap', 'trap'), 1)
    rows['ordinary-transitive-proxy'] = source + '''fn ordinary_proxy(a:mutbuf,b:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(a:mutbuf,b:mutbuf)
  result:u64 = call(a,b) {"function":"bootcall_probe"}
  ret(result)
end
'''
    for name in ('native_disk_init_anon_init', 'native_disk_init_anon_publish',
                 'native_disk_init_anon_zero', 'native_disk_init_vm_frame',
                 'native_disk_init_usercopy', 'native_disk_init_anon_ownership'):
        rows['unadmitted-terminal-' + name] = source.replace('native_disk_init_idt_activate', name)
    anchor = '  descriptor:u64 = call(request,zero) {"function":"bootcall_read_word"}'
    for name, operation in (
            ('raw-cr3-read', '  unauthorized:u64 = x86.cr3.read()'),
            ('raw-rflags-read', '  unauthorized:u64 = x86.rflags.read()'),
            ('raw-idtr-load', '  pointer:u64 = const() {"value":4096}\n  _ = x86.idtr.load(pointer)'),
            ('view-cast-to-address', '  unauthorized:u64 = int.cast(request) {"mode":"wrap"}')):
        rows[name] = source.replace(anchor, operation + '\n' + anchor, 1)
    loan_anchor = '  request:readbuf = borrow.read_range(state,zero,sixty_four)'
    for name, operation in (('buffer-address', 'buffer.address'), ('borrow-address', 'borrow.address')):
        rows[name] = source.replace(loan_anchor,
            f'  unauthorized:u64 = {operation}(state)\n' + loan_anchor, 1)
    rows['overlapping-request-receipt'] = source.replace(
        '  receipt:mutbuf = borrow.mut_range(state,sixty_four,sixty_four)',
        '  receipt:mutbuf = borrow.mut_range(state,forty_eight,sixty_four)', 1)
    for name, invalid in disjoint.refusals().items():
        rows['loan-' + name] = invalid.decode().replace('hepta.hia.program.disjoint.v1', PROFILE, 1)
    assert all(text != source for text in rows.values())
    return {name: text.encode() for name, text in rows.items()}


def arithmetic_source(name):
    """Same scalar signature/effects, solely ordinary arithmetic in the body."""
    ordinal = list(TERMINALS).index(name) + 1
    _, _, parameters, effects = TERMINALS[name]
    pairs = [part.split(':') for part in parameters.split(',')] if parameters else []
    renamed = ','.join(f'a{i}:{typ}' for i, (_, typ) in enumerate(pairs))
    body = [f'  s0:u64 = const() {{"value":{ordinal * 257}}}',
            '  shift32:u64 = const() {"value":32}',
            '  shift63:u64 = const() {"value":63}']
    for index, (_, typ) in enumerate(pairs):
        body += [f'  value{index}:u64 = int.cast(a{index}) {{"mode":"wrap"}}',
                 f'  high{index}:u64 = int.shr.checked(value{index},shift32)',
                 f'  top{index}:u64 = int.shr.checked(value{index},shift63)',
                 f'  folded{index}:u64 = bit.xor(value{index},high{index})',
                 f'  mixed{index}:u64 = bit.xor(folded{index},top{index})',
                 f'  weight{index}:u64 = const() {{"value":{WEIGHTS[index]}}}',
                 f'  weighted{index}:u64 = int.mul.wrap(mixed{index},weight{index})',
                 f'  s{index+1}:u64 = int.add.wrap(s{index},weighted{index})']
    body += [f'  marker:u64 = const() {{"value":{MARKER}}}',
             f'  result:u64 = bit.or(s{len(pairs)},marker)', '  ret(result)']
    result = (f'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
              f'fn f0({renamed}) -> (u64) effects({effects}) entry(start)\n'
              f'block start({renamed})\n' + '\n'.join(body) + '\nend\n').encode()
    assert b'x86.' not in result and b'buffer.' not in result and b'borrow.' not in result
    return result


def arithmetic_result(name, arguments):
    ordinal = list(TERMINALS).index(name) + 1
    wanted = len(contract.TERMINALS[name][0])
    assert len(arguments) == wanted
    value = ordinal * 257
    for argument, weight in zip(arguments, WEIGHTS, strict=False):
        folded = argument ^ (argument >> 32) ^ (argument >> 63)
        value = (value + folded * weight) & MASK
    return value | MARKER
def link_image(directory, caller_raw, provider_raw, terminals):
    """Seal the exact objects while linking; preserve every original byte."""
    directory.mkdir(parents=True, exist_ok=False)
    caller, provider = directory / 'caller.o', directory / 'ordinary.o'
    caller.write_bytes(caller_raw); provider.write_bytes(provider_raw)
    objects = [caller, provider, *(Path(row['path']) for row in terminals.values())]
    hashes = [sha(path.read_bytes()) for path in objects]
    shared = directory / 'linked.so'
    with sealed_objects(objects, hashes) as sealed:
        command = [shutil.which('ld'), '-shared', '-Bsymbolic', '-z', 'noexecstack',
                   '-o', str(shared), *map(str, sealed['paths'])]
        linked = subprocess.run(command, capture_output=True, pass_fds=sealed['descriptors'], timeout=60)
        (directory / 'link.stdout').write_bytes(linked.stdout)
        (directory / 'link.stderr').write_bytes(linked.stderr)
        assert linked.returncode == 0 and not linked.stderr
        verify_originals(objects, sealed['payloads'])
    undefined = subprocess.run([shutil.which('nm'), '-u', str(shared)], capture_output=True, timeout=60)
    (directory / 'undefined.stdout').write_bytes(undefined.stdout)
    (directory / 'undefined.stderr').write_bytes(undefined.stderr)
    assert undefined.returncode == 0 and not undefined.stdout and not undefined.stderr
    binding = contract.linked_binding(caller_raw, shared, imports=IMPORTS, exports=EXPORTS)
    final = contract.elf(shared.read_bytes())
    native = {}
    for name, row in terminals.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        original = contract.elf(raw)
        assert not original['sections'].get('.rela.text', dict(size=0))['size']
        start = final['symbols'][name]['value'] - original['symbols'][name]['value']
        text = original['sections']['.text']['data']
        at = start - final['sections']['.text']['address']
        assert at >= 0 and final['sections']['.text']['data'][at:at + len(text)] == text
        native[name] = dict(object_sha256=sha(raw), text_bytes=len(text), text_sha256=sha(text),
                            linked_text_base=start)
    ordinary = contract.elf(provider_raw)
    assert final['sections']['.hia.abi']['data'] == ordinary['sections']['.hia.abi']['data']
    entry = 'subview_copy_provider'
    start = final['symbols'][entry]['value'] - ordinary['symbols'][entry]['value']
    at = start - final['sections']['.text']['address']
    text = ordinary['sections']['.text']['data']
    assert at >= 0 and final['sections']['.text']['data'][at:at + len(text)] == text
    return shared, dict(caller=binding, terminals=native,
        ordinary_provider_text_sha256=sha(text), ordinary_metadata_preserved=True,
        sealed_object_sha256=hashes, linked_sha256=sha(shared.read_bytes()),
        native_prelink_gate=False)


def terminal_symbol_adaptation(original_raw, renamed_raw, export):
    """Bind objcopy's sole public-name adaptation, including non-code metadata.

    The native kernel producer can emit an empty .rela.text table. GNU objcopy
    may omit that exact nonallocated empty relocation section. No populated,
    executable or allocated section may be removed, added or changed.
    """
    assert export in TERMINALS
    original, altered = contract.elf(original_raw), contract.elf(renamed_raw)
    before, after = original['sections'], altered['sections']
    expected = {'', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text'}
    assert set(before) == expected
    assert original_raw[:16] == renamed_raw[:16]
    for raw in (original_raw, renamed_raw):
        assert raw[:7] == b'\x7fELF\x02\x01\x01'
        assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
        assert struct.unpack_from('<Q', raw, 24)[0] == 0
        assert struct.unpack_from('<I', raw, 48)[0] == 0
        assert struct.unpack_from('<H', raw, 56)[0] == 0
    for raw, parsed in ((original_raw, original), (renamed_raw, altered)):
        assert struct.unpack_from('<H', raw, 52)[0] == 64
        assert struct.unpack_from('<H', raw, 60)[0] == len(parsed['sections'])
        assert all(len(row['data']) == row['size'] for row in parsed['sections'].values())
        assert not any(row['size'] and row['flags'] & 2 and name != '.text'
                       for name, row in parsed['sections'].items())
    removed, added = set(before) - set(after), set(after) - set(before)
    diagnostic = dict(removed=sorted(removed), added=sorted(added),
        before={name: {key: row[key] for key in ('index','type','flags','size','link','info','alignment','stride')}
                for name, row in before.items()},
        after={name: {key: row[key] for key in ('index','type','flags','size','link','info','alignment','stride')}
               for name, row in after.items()})
    assert not added and removed <= {'.rela.text'}, diagnostic
    for name in removed:
        row = before[name]
        assert (row['type'], row['flags'], row['address'], row['size'], row['alignment'], row['stride']) == (
            4, 0, 0, 0, 8, 24), diagnostic
        assert row['data'] == b'' and row['link'] == before['.symtab']['index']
        assert row['info'] == before['.text']['index']
    for parsed in (original, altered):
        assert all(row['size'] == 0 and row['data'] == b''
                   for row in parsed['sections'].values() if row['type'] in (4, 9))
    def section_name(parsed, index):
        rows = [name for name, row in parsed['sections'].items() if row['index'] == index]
        assert len(rows) == 1
        return rows[0]
    def header(parsed, row):
        return dict(type=row['type'], flags=row['flags'], address=row['address'],
            alignment=row['alignment'], stride=row['stride'],
            link=section_name(parsed, row['link']) if row['link'] else '',
            info=section_name(parsed, row['info']) if row['type'] in (4, 9) else row['info'])
    mutable_tables = {'.symtab', '.strtab', '.shstrtab'}
    section_rows = {}
    for name in sorted(set(before) & set(after)):
        left, right = before[name], after[name]
        assert header(original, left) == header(altered, right), (name, diagnostic)
        if name not in mutable_tables:
            assert left['size'] == right['size'] and left['data'] == right['data'], name
        elif name == '.symtab':
            assert left['type'] == right['type'] == 2 and left['size'] == right['size']
        else:
            assert left['type'] == right['type'] == 3 and not left['flags'] and not right['flags']
        section_rows[name] = dict(**header(original, left), original_bytes=left['size'],
            renamed_bytes=right['size'], original_payload_sha256=sha(left['data']),
            renamed_payload_sha256=sha(right['data']), payload_unchanged=left['data'] == right['data'])
    allocated = {
        name: {key: row[key] for key in ('type', 'flags', 'address', 'size', 'alignment', 'stride', 'data')}
        for name, row in before.items() if row['flags'] & 6}
    assert allocated == {
        name: {key: row[key] for key in ('type', 'flags', 'address', 'size', 'alignment', 'stride', 'data')}
        for name, row in after.items() if row['flags'] & 6}
    text = before['.text']['data']
    assert text and before['.text']['type'] == after['.text']['type'] == 1
    assert before['.text']['flags'] == after['.text']['flags'] == 6
    for parsed in (original, altered):
        for table, expected_names in (
                ('.strtab', {row['name'] for row in parsed['records'] if row['name']}),
                ('.shstrtab', {name for name in parsed['sections'] if name})):
            data = parsed['sections'][table]['data']
            assert data[:1] == data[-1:] == b'\0'
            names = data[1:-1].split(b'\0') if len(data) > 1 else []
            assert all(names) and len(names) == len(set(names))
            assert {name.decode() for name in names} == expected_names
        assert parsed['sections']['.symtab']['stride'] == 24
        assert parsed['sections']['.symtab']['size'] == 24 * len(parsed['records'])
    def canonical_symbols(parsed, rename):
        rows = []
        for row in parsed['records']:
            name = export if rename and row['name'] == 'f0' else row['name']
            section = section_name(parsed, row['section']) if row['section'] < len(parsed['sections']) else str(row['section'])
            rows.append((name, row['info'], row['other'], section, row['value'], row['size']))
        return rows
    assert canonical_symbols(original, True) == canonical_symbols(altered, False), diagnostic
    for parsed, name in ((original, 'f0'), (altered, export)):
        assert {n for n, row in parsed['symbols'].items() if row['info'] >> 4 == 1} == {name}
        entry = parsed['symbols'][name]
        assert sum(row['name'] == name for row in parsed['records']) == 1
        assert entry['info'] == 18 and entry['other'] == 0
        assert entry['section'] == parsed['sections']['.text']['index']
        assert 0 <= entry['value'] < len(text) and entry['value'] + entry['size'] <= len(text)
        assert all(row['section'] for row in parsed['symbols'].values() if row['info'] >> 4 in (1, 2))
    return dict(export=export, raw_object_sha256=sha(original_raw),
        object_sha256=sha(renamed_raw), text_bytes=len(text), text_sha256=sha(text),
        entry_offset=original['symbols']['f0']['value'], relocations=0,
        removed_empty_nonallocated_sections=sorted(removed), added_sections=[],
        all_allocated_and_executable_sections_preserved=True,
        complete_symbol_semantics_preserved_except_public_name=True,
        non_symbol_and_string_section_payloads_preserved=True, section_bindings=section_rows,
        public_symbol_rename_only=True, whole_original_text_preserved=True)


def terminal_symbol_adaptation_controls(directory, original_raw, renamed_raw, export):
    """Reject data-only corruptions; no changed object is loaded or executed."""
    directory.mkdir(parents=True, exist_ok=False)
    original, altered = contract.elf(original_raw), contract.elf(renamed_raw)
    baseline = terminal_symbol_adaptation(original_raw, renamed_raw, export)
    assert '.rela.text' in original['sections']
    def header(raw, parsed, name, field):
        start = struct.unpack_from('<Q', raw, 40)[0]
        return start + 64 * parsed['sections'][name]['index'] + field
    def symbol(raw, parsed, name, field):
        indices = [index for index, row in enumerate(parsed['records']) if row['name'] == name]
        assert len(indices) == 1
        return parsed['sections']['.symtab']['offset'] + 24 * indices[0] + field
    def changed(name, side, at, replacement):
        raw = original_raw if side == 'original' else renamed_raw
        assert 0 <= at < at + len(replacement) <= len(raw)
        assert raw[at:at + len(replacement)] != replacement
        return name, side, at, replacement
    cases = []
    def add(name, side, at, replacement):
        cases.append(changed(name, side, at, replacement))
    text = altered['sections']['.text']
    for label, at in (('first', text['offset']), ('last', text['offset'] + text['size'] - 1)):
        add('text-' + label + '-byte', 'renamed', at, bytes([renamed_raw[at] ^ 1]))
    for label, field, fmt, value in (
            ('writable', 8, '<Q', text['flags'] | 1),
            ('alignment', 48, '<Q', text['alignment'] * 2),
            ('type', 4, '<I', 8), ('address', 16, '<Q', 16)):
        add('text-' + label, 'renamed', header(renamed_raw, altered, '.text', field),
            struct.pack(fmt, value))
    entry = altered['symbols'][export]
    for label, field, fmt, value in (
            ('value', 8, '<Q', entry['value'] + 1), ('size', 16, '<Q', entry['size'] + 1),
            ('type', 4, '<B', 0x11), ('visibility', 5, '<B', 2)):
        add('public-symbol-' + label, 'renamed', symbol(renamed_raw, altered, export, field),
            struct.pack(fmt, value))
    local = [index for index, row in enumerate(altered['records'])
             if not row['name'] and row['info'] == 3 and row['section'] == text['index']]
    assert len(local) == 1
    add('local-section-symbol-value', 'renamed',
        altered['sections']['.symtab']['offset'] + 24 * local[0] + 8, struct.pack('<Q', 1))
    for label, value in (('allocated', 2), ('executable', 4)):
        add('stack-note-' + label, 'renamed',
            header(renamed_raw, altered, '.note.GNU-stack', 8), struct.pack('<Q', value))
    strings = altered['sections']['.strtab']
    add('symbol-string-terminator', 'renamed', strings['offset'] + strings['size'] - 1, b'X')
    names = altered['sections']['.shstrtab']
    at = names['data'].index(b'.note.GNU-stack') + len(b'.note.GNU-stack') - 1
    add('unexpected-section-name', 'renamed', names['offset'] + at, b'Q')
    for label, field, fmt, value in (
            ('nonempty', 32, '<Q', 24), ('allocated', 8, '<Q', 2),
            ('target', 44, '<I', 0), ('symbol-table', 40, '<I', 0),
            ('stride', 56, '<Q', 16), ('alignment', 48, '<Q', 4), ('type', 4, '<I', 9)):
        add('removed-relocation-' + label, 'original',
            header(original_raw, original, '.rela.text', field), struct.pack(fmt, value))
    assert len(cases) == 22 and len({row[0] for row in cases}) == 22
    rows = []
    for name, side, at, replacement in cases:
        changed_original, changed_renamed = bytearray(original_raw), bytearray(renamed_raw)
        target = changed_original if side == 'original' else changed_renamed
        target[at:at + len(replacement)] = replacement
        left, right = bytes(changed_original), bytes(changed_renamed)
        first, second = directory / (name + '-original.o'), directory / (name + '-renamed.o')
        first.write_bytes(left); second.write_bytes(right)
        try:
            terminal_symbol_adaptation(first.read_bytes(), second.read_bytes(), export)
        except (AssertionError, ValueError, KeyError, IndexError, struct.error) as error:
            row = dict(name=name, side=side, offset=at, replacement_hex=replacement.hex(),
                original_sha256=sha(left), renamed_sha256=sha(right), rejected=True,
                rejection_type=type(error).__name__, rejection_message_sha256=sha(str(error).encode()),
                loaded_or_executed=False)
        else:
            raise AssertionError('symbol adaptation accepted corruption: ' + name)
        assert first.read_bytes() == left and second.read_bytes() == right
        rows.append(row)
    saved = directory / 'controls.json'
    saved.write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n')
    assert json.loads(saved.read_bytes()) == rows
    for row in json.loads(saved.read_bytes()):
        left = (directory / (row['name'] + '-original.o')).read_bytes()
        right = (directory / (row['name'] + '-renamed.o')).read_bytes()
        assert sha(left) == row['original_sha256'] and sha(right) == row['renamed_sha256']
        changed = bytearray(original_raw if row['side'] == 'original' else renamed_raw)
        replacement = bytes.fromhex(row['replacement_hex'])
        changed[row['offset']:row['offset'] + len(replacement)] = replacement
        assert left == (bytes(changed) if row['side'] == 'original' else original_raw)
        assert right == (bytes(changed) if row['side'] == 'renamed' else renamed_raw)
        try:
            terminal_symbol_adaptation(left, right, export)
        except (AssertionError, ValueError, KeyError, IndexError, struct.error) as error:
            assert type(error).__name__ == row['rejection_type']
            assert sha(str(error).encode()) == row['rejection_message_sha256']
        else:
            raise AssertionError('saved symbol corruption was not rejected: ' + row['name'])
    assert terminal_symbol_adaptation(original_raw, renamed_raw, export) == baseline
    return dict(static_corruptions_rejected=22, controls=rows,
        complete_saved_objects_reread=True, original_positive_binding_reread=True,
        mutated_object_executions=0, guest_executions=0)


def build_terminals(directory, paths, *, actual):
    directory.mkdir(parents=True, exist_ok=False)
    result = {}
    for name, (_, relative, _, _) in TERMINALS.items():
        source = (ROOT / relative).read_bytes() if actual else arithmetic_source(name)
        raw, first = compile_one(directory, name + '-first', paths['kernel'], source, accepted=True)
        repeat, second = compile_one(directory, name + '-repeat', paths['kernel'], source, accepted=True)
        assert raw == repeat
        named = directory / (name + '.o')
        renamed = subprocess.run([shutil.which('objcopy'), '--redefine-sym', 'f0=' + name,
            str(directory / (name + '-first.o')), str(named)], capture_output=True, timeout=60)
        (directory / (name + '-rename.stdout')).write_bytes(renamed.stdout)
        (directory / (name + '-rename.stderr')).write_bytes(renamed.stderr)
        assert renamed.returncode == 0 and not renamed.stdout and not renamed.stderr
        renamed_raw = named.read_bytes()
        assert (directory / (name + '-first.o')).read_bytes() == raw
        assert (directory / (name + '-repeat.o')).read_bytes() == raw
        adaptation = terminal_symbol_adaptation(raw, renamed_raw, name)
        result[name] = dict(path=str(named), object_sha256=sha(named.read_bytes()),
            raw_object_sha256=sha(raw), source_sha256=sha(source), compiles=[first, second],
            identical_compiles=2, public_symbol_rename_only=True, symbol_adaptation=adaptation,
            actual_privileged_body=actual, executed_on_host=False)
    return result


def transport_controls():
    return (
        ('swapped-cr3-arguments',
         '  result:u64 = call(expected,candidate,bits) {"function":"native_disk_init_cr3_reload"}',
         '  result:u64 = call(candidate,expected,bits) {"function":"native_disk_init_cr3_reload"}'),
        ('narrowed-tss-selector',
         '  selector:u16 = int.cast(selector_word) {"mode":"wrap"}',
         '  selector_low:u8 = int.cast(selector_word) {"mode":"wrap"}\n'
         '  selector:u16 = int.cast(selector_low) {"mode":"wrap"}'),
        ('truncated-idt-result',
         '  idt:u64 = call(descriptor) {"function":"native_disk_init_idt_activate"}',
         '  idt_wide:u64 = call(descriptor) {"function":"native_disk_init_idt_activate"}\n'
         '  idt_low:u32 = int.cast(idt_wide) {"mode":"wrap"}\n'
         '  idt:u64 = int.cast(idt_low) {"mode":"wrap"}'),
        ('discarded-pic-result',
         '  third:u64 = bit.xor(second,pic)', '  third:u64 = bit.or(second,second)'),
        ('shifted-receipt-view',
         '  receipt:mutbuf = borrow.mut_range(state,sixty_four,sixty_four)',
         '  seventy_two:usize = const() {"value":72}\n'
         '  receipt:mutbuf = borrow.mut_range(state,seventy_two,sixty_four)'),
        ('discarded-full-return', '  ret(result)\nend\nfn bootcall_reload',
         '  discarded:u64 = const() {"value":0}\n  ret(discarded)\nend\nfn bootcall_reload'),
    )


def transport_expected(state, output):
    values = struct.unpack_from('<7Q', state)
    args = ((values[0],), (values[1] & 0xffff,), values[2:5], (), values[5:7])
    results = [arithmetic_result(name, arguments)
               for name, arguments in zip(TERMINALS, args, strict=True)]
    after = bytearray(state)
    for index, value in enumerate(results):
        struct.pack_into('<Q', after, 64 + index * 8, value)
    copied = min(64, len(output))
    destination = state[:copied] + output[copied:]
    answer = 64 + 3 * len(output)
    for value in results:
        answer ^= value
    return answer, bytes(after), destination, results


def transport(directory, paths, caller_raw, provider_raw):
    directory.mkdir()
    terminals = build_terminals(directory / 'arithmetic-terminals', paths, actual=False)
    representative = 'native_disk_init_idt_activate'
    adaptation_controls = terminal_symbol_adaptation_controls(directory / 'symbol-adaptation-controls',
        (directory / 'arithmetic-terminals' / (representative + '-first.o')).read_bytes(),
        Path(terminals[representative]['path']).read_bytes(), representative)
    shared, binding = link_image(directory / 'production', caller_raw, provider_raw, terminals)
    retained = []
    def load(path, raw, expected_binding):
        assert contract.linked_binding(raw, path, imports=IMPORTS, exports=EXPORTS) == expected_binding['caller']
        library = C.CDLL(str(path)); function = library.bootcall_probe
        function.argtypes = [C.c_void_p, C.c_size_t] * 2; function.restype = C.c_uint64
        parsed = contract.elf(path.read_bytes())
        section = parsed['sections']['.text']
        base_address = C.cast(function, C.c_void_p).value - parsed['symbols']['bootcall_probe']['value']
        def verify_loaded():
            assert C.string_at(base_address + section['address'], section['size']) == section['data']
        verify_loaded()
        retained.append((library, verify_loaded, path, sha(path.read_bytes())))
        return function
    function = load(shared, caller_raw, binding)
    vectors = (
        (0, 0, 0, 0, 0, 0, 0),
        (1, 0x10020, 3, 5, 7, 11, 13),
        (MASK, MASK, MASK - 1, 1 << 63, 52, MASK - 21, MASK - 7),
        (0xfedcba9876543210, 0x123456789abcbeef, 0x1111222233334444,
         0x5555666677778888, 32, 0x8000000100000007, 0x3333444455556666),
    )
    rows = []
    def execute(label, selected, state, output, *, changed=False):
        expected, after, destination, results = transport_expected(state, output)
        a, b = base.Guarded(state, 0x91), base.Guarded(output, 0x37)
        ranges = sorted((C.addressof(root.storage), C.addressof(root.storage) + len(root.storage))
                        for root in (a, b))
        assert ranges[0][1] <= ranges[1][0]
        actual = int(selected(a.pointer, a.size, b.pointer, b.size))
        observed = (a.read(), b.read())
        equal = actual == expected and observed == (after, destination)
        assert equal is not changed, (label, actual, expected)
        row = dict(name=label, compiled_control=changed, normal_return=True,
            before_state_hex=state.hex(), before_destination_hex=output.hex(),
            after_state_hex=observed[0].hex(), after_destination_hex=observed[1].hex(),
            actual=actual, expected=expected, expected_terminal_results=results,
            root_bytes=len(state) + len(output), guard_bytes=128,
            before_guards_hex=[a.guard.hex(), b.guard.hex()],
            after_guarded_hex=[a.storage.raw.hex(), b.storage.raw.hex()],
            allocation_ranges=[list(interval) for interval in ranges])
        rows.append(row)
        return row
    for index, vector in enumerate(vectors):
        for size in (0, 1, 7, 31, 64, 97):
            state = bytearray((index * 43 + offset * 19 + 101) & 255 for offset in range(192))
            struct.pack_into('<7Q', state, 0, *vector)
            destination = bytes((index * 31 + offset * 37 + 17) & 255 for offset in range(size))
            row = execute(f'production-{index}-{size}', function, bytes(state), destination)
            assert row['actual'] & (1 << 63) and row['actual'] & (1 << 32)
    assert len(rows) == 24
    changed_callers = []
    source = probe_source()
    for name, old, new in transport_controls():
        assert source.count(old.encode()) == 1 and old != new
        changed_source = source.replace(old.encode(), new.encode(), 1)
        child = directory / ('control-' + name); child.mkdir()
        raw, first = compile_one(child, 'caller-first', paths['compiler'], changed_source, accepted=True)
        repeat, second = compile_one(child, 'caller-repeat', paths['compiler'], changed_source, accepted=True)
        assert raw == repeat
        inspected = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
        changed, changed_binding = link_image(child / 'linked', raw, provider_raw, terminals)
        call = load(changed, raw, changed_binding)
        state = bytearray((offset * 41 + 73) & 255 for offset in range(192))
        struct.pack_into('<7Q', state, 0, *vectors[-1])
        output = bytes((offset * 17 + 91) & 255 for offset in range(97))
        observed = execute(name, call, bytes(state), output, changed=True)
        changed_callers.append(dict(name=name, compiles=[first, second], abi=inspected,
            binding=changed_binding, normal_return=observed['normal_return'],
            detected=True, original_signature_preserved=True))
    assert len(rows) == 30 and len(changed_callers) == 6
    trace = directory / 'observations.json'
    trace.write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n')
    saved = json.loads(trace.read_bytes())
    assert saved == rows
    for row in saved:
        before = bytes.fromhex(row['before_state_hex'])
        output = bytes.fromhex(row['before_destination_hex'])
        expected, after, destination, values = transport_expected(before, output)
        observed = (bytes.fromhex(row['after_state_hex']), bytes.fromhex(row['after_destination_hex']))
        assert row['expected'] == expected and row['expected_terminal_results'] == values
        assert (row['actual'] == expected and observed == (after, destination)) is not row['compiled_control']
        for raw, body, guard_hex in zip(row['after_guarded_hex'], observed, row['before_guards_hex'], strict=True):
            guard = bytes.fromhex(guard_hex)
            assert bytes.fromhex(raw) == guard + body + guard and len(guard) == 32
        ranges = row['allocation_ranges']
        assert len(ranges) == 2 and ranges == sorted(ranges) and ranges[0][1] <= ranges[1][0]
    for library, reread, path, digest in retained:
        reread()
        assert sha(path.read_bytes()) == digest
    assert contract.linked_binding(caller_raw, shared, imports=IMPORTS, exports=EXPORTS) == binding['caller']
    for row in terminals.values():
        assert sha(Path(row['path']).read_bytes()) == row['object_sha256']
    return dict(native_probe_calls=24, compiled_control_calls=6, symbol_adaptation_controls=adaptation_controls,
        admitted_arithmetic_terminal_calls=120, compiled_control_arithmetic_terminal_calls=30,
        actual_privileged_terminal_calls=0, exact_root_bytes_compared=sum(row['root_bytes'] for row in rows[:24]),
        guard_bytes_checked=128*24, control_root_bytes_compared=sum(row['root_bytes'] for row in rows[24:]),
        control_guard_bytes_checked=128*6, compiled_normal_return_controls=changed_callers,
        compiled_test_doubles={name: {key: row[key] for key in
            ('object_sha256','raw_object_sha256','source_sha256','compiles','identical_compiles','public_symbol_rename_only','symbol_adaptation')}
            for name,row in terminals.items()},
        linked_binding=binding, complete_saved_roots_replayed=True, replay_native_calls_added=0,
        all_loaded_text_reread=True, full_u64_result_high_bits_preserved=True,
        u16_selector_width_checked=True, scalar_high_bits_folded_into_observable_low_bits=True,
        test_doubles_are_not_activation_or_io=True)


def real_terminal_link(directory, paths, caller_raw, provider_raw):
    """Compare actual terminal text without loading the resulting library."""
    directory.mkdir()
    terminals = build_terminals(directory / 'actual-terminals', paths, actual=True)
    shared, binding = link_image(directory / 'static-link', caller_raw, provider_raw, terminals)
    return dict(terminals={name: {key: row[key] for key in
        ('object_sha256','raw_object_sha256','source_sha256','compiles','identical_compiles','public_symbol_rename_only','symbol_adaptation')}
        for name,row in terminals.items()}, linked_binding=binding,
        linked_sha256=sha(shared.read_bytes()), entire_original_terminal_text_bound=True,
        actual_privileged_terminal_calls=0, linked_image_loaded_on_host=False)


def qualify(directory, paths):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=False)
    paths = {name: Path(value).resolve() for name, value in paths.items()}
    report = dict(schema='heptakernel.bootcall-qualification.v1', status='FAIL',
        guest_executions=0, actual_privileged_terminal_calls=0, source_refusals=[],
        old_profile_objects={}, capacity_cases=[], ordinary_native_gate_unchanged=True,
        unified_mixed_gate_qualified=False, physical_ownership_proved=False,
        raw_privileged_operations_admitted=False, address_extraction_admitted=False,
        full_linux_acceptance='HOLD')
    def save():
        (directory/'report.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    try:
        source = probe_source()
        first, a = compile_one(directory, 'probe', paths['compiler'], source, accepted=True)
        second, b = compile_one(directory, 'probe-repeat', paths['compiler'], source, accepted=True)
        assert first == second
        report.update(probe=contract.inspect_object(first, imports=IMPORTS, exports=EXPORTS),
            identical_probe_compiles=[a,b], terminal_source_binding=terminal_source_binding())
        save()
        for name, invalid in refusals().items():
            _, row = compile_one(directory, 'refuse-'+name, paths['compiler'], invalid, accepted=False)
            report['source_refusals'].append(row)
        for name in ('bridge','kernel','views','subviews','disjoint','core','vmviews','userviews','anoncall'):
            _, row = compile_one(directory, 'old-compiler-refuses-'+name, paths[name], source, accepted=False)
            report['source_refusals'].append(row)
        for name, older_source in (('vmviews',base.probe_source()), ('anoncall',old_anoncall.probe_source())):
            _, row = compile_one(directory, 'new-compiler-refuses-'+name, paths['compiler'],
                                 older_source, accepted=False)
            report['source_refusals'].append(row)
        effect_orders = [
            (EFFECTS, 'read,privilege,write,trap'),
            (EFFECTS, 'read,write,privilege,trap'),
            (EFFECTS, 'trap,write,read,privilege'),
            ('privilege,read,trap', 'trap,read,privilege'),
            ('privilege,trap', 'trap,privilege'),
        ]
        report['effect_orders'] = []
        for before, after in effect_orders:
            changed, row = compile_one(directory, 'effect-order-'+str(len(report['effect_orders'])),
                paths['compiler'], source.replace(before.encode(), after.encode()), accepted=True)
            assert changed == first
            report['effect_orders'].append(row)
        for name, relative, profile in OLD_SOURCES:
            original = (ROOT/relative).read_bytes()
            old, a = compile_one(directory, name+'-old', paths[profile], original, accepted=True)
            new, b = compile_one(directory, name+'-new', paths['compiler'], original, accepted=True)
            assert old == new
            report['old_profile_objects'][name] = dict(source=relative, source_sha256=sha(original),
                object_sha256=sha(new),old=a,new=b)
        old_image, row = compile_one(directory,'old-disjoint-self-rebuild',paths['compiler'],
            paths['disjoint_source'].read_bytes(),accepted=True)
        assert old_image == paths['disjoint'].read_bytes()
        report['old_disjoint_self_rebuild'] = row
        older, receipt = compile_one(directory,'released-anoncall-probe',paths['anoncall'],
            old_anoncall.probe_source(),accepted=True)
        old_lock = json.loads((ROOT/'compatibility/hia-anoncall/toolchain-lock.json').read_bytes())
        assert sha(older) == old_lock['qualification']['probe']['object_sha256']
        report['released_anoncall_probe'] = receipt
        save()
        limit = overlay.COMPILER_INSTRUCTIONS
        cases = [('new-payload','compiler',PROFILE,8192,False),
                 ('old-payload','compiler','hepta.hia.program.disjoint.v1',8192,False),
                 ('new-compiler','compiler',COMPILER_PROFILE,limit,True),
                 ('bridge-new','bridge',COMPILER_PROFILE,limit,True)]
        for profile in ('hepta.hia.link-compiler.v1','hepta.hia.view-link-compiler.v1',
                        'hepta.hia.subview-compiler.v1','hepta.hia.disjoint-compiler.v1'):
            cases.append((profile.split('.')[-2],'compiler',profile,10000,True))
        for name, selected, profile, bound, executable in cases:
            for count, accepted in ((bound,True),(bound+1,False)):
                _, row = compile_one(directory,'capacity-'+name+'-'+str(count),paths[selected],
                    base.pressure_source(count,profile=profile,executable=executable),accepted=accepted)
                report['capacity_cases'].append(dict(row,profile=profile,instructions=count,accepted=accepted))
        provider_source = subviews.copy_provider()
        provider,a = compile_one(directory,'ordinary-provider-old',paths['views'],provider_source,accepted=True)
        changed,b = compile_one(directory,'ordinary-provider-new',paths['compiler'],provider_source,accepted=True)
        assert provider == changed
        report['old_profile_objects']['copy-provider'] = dict(source='authored-copy-fixture',
            source_sha256=sha(provider_source),object_sha256=sha(provider),old=a,new=b)
        scalar, old = compile_one(directory,'scalar-provider-old',paths['views'],SCALAR_PROVIDER,accepted=True)
        observed, new = compile_one(directory,'scalar-provider-new',paths['compiler'],SCALAR_PROVIDER,accepted=True)
        assert scalar == observed
        report['old_profile_objects']['scalar-provider'] = dict(source='authored-scalar-fixture',
            source_sha256=sha(SCALAR_PROVIDER),object_sha256=sha(scalar),old=old,new=new)
        identifier = views.module('privilege',['readbuf'],'u64',
            '  length:usize = buffer.len(a0)\n  answer:u64 = int.cast(length) {"mode":"wrap"}\n  ret(answer)\n',
            effects='read').replace(b'a0',b'privilege')
        before, old = compile_one(directory,'old-identifier-old',paths['views'],identifier,accepted=True)
        after, new = compile_one(directory,'old-identifier-new',paths['compiler'],identifier,accepted=True)
        assert before == after
        report['old_profile_objects']['old-privilege-identifier'] = dict(source='authored-old-identifier',
            source_sha256=sha(identifier),object_sha256=sha(after),old=old,new=new)
        records = views.abi_records(directory/'ordinary-provider-new.o')
        report['ordinary_provider_binding'] = contract.bind_ordinary_providers(report['probe'],records)
        report['transport'] = transport(directory/'transport',paths,first,provider)
        report['actual_terminal_static_link'] = real_terminal_link(
            directory/'actual-terminal-link',paths,first,provider)
        with patch.multiple(base,contract=contract,IMPORTS=IMPORTS,EXPORTS=EXPORTS):
            report['metadata_controls'] = base.metadata_controls(first)
        save()
        formatted,_ = compile_one(directory,'new-format-only-provider',paths['compiler'],
            provider_source.replace(b'hepta.hia.program.link-views.v1',PROFILE.encode(),1),accepted=True)
        assert contract.elf(formatted)['sections']['.text']['data'] == contract.elf(provider)['sections']['.text']['data']
        gate_dir = directory/'ordinary-gate'; gate_dir.mkdir()
        library,gate,gate_receipt = load_gate(gate_dir,paths['core'])
        observations = []
        for name,objects,accepted in [
                ('ordinary-provider',[provider],True),
                ('new-format-without-imports',[formatted],False),
                ('privileged-probe',[first],False)]:
            payload = views.bundle(objects); code,answer,workspace = gate_call(gate,payload)
            for suffix,data in [('input',payload),('output',answer),('workspace',workspace)]:
                (gate_dir/(name+'.'+suffix)).write_bytes(data)
            assert (code == 0) == accepted
            if not accepted: assert answer == b'\xa5'*256
            observations.append(dict(name=name,code=code,input_sha256=sha(payload),
                                     output_sha256=sha(answer),workspace_sha256=sha(workspace)))
        assert terminal_source_binding() == report['terminal_source_binding']
        report.update(status='PASS',ordinary_gate=gate_receipt,gate_observations=observations,
            compiler_source_refusals=len(report['source_refusals']),
            capacity_refusals=sum(not row['accepted'] for row in report['capacity_cases']),
            old_profile_objects_byte_identical=len(report['old_profile_objects']),
            old_disjoint_compiler_byte_identical=True, released_anoncall_probe_byte_identical=True,
            old_payload_limit=8192,new_payload_limit=8192,old_compiler_source_limit=10000,
            released_anoncall_source_limit=10240,new_compiler_source_limit=limit)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir',
                 'disjoint-compiler-dir','vm-views-compiler-dir','user-views-compiler-dir',
                 'anoncall-compiler-dir','core-compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args = parser.parse_args()
    import bootstrap_hia_bootcall as bootstrap
    selected = bootstrap.validate_compiler(args.compiler_dir)
    paths = dict(compiler=args.compiler_dir/'compiler-rebuilt-2',bridge=args.compiler_dir/'bridge/compiler-rebuilt',
        kernel=args.kernel_compiler_dir/'compiler-rebuilt-2',views=args.views_compiler_dir/'compiler-rebuilt-2',
        subviews=args.subviews_compiler_dir/'compiler-rebuilt-2',disjoint=args.disjoint_compiler_dir/'compiler-rebuilt-2',
        disjoint_source=args.disjoint_compiler_dir/'candidate/candidate-self.hepta',core=args.core_compiler,
        vmviews=args.vm_views_compiler_dir/'compiler-rebuilt-2',
        userviews=args.user_views_compiler_dir/'compiler-rebuilt-2',
        anoncall=args.anoncall_compiler_dir/'compiler-rebuilt-2')
    before = bootstrap.identities(); report = qualify(args.output,paths)
    assert before == bootstrap.identities() and selected == bootstrap.validate_compiler(args.compiler_dir)
    print(json.dumps(dict(status=report['status'],compiler_source_refusals=report['compiler_source_refusals'],
        native_probe_calls=report['transport']['native_probe_calls'],
        compiled_transport_controls=report['transport']['compiled_control_calls'],
        static_symbol_adaptation_controls=report['transport']['symbol_adaptation_controls']['static_corruptions_rejected']),sort_keys=True))


if __name__ == '__main__':
    main()
