#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify TLS-call transport using ordinary allocated memory and arithmetic doubles.

No real TLS or usercopy provider is host-loaded. Refusal sources are compiled,
never executed. This observer does not qualify a kernel owner or syscall route.
"""
from __future__ import annotations

import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS-call transport requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import tlscall_contract as contract
import hia_link_views_support as views
import hia_link_subviews_support as subviews
import hia_link_disjoint_support as disjoint
import check_disk_init_boot_stack as stack
from hia_object_snapshot import sealed_objects, verify_originals

SCHEMA = 'heptakernel.hia-tlscall-normal-transport.v1'
MASK = (1 << 64) - 1
MARKER = (1 << 63) | (1 << 32)
WEIGHTS = (1, 3, 7, 11, 13, 17)
TERMINALS = contract.TERMINALS
IMPORTS = {name: (params, result, effects, 1)
           for name, (params, result, effects) in TERMINALS.items()}
IMPORTS['subview_copy_provider'] = ([6, 7], 1, 14, 1)
EXPORTS = {'tlscall_probe': ([7, 1, 1], 1, 62, 0)}
OLD_SOURCES = (
    ('map-model', 'src/guest_anon_map.hepta', 'core'),
    ('write-preflight', 'src/x86_vfs_write_preflight.hepta', 'views'),
    ('write-commit', 'src/x86_vfs_write_commit.hepta', 'subviews'),
    ('pmm-coordinator', 'src/disk_init_pmm.hepta', 'disjoint'),
    ('user-memory-claim', 'src/disk_init_user_memory_claim.hepta', 'disjoint'),
)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def inventory(directory):
    return {str(p.relative_to(directory)): dict(bytes=p.stat().st_size, sha256=sha(p.read_bytes()))
            for p in sorted(directory.rglob('*')) if p.is_file() and p != directory/'report.json'}


def probe_source():
    body = '''hia-asm.v1 hepta.hia.program.tlscall.v1 selfhost_elf
exports(tlscall_probe)
import native_x86_tls_snapshot(mutbuf) -> (u64) effects(privilege,write,trap)
import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64) -> (u64) effects(atomic,privilege,read,write,trap)
import native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)
import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn tlscall_probe(state:mutbuf,option_word:u64,desired:u64) -> (u64) effects(atomic,privilege,read,write,trap) entry(start)
block start(state:mutbuf,option_word:u64,desired:u64)
  size:usize = buffer.len(state)
  exact:usize = const() {"value":1024}
  shape:bool = compare.eq(size,exact)
  branch shape run(state,option_word,desired) invalid()
block invalid()
  bad:u64 = const() {"value":18446744073709551594}
  ret(bad)
block run(root:mutbuf,raw_option:u64,value:u64)
  at160:usize = const() {"value":160}
  bytes32:usize = const() {"value":32}
  snapshot:mutbuf = borrow.mut_range(root,at160,bytes32)
  observed:u64 = call(snapshot) {"function":"native_x86_tls_snapshot"}
  _ = loan.end(snapshot)
  at0:usize = const() {"value":0}
  at32:usize = const() {"value":32}
  bytes128:usize = const() {"value":128}
  expected:readbuf = borrow.read_range(root,at0,bytes32)
  receipt:mutbuf = borrow.mut_range(root,at32,bytes128)
  option:u32 = int.cast(raw_option) {"mode":"wrap"}
  committed:u64 = call(expected,receipt,option,value) {"function":"native_x86_tls_set_commit"}
  _ = loan.end(receipt)
  _ = loan.end(expected)
  at192:usize = const() {"value":192}
  bytes64:usize = const() {"value":64}
  at256:usize = const() {"value":256}
  bytes192:usize = const() {"value":192}
  at448:usize = const() {"value":448}
  bytes256:usize = const() {"value":256}
  request:readbuf = borrow.read_range(root,at192,bytes64)
  plan:readbuf = borrow.read_range(root,at256,bytes192)
  work:mutbuf = borrow.mut_range(root,at448,bytes256)
  transferred:u64 = call(request,plan,work) {"function":"native_disk_init_usercopy"}
  _ = loan.end(work)
  _ = loan.end(plan)
  _ = loan.end(request)
  at704:usize = const() {"value":704}
  at736:usize = const() {"value":736}
  source:readbuf = borrow.read_range(root,at704,bytes32)
  destination:mutbuf = borrow.mut_range(root,at736,bytes32)
  copied:u64 = call(source,destination) {"function":"subview_copy_provider"}
  _ = loan.end(destination)
  _ = loan.end(source)
  at768:usize = const() {"value":768}
  output:mutbuf = borrow.mut_range(root,at768,bytes32)
  at8:usize = const() {"value":8}
  at16:usize = const() {"value":16}
  at24:usize = const() {"value":24}
  s0:u32 = call(output,at0,observed) {"function":"write_word"}
  s1:u32 = call(output,at8,committed) {"function":"write_word"}
  s2:u32 = call(output,at16,transferred) {"function":"write_word"}
  s3:u32 = call(output,at24,copied) {"function":"write_word"}
  _ = loan.end(output)
  x0:u64 = bit.xor(observed,committed)
  x1:u64 = bit.xor(transferred,copied)
  result:u64 = bit.xor(x0,x1)
  ret(result)
end
fn write_word(work:mutbuf,at:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(work:mutbuf,at:usize,value:u64)
'''
    for index in range(8):
        body += f'  offset{index}:usize = const() {{"value":{index}}}\n'
        body += f'  address{index}:usize = int.add.wrap(at,offset{index})\n'
        body += f'  shift{index}:u64 = const() {{"value":{8*index}}}\n'
        body += f'  shifted{index}:u64 = int.shr.checked(value,shift{index})\n'
        body += f'  byte{index}:u8 = int.cast(shifted{index}) {{"mode":"wrap"}}\n'
        body += f'  _ = buffer.store(work,address{index},byte{index})\n'
    return (body + '  done:u32 = const() {"value":0}\n  ret(done)\nend\n').encode()


def compile_one(directory, name, compiler, source, *, accepted):
    directory.mkdir(parents=True, exist_ok=True)
    compiler = Path(compiler).resolve()
    (directory/(name+'.hepta')).write_bytes(source)
    result = subprocess.run([str(compiler)], input=source, env={'PATH': ''},
                            capture_output=True, timeout=300)
    (directory/(name+'.stdout')).write_bytes(result.stdout)
    (directory/(name+'.stderr')).write_bytes(result.stderr)
    if result.returncode == 0:
        (directory/(name+'.o')).write_bytes(result.stdout)
    row = dict(name=name, producer=identity(compiler), source_sha256=sha(source),
               source_bytes=len(source), returncode=result.returncode,
               stdout_bytes=len(result.stdout), stdout_sha256=sha(result.stdout),
               stderr_bytes=len(result.stderr), stderr_sha256=sha(result.stderr),
               command=[str(compiler)], environment={'PATH': ''}, expected_accept=accepted)
    write_json(directory/(name+'.receipt.json'), row)
    if accepted:
        assert result.returncode == 0 and result.stdout.startswith(b'\x7fELF'), row
    else:
        assert result.returncode == 2 and result.stdout == b'', row
    return result.stdout, row


def arithmetic_source(name):
    """Flatten each view to scalar pointer/length words; no memory or hardware."""
    ordinal = list(TERMINALS).index(name) + 1
    count = sum(2 if x in (6, 7) else 1 for x in TERMINALS[name][0])
    parameters = ','.join(f'a{i}:u64' for i in range(count))
    body = [f'  s0:u64 = const() {{"value":{ordinal*257}}}',
            '  shift32:u64 = const() {"value":32}',
            '  shift63:u64 = const() {"value":63}']
    for index in range(count):
        body += [f'  high{index}:u64 = int.shr.checked(a{index},shift32)',
                 f'  top{index}:u64 = int.shr.checked(a{index},shift63)',
                 f'  folded{index}:u64 = bit.xor(a{index},high{index})',
                 f'  mixed{index}:u64 = bit.xor(folded{index},top{index})',
                 f'  weight{index}:u64 = const() {{"value":{WEIGHTS[index]}}}',
                 f'  weighted{index}:u64 = int.mul.wrap(mixed{index},weight{index})',
                 f'  s{index+1}:u64 = int.add.wrap(s{index},weighted{index})']
    body += [f'  marker:u64 = const() {{"value":{MARKER}}}',
             f'  result:u64 = bit.or(s{count},marker)', '  ret(result)']
    raw = (f'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
           f'fn f0({parameters}) -> (u64) effects(privilege,read,write,trap) entry(start)\n'
           f'block start({parameters})\n'+'\n'.join(body)+'\nend\n').encode()
    assert all(token not in raw for token in (b'x86.', b'buffer.', b'borrow.', b'call(', b'syscall'))
    return raw


def arithmetic_result(name, arguments):
    value = (list(TERMINALS).index(name)+1)*257
    assert len(arguments) == sum(2 if x in (6, 7) else 1 for x in TERMINALS[name][0])
    for argument, weight in zip(arguments, WEIGHTS, strict=False):
        value = (value + (argument ^ (argument >> 32) ^ (argument >> 63))*weight) & MASK
    return value | MARKER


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



def link_and_measure(directory, caller_raw, ordinary_raw, terminal_rows):
    directory.mkdir(parents=True, exist_ok=False)
    caller, ordinary = directory/'caller.o', directory/'ordinary.o'
    caller.write_bytes(caller_raw); ordinary.write_bytes(ordinary_raw)
    objects = [caller, ordinary, *(Path(row['path']) for row in terminal_rows.values())]
    hashes = [sha(path.read_bytes()) for path in objects]
    shared = directory/'transport.so'
    with sealed_objects(objects, hashes) as sealed:
        command = [shutil.which('ld'), '-shared', '-Bsymbolic', '-z', 'noexecstack',
                   '-o', str(shared), *map(str, sealed['paths'])]
        result = subprocess.run(command, capture_output=True, pass_fds=sealed['descriptors'], timeout=60)
        (directory/'link.stdout').write_bytes(result.stdout)
        (directory/'link.stderr').write_bytes(result.stderr)
        write_json(directory/'link-command.json', dict(command=command, returncode=result.returncode,
            input_sha256=hashes, immutable_memfd_seals=sealed['seals']))
        assert result.returncode == 0 and result.stderr == b''
        verify_originals(objects, sealed['payloads'])
    undefined = subprocess.run([shutil.which('nm'), '-u', str(shared)], capture_output=True, timeout=60)
    (directory/'undefined.stdout').write_bytes(undefined.stdout)
    (directory/'undefined.stderr').write_bytes(undefined.stderr)
    assert undefined.returncode == 0 and undefined.stdout == undefined.stderr == b''
    bound = contract.linked_binding(caller_raw, shared, imports=IMPORTS, exports=EXPORTS)
    parsed = contract.elf(shared.read_bytes())
    ordinary_records = views.abi_records(ordinary)
    ordinary_binding = contract.bind_ordinary_providers(
        contract.inspect_object(caller_raw, imports=IMPORTS, exports=EXPORTS), ordinary_records)
    assert len(ordinary_binding) == 1
    assert parsed['sections']['.hia.abi']['data'] == contract.elf(ordinary_raw)['sections']['.hia.abi']['data']
    text = parsed['sections']['.text']
    spans, bindings = [], []
    object_entries = [(caller, 'tlscall_probe'), (ordinary, 'subview_copy_provider')]
    object_entries += [(Path(row['path']), name) for name, row in terminal_rows.items()]
    for path, export in object_entries:
        raw = path.read_bytes(); original = contract.elf(raw)
        native = original['sections']['.text']['data']
        base = parsed['symbols'][export]['value'] - original['symbols'][export]['value']
        offset = base-text['address']
        assert offset >= 0 and offset+len(native) <= len(text['data'])
        loaded = text['data'][offset:offset+len(native)]
        if path == caller:
            assert base == bound['base'] and sha(loaded) == bound['linked_text_sha256']
        else:
            assert not original['sections'].get('.rela.text', dict(size=0))['size']
            assert loaded == native
        spans.append((base, base+len(native)))
        bindings.append(dict(export=export, object=identity(path), text_base=base,
            text_bytes=len(native), linked_text_sha256=sha(loaded),
            original_text_sha256=sha(native), only_declared_rel32_changed=path == caller))
    spans.sort()
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    objdump = shutil.which('objdump')
    checker = identity(stack.__file__)
    assert checker['sha256'] == 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
    instructions = {}
    for row in bindings:
        at = row['text_base']-text['address']
        part = stack.decode(text['data'][at:at+row['text_bytes']], row['text_base'], objdump)
        assert not set(instructions) & set(part)
        instructions.update(part)
    privileged = {'cli','sti','rdmsr','wrmsr','swapgs','in','out','lidt','lgdt','ltr','str',
                  'invlpg','hlt','syscall','sysenter','sysexit','iret','iretq','int','int3'}
    allowed = (stack.ORDINARY - privileged) | set(stack.CONDITIONAL) | {
        'call','jmp','push','pop','leave','ret','ud2','rep','xchg'}
    assert all(row.operation in allowed for row in instructions.values()), sorted(
        {row.operation for row in instructions.values()}-allowed)
    analyzer = stack.Analyzer(instructions, spans, {}, None, 65536)
    peak = analyzer.function(parsed['symbols']['tlscall_probe']['value'])
    required = 3*(peak['bytes']+8)+4096
    assert required <= 65536 and identity(stack.__file__) == checker
    proof = dict(export_stack_bytes=peak['bytes'], with_one_call_return_bytes=peak['bytes']+8,
        required_stack_bytes=required, fixed_stack_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, checker=checker, functions=len(analyzer.functions),
        decoded_instructions=len(instructions), no_privileged_instructions=True,
        complete_bound_call_graph=True, runtime_stack_qualification=False)
    write_json(directory/'stack.json', proof)
    receipt = dict(caller=bound, ordinary_binding=ordinary_binding, native_objects=5,
        native_prelink_gate=False, ordinary_metadata_preserved=True, objects=bindings,
        sealed_object_sha256=hashes, linked=identity(shared), stack=proof)
    write_json(directory/'binding.json', receipt)
    return shared, receipt


class NormalRoot:
    """Accessible allocated bytes with complete ordinary canaries."""
    def __init__(self, payload, salt):
        self.size = len(payload)
        self.initial = bytes([salt])*64 + payload + bytes([salt ^ 255])*64
        self.storage = C.create_string_buffer(len(self.initial))
        self.base = C.addressof(self.storage)
        C.memmove(self.base, self.initial, len(self.initial))
        self.pointer = self.base+64

    def read(self):
        raw = C.string_at(self.base, len(self.initial))
        assert raw[:64] == self.initial[:64] and raw[-64:] == self.initial[-64:]
        return raw[64:-64]


def run_transport(directory, shared, binding):
    """Calls the five bound ordinary bodies, never actual privileged providers."""
    directory.mkdir()
    shared_before = identity(shared)
    library = C.CDLL(str(shared.resolve()))
    function = library.tlscall_probe
    function.argtypes = [C.c_void_p, C.c_size_t, C.c_uint64, C.c_uint64]
    function.restype = C.c_uint64
    parsed = contract.elf(shared.read_bytes())
    load_bias = C.cast(function, C.c_void_p).value-parsed['symbols']['tlscall_probe']['value']
    def verify_text():
        rows = []
        for row in binding['objects']:
            raw = C.string_at(load_bias+row['text_base'], row['text_bytes'])
            assert sha(raw) == row['linked_text_sha256']
            assert identity(row['object']['path']) == row['object']
            rows.append(dict(export=row['export'], bytes=len(raw), sha256=sha(raw)))
        assert identity(shared) == shared_before
        return rows
    before = verify_text()
    options = (0, 4097, 4098, (1 << 32)+4097, (1 << 63)+4098, MASK)
    desired_values = (0, 1, (1 << 32)-1, 1 << 32, (1 << 63)-1, 1 << 63, MASK)
    observations = []
    completed = 0
    try:
        for index, (option, desired) in enumerate(itertools.product(options, desired_values)):
            payload = bytes((at*29+index*17+3)&255 for at in range(1024))
            root = NormalRoot(payload, (index*11+23)&255)
            for repeat in range(2):
                # Reuse the same allocation with a new full-width scalar value.
                actual_desired = desired ^ (MASK if repeat else 0)
                original = root.read(); pointer = root.pointer
                args = {
                    'native_x86_tls_snapshot': (pointer+160, 32),
                    'native_x86_tls_set_commit': (pointer,32,pointer+32,128,option&0xffffffff,actual_desired),
                    'native_disk_init_usercopy': (pointer+192,64,pointer+256,192,pointer+448,256)}
                expected_values = [arithmetic_result(name,args[name]) for name in TERMINALS]+[128]
                expected = bytearray(original)
                expected[736:768] = original[704:736]
                struct.pack_into('<4Q', expected, 768, *expected_values)
                expected_return = expected_values[0]^expected_values[1]^expected_values[2]^expected_values[3]
                observed = function(pointer,1024,option,actual_desired)
                completed += 1
                assert observed == expected_return and root.read() == bytes(expected)
                assert all(value & MARKER == MARKER for value in expected_values[:3])
                row = dict(case=index,repeat=repeat,option_word=option,option_u32=option&0xffffffff,
                    desired=actual_desired,scalar_arguments=args,full_u64_results=expected_values,
                    observed_return=observed,expected_return=expected_return,
                    complete_root_bytes_compared=1024,complete_guard_bytes_compared=128,
                    before_sha256=sha(original),after_sha256=sha(root.read()))
                observations.append(row)
                write_json(directory/'observations.json', observations)
        after = verify_text()
        assert before == after and len(observations) == completed == 84
        result = dict(status='PASS',native_caller_entries=completed,arithmetic_double_entries=3*completed,
            ordinary_copy_entries=completed,actual_privileged_terminal_calls=0,
            actual_tls_operations=0,actual_usercopy_transfers=0,guest_executions=0,
            normal_allocations=42,reused_allocations=42,full_u64_scalar_and_return_checks=True,
            provider_entry_count_attribution='complete bound normal caller control flow',
            independently_instrumented_provider_entries=0,
            option_explicit_u32_zero_extension_checked=True,
            complete_root_bytes_compared=completed*1024,guard_bytes_compared=completed*128,
            complete_loaded_text_before=before,complete_loaded_text_after=after,
            invalid_or_protected_memory_probes=0,modified_machine_code_executions=0,
            test_doubles_are_not_tls_or_usercopy_qualification=True)
        write_json(directory/'report.json', result)
        return result
    except BaseException as error:
        write_json(directory/'report.json',dict(status='FAIL',error=repr(error),
            returned_native_caller_entries=completed,complete_observations=len(observations),
            actual_privileged_terminal_calls=0,guest_executions=0))
        raise


def refusal_sources():
    raw = probe_source()
    rows = {}
    for name in TERMINALS:
        rows['unknown-'+name] = raw.replace(name.encode(), ('unknown_'+name).encode())
    changes = {
        'snapshot-read-view': (b'import native_x86_tls_snapshot(mutbuf)',b'import native_x86_tls_snapshot(readbuf)'),
        'set-wide-option': (b'import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64)',
                           b'import native_x86_tls_set_commit(readbuf,mutbuf,u64,u64)'),
        'set-mutable-expected': (b'import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64)',
                               b'import native_x86_tls_set_commit(mutbuf,mutbuf,u32,u64)'),
        'usercopy-mutable-plan': (b'import native_disk_init_usercopy(readbuf,readbuf,mutbuf)',
                                 b'import native_disk_init_usercopy(readbuf,mutbuf,mutbuf)'),
        'set-no-atomic': (b'import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64) -> (u64) effects(atomic,privilege,read,write,trap)',
                         b'import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64) -> (u64) effects(privilege,read,write,trap)'),
        'snapshot-extra-read': (b'import native_x86_tls_snapshot(mutbuf) -> (u64) effects(privilege,write,trap)',
                               b'import native_x86_tls_snapshot(mutbuf) -> (u64) effects(privilege,read,write,trap)'),
        'snapshot-wrong-result': (b'import native_x86_tls_snapshot(mutbuf) -> (u64)',
                                 b'import native_x86_tls_snapshot(mutbuf) -> (u32)'),
        'ordinary-atomic': (b'import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)',
                           b'import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(atomic,read,write,trap)'),
        'caller-missing-atomic': (b'fn tlscall_probe(state:mutbuf,option_word:u64,desired:u64) -> (u64) effects(atomic,privilege,read,write,trap)',
                                 b'fn tlscall_probe(state:mutbuf,option_word:u64,desired:u64) -> (u64) effects(privilege,read,write,trap)'),
        'caller-missing-privilege': (b'fn tlscall_probe(state:mutbuf,option_word:u64,desired:u64) -> (u64) effects(atomic,privilege,read,write,trap)',
                                    b'fn tlscall_probe(state:mutbuf,option_word:u64,desired:u64) -> (u64) effects(atomic,read,write,trap)'),
    }
    for name,(old,new) in changes.items():
        assert raw.count(old) == 1
        rows[name] = raw.replace(old,new,1)
    rows['undeclared-atomic-import'] = raw.replace(b'fn tlscall_probe(',
        b'import unknown_atomic() -> (u64) effects(atomic)\nfn tlscall_probe(',1)
    for header in ('hepta.hia.program.v8','hepta.hia.program.link-views.v1',
                   'hepta.hia.program.subviews.v1','hepta.hia.program.disjoint.v1'):
        rows['old-header-'+header.rsplit('.',1)[0].replace('.','-')] = raw.replace(
            contract.PROFILE.encode(),header.encode(),1)
    # Compiler-only inputs; the unsafe borrowed ranges are never host-loaded.
    for name,source in disjoint.refusals().items():
        rows['disjoint-'+name] = source.replace(disjoint.PROFILE,contract.PROFILE.encode())
    return rows


def compatibility_corpus():
    rows = {name:(ROOT/path).read_bytes() for name,path,_ in OLD_SOURCES}
    rows['ordinary-copy'] = subviews.copy_provider()
    rows['disjoint-three-provider'] = disjoint.provider_three()
    rows['disjoint-mutable-provider'] = disjoint.provider_mut_pair()
    for index,parameters in enumerate(views.register_shapes()):
        rows['six-register-shape-'+str(index)] = views.weighted_lengths(
            'shape'+str(index),list(parameters),effects='read,trap')
    rows['disjoint-pair'] = disjoint.caller('pair',[(0,32),(32,32)])
    rows['disjoint-triple'] = disjoint.caller('triple',[(0,32),(32,32),(64,32)])
    rows['disjoint-nested'] = disjoint.caller('nested',[(0,32),(32,32),(64,32)],nested=(32,128))
    rows['disjoint-dynamic-helper'] = disjoint.caller('dynamic',[(0,32),(32,32),(64,32)],dynamic_helper=True)
    rows['disjoint-after-end-cfg'] = disjoint.caller('after_end',[(0,32),(32,32)],after_end_branch=True)
    return rows


def qualify(directory, paths):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='FAIL',actual_privileged_terminal_calls=0,
        privileged_host_executions=0,guest_executions=0,full_linux_acceptance='HOLD',
        normal_host_transport_qualified=False,runtime_qualified=False,default_syscall_158_integrated=False)
    tools = {name:identity(path) for name,path in paths.items()}
    tools.update({name:identity(shutil.which(name)) for name in ('ld','nm','objcopy','objdump')})
    report['tools'] = tools
    write_json(directory/'report.json',report)
    try:
        compiler, previous = paths['compiler'],paths['disjoint']
        old = {}
        for name,source in compatibility_corpus().items():
            first,a = compile_one(directory/'compatibility'/name,'old',previous,source,accepted=True)
            second,b = compile_one(directory/'compatibility'/name,'new',compiler,source,accepted=True)
            assert first == second
            old[name] = dict(source_sha256=sha(source),object_sha256=sha(first),object_bytes=len(first),
                             old_receipt=a,new_receipt=b)
        report['old_profile_objects'] = old
        source = Path(paths['disjoint_source']).read_bytes()
        rebuilt,row = compile_one(directory/'old-disjoint-self','new',compiler,source,accepted=True)
        assert rebuilt == Path(previous).read_bytes()
        report['old_disjoint_self_rebuild'] = dict(receipt=row,output_sha256=sha(rebuilt),bytes=len(rebuilt))
        refusals = {}
        for name,source in disjoint.refusals().items():
            _,a = compile_one(directory/'old-refusals'/name,'old',previous,source,accepted=False)
            _,b = compile_one(directory/'old-refusals'/name,'new',compiler,source,accepted=False)
            assert (a['returncode'],a['stdout_bytes'],a['stdout_sha256']) == (b['returncode'],b['stdout_bytes'],b['stdout_sha256'])
            refusals[name] = dict(old=a,new=b)
        report['old_profile_refusals'] = refusals
        caller,caller_row = compile_one(directory/'caller','probe',compiler,probe_source(),accepted=True)
        caller_again,repeated = compile_one(directory/'caller','probe-repeat',compiler,probe_source(),accepted=True)
        assert caller == caller_again
        report['probe'] = contract.inspect_object(caller,imports=IMPORTS,exports=EXPORTS)
        report['probe_compilations'] = [caller_row,repeated]
        denied = {}
        for name,source in refusal_sources().items():
            _,denied[name] = compile_one(directory/'source-refusals',name,compiler,source,accepted=False)
        for name in ('kernel','disjoint'):
            _,denied['old-producer-'+name] = compile_one(directory/'source-refusals',
                'old-producer-'+name,paths[name],probe_source(),accepted=False)
        report['source_refusals'] = denied
        orders = []
        for ordering in ('privilege,atomic,read,write,trap','trap,write,read,privilege,atomic',
                         'read,atomic,write,trap,privilege'):
            alternate = probe_source().replace(b'atomic,privilege,read,write,trap',ordering.encode())
            output,row = compile_one(directory/'effect-orders','order-'+str(len(orders)),compiler,alternate,accepted=True)
            assert output == caller
            orders.append(row)
        report['effect_orders'] = orders
        ordinary = (directory/'compatibility/ordinary-copy/new.o').read_bytes()
        terminals = {}
        for name in TERMINALS:
            td = directory/'arithmetic-doubles'/name
            raw,compiled = compile_one(td,'original',paths['kernel'],arithmetic_source(name),accepted=True)
            renamed = td/'named.o'
            command = [shutil.which('objcopy'),'--redefine-sym','f0='+name,str(td/'original.o'),str(renamed)]
            result = subprocess.run(command,capture_output=True,timeout=60)
            (td/'rename.stdout').write_bytes(result.stdout);(td/'rename.stderr').write_bytes(result.stderr)
            write_json(td/'rename-command.json',dict(command=command,returncode=result.returncode))
            assert result.returncode == 0 and result.stderr == b''
            adapted = terminal_symbol_adaptation(raw,renamed.read_bytes(),name)
            terminals[name] = dict(path=str(renamed),compiled=compiled,adaptation=adapted)
        report['arithmetic_doubles'] = terminals
        shared,binding = link_and_measure(directory/'link',caller,ordinary,terminals)
        report['linked_graph'] = binding
        write_json(directory/'report.json',report)
        report['transport'] = run_transport(directory/'normal-host',shared,binding)
        assert {name:identity(row['path']) for name,row in tools.items()} == tools
        report.update(status='PASS',normal_host_transport_qualified=True,
            old_profile_objects_byte_identical=len(old),old_profile_refusals_equal=len(refusals),
            source_refusals_count=len(denied),old_disjoint_self_reproduced=True,
            source_refusals_executed_as_native_subjects=0,real_privileged_provider_objects_loaded=0,
            modified_machine_code_executions=0,invalid_or_protected_memory_probes=0,
            artifact_files=inventory(directory),tools_reread_unchanged=True)
        write_json(directory/'report.json',report)
        return report
    except BaseException as error:
        report['error'] = repr(error)
        write_json(directory/'report.json',report)
        raise


def stable_summary(report):
    assert report['status']=='PASS' and report['normal_host_transport_qualified']
    transport=report['transport']
    return dict(probe=report['probe'],
        old_profile_objects={name:dict(object_sha256=row['object_sha256'],object_bytes=row['object_bytes'],
            source_sha256=row['source_sha256']) for name,row in report['old_profile_objects'].items()},
        old_profile_refusal_names=sorted(report['old_profile_refusals']),
        source_refusal_names=sorted(report['source_refusals']),
        old_disjoint_self_sha256=report['old_disjoint_self_rebuild']['output_sha256'],
        arithmetic_doubles={name:row['adaptation']['object_sha256'] for name,row in report['arithmetic_doubles'].items()},
        linked_sha256=report['linked_graph']['linked']['sha256'],
        component_stack={key:report['linked_graph']['stack'][key] for key in (
            'export_stack_bytes','with_one_call_return_bytes','required_stack_bytes','fixed_stack_bytes',
            'minimum_capacity_multiple','additional_reserve_bytes')},
        normal_transport={key:transport[key] for key in (
            'native_caller_entries','arithmetic_double_entries','ordinary_copy_entries',
            'normal_allocations','reused_allocations','complete_root_bytes_compared','guard_bytes_compared',
            'option_explicit_u32_zero_extension_checked','full_u64_scalar_and_return_checks')},
        actual_privileged_terminal_calls=0,guest_executions=0,
        native_prelink_gate=False,physical_ownership_proved=False,
        runtime_qualified=False,default_syscall_158_integrated=False,full_linux_acceptance='HOLD')
