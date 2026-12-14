#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify compact frames using unchanged native producers and guarded calls."""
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
    raise SystemExit('Compact qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import hia_compact_overlay as overlay
import compact_frames as frames
import hia_link_disjoint_support as disjoint
import hia_link_subviews_support as subviews
import hia_link_views_support as views
from hia_link_scalar_support import elf, gate_call, PROVIDER as SCALAR_PROVIDER
from hia_view_prelink24 import load_gate
from hia_object_snapshot import sealed_objects, verify_originals
from test_hia_link_scalar import observe_generic
from test_hia_vm_views import compile_one, Guarded, pressure_source, OLD_SOURCES

sha = lambda raw: hashlib.sha256(raw).hexdigest()
MASK = (1 << 64) - 1
HEADER = ('hia-asm.v1 ' + overlay.PROFILE + ' selfhost_elf\n').encode()
OLD_HEADER = b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
SIGNATURES = (
    (), ('u64',), ('readbuf',), ('mutbuf',), ('u64',) * 4,
    ('readbuf', 'mutbuf', 'mutbuf'),
    ('u64', 'readbuf', 'mutbuf', 'u64'), ('readbuf', 'u64', 'u64', 'mutbuf'),
    ('mutbuf', 'u64', 'readbuf', 'u64'), ('u16', 'u8', 'u32', 'bool'),
    ('i8', 'i16', 'i32', 'i64'), ('isize', 'usize', 'bool', 'readbuf'),
)


def compact(raw):
    return HEADER + raw.split(b'\n', 1)[1]


def legacy(raw):
    assert raw.startswith(HEADER)
    return OLD_HEADER + raw.split(b'\n', 1)[1]


def probe_source():
    return HEADER + b'''exports(compact_probe)
import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn compact_probe(state:mutbuf,source:readbuf,destination:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(state:mutbuf,source:readbuf,destination:mutbuf)
  zero:usize = const() {"value":0}
  sixteen:usize = const() {"value":16}
  left:readbuf = borrow.read_range(state,zero,sixteen)
  right:mutbuf = borrow.mut_range(state,sixteen,sixteen)
  tag:u64 = const() {"value":18364758544493064720}
  staged:u64 = call(left,right,source,tag) {"function":"compact_stage"}
  _ = loan.end(right)
  _ = loan.end(left)
  copied:u64 = call(source,destination) {"function":"subview_copy_provider"}
  _ = call(state) {"function":"compact_unit"}
  result:u64 = bit.xor(staged,copied)
  ret(result)
end
fn compact_stage(first:readbuf,second:mutbuf,third:readbuf,seed:u64) -> (u64) effects(read,write,trap) entry(start)
block start(first:readbuf,second:mutbuf,third:readbuf,seed:u64)
  first_at:usize = const() {"value":0}
  last_at:usize = const() {"value":15}
  first_byte:u8 = buffer.load(first,first_at)
  last_byte:u8 = buffer.load(first,last_at)
  first_word:u64 = int.cast(first_byte) {"mode":"wrap"}
  last_word:u64 = int.cast(last_byte) {"mode":"wrap"}
  count:usize = buffer.len(third)
  count_word:u64 = int.cast(count) {"mode":"wrap"}
  result:u64 = call(count_word,first_word,last_word,seed) {"function":"compact_mix"}
  marker:u8 = int.cast(result) {"mode":"wrap"}
  _ = buffer.fill(second,marker)
  ret(result)
end
fn compact_mix(length:u64,first:u64,last:u64,seed:u64) -> (u64) effects() entry(start)
block start(length:u64,first:u64,last:u64,seed:u64)
  ready:bool = call(length) {"function":"compact_nonempty"}
  branch ready content(seed,last,first,length) empty(seed,last,first,length)
block content(content_seed:u64,content_last:u64,content_first:u64,content_length:u64)
  three:u64 = const() {"value":3}
  seven:u64 = const() {"value":7}
  eleven:u64 = const() {"value":11}
  first_term:u64 = int.mul.wrap(content_first,three)
  last_term:u64 = int.mul.wrap(content_last,seven)
  length_term:u64 = int.mul.wrap(content_length,eleven)
  pair:u64 = int.add.wrap(first_term,last_term)
  sum:u64 = int.add.wrap(pair,length_term)
  answer:u64 = bit.xor(content_seed,sum)
  ret(answer)
block empty(empty_seed:u64,empty_last:u64,empty_first:u64,empty_length:u64)
  empty_three:u64 = const() {"value":3}
  empty_seven:u64 = const() {"value":7}
  empty_first_term:u64 = int.mul.wrap(empty_first,empty_three)
  empty_last_term:u64 = int.mul.wrap(empty_last,empty_seven)
  empty_pair:u64 = int.add.wrap(empty_first_term,empty_last_term)
  empty_sum:u64 = int.add.wrap(empty_pair,empty_length)
  empty_answer:u64 = bit.xor(empty_seed,empty_sum)
  ret(empty_answer)
end
fn compact_nonempty(length:u64) -> (bool) effects() entry(start)
block start(length:u64)
  zero:u64 = const() {"value":0}
  result:bool = compare.ne(length,zero)
  ret(result)
end
fn compact_unit(state:mutbuf) -> () effects(write,trap) entry(start)
block start(state:mutbuf)
  at:usize = const() {"value":48}
  marker:u8 = const() {"value":211}
  _ = buffer.store(state,at,marker)
  ret()
end
'''


def four_views_source():
    return HEADER + b'''exports(compact_four_views)
fn compact_four_views(root:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(root:mutbuf)
  zero:usize = const() {"value":0}
  size:usize = const() {"value":16}
  thirty_two:usize = const() {"value":32}
  forty_eight:usize = const() {"value":48}
  first:readbuf = borrow.read_range(root,zero,size)
  second:mutbuf = borrow.mut_range(root,size,size)
  third:readbuf = borrow.read_range(root,thirty_two,size)
  fourth:mutbuf = borrow.mut_range(root,forty_eight,size)
  result:u64 = call(first,second,third,fourth) {"function":"compact_four_private"}
  _ = loan.end(fourth)
  _ = loan.end(third)
  _ = loan.end(second)
  _ = loan.end(first)
  ret(result)
end
fn compact_four_private(first:readbuf,second:mutbuf,third:readbuf,fourth:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(first:readbuf,second:mutbuf,third:readbuf,fourth:mutbuf)
  zero:usize = const() {"value":0}
  last:usize = const() {"value":15}
  first_byte:u8 = buffer.load(first,zero)
  third_byte:u8 = buffer.load(third,last)
  first_mask:u8 = const() {"value":167}
  third_mask:u8 = const() {"value":60}
  second_marker:u8 = bit.xor(first_byte,first_mask)
  fourth_marker:u8 = bit.xor(third_byte,third_mask)
  _ = buffer.fill(second,second_marker)
  _ = buffer.fill(fourth,fourth_marker)
  first_n:usize = buffer.len(first)
  second_n:usize = buffer.len(second)
  third_n:usize = buffer.len(third)
  fourth_n:usize = buffer.len(fourth)
  first_word:u64 = int.cast(first_n) {"mode":"wrap"}
  second_word:u64 = int.cast(second_n) {"mode":"wrap"}
  third_word:u64 = int.cast(third_n) {"mode":"wrap"}
  fourth_word:u64 = int.cast(fourth_n) {"mode":"wrap"}
  sum:u64 = call(first_word,second_word,third_word,fourth_word) {"function":"compact_four_lengths"}
  first_value:u64 = int.cast(first_byte) {"mode":"wrap"}
  third_value:u64 = int.cast(third_byte) {"mode":"wrap"}
  first_shift:u64 = const() {"value":32}
  third_shift:u64 = const() {"value":40}
  first_bits:u64 = int.shl.checked(first_value,first_shift)
  third_bits:u64 = int.shl.checked(third_value,third_shift)
  mixed:u64 = bit.or(first_bits,third_bits)
  result:u64 = bit.xor(sum,mixed)
  ret(result)
end
fn compact_four_lengths(first:u64,second:u64,third:u64,fourth:u64) -> (u64) effects() entry(start)
block start(first:u64,second:u64,third:u64,fourth:u64)
  jump shuffled(fourth,second,first,third)
block shuffled(fourth_again:u64,second_again:u64,first_again:u64,third_again:u64)
  three:u64 = const() {"value":3}
  seven:u64 = const() {"value":7}
  eleven:u64 = const() {"value":11}
  second_term:u64 = int.mul.wrap(second_again,three)
  third_term:u64 = int.mul.wrap(third_again,seven)
  fourth_term:u64 = int.mul.wrap(fourth_again,eleven)
  pair:u64 = int.add.wrap(first_again,second_term)
  triple:u64 = int.add.wrap(pair,third_term)
  result:u64 = int.add.wrap(triple,fourth_term)
  ret(result)
end
'''


def scalar_source(index, parameters):
    body = '  seed:u64 = const() {"value":9223372041149743104}\n'
    prior = 'seed'
    for position, typ in enumerate(parameters):
        if typ in ('readbuf', 'mutbuf'):
            body += f'  length{position}:usize = buffer.len(a{position})\n'
            body += f'  value{position}:u64 = int.cast(length{position}) {{"mode":"wrap"}}\n'
        elif typ == 'bool':
            body += f'  yes{position}:u64 = const() {{"value":1}}\n'
            body += f'  no{position}:u64 = const() {{"value":0}}\n'
            body += f'  value{position}:u64 = select(a{position},yes{position},no{position})\n'
        else:
            body += f'  value{position}:u64 = int.cast(a{position}) {{"mode":"wrap"}}\n'
        body += f'  weight{position}:u64 = const() {{"value":{(1,3,7,11)[position]}}}\n'
        body += f'  term{position}:u64 = int.mul.wrap(value{position},weight{position})\n'
        body += f'  sum{position}:u64 = int.add.wrap({prior},term{position})\n'
        prior = 'sum' + str(position)
    body += '  ret(' + prior + ')\n'
    return compact(views.module('compact_scalar_' + str(index), list(parameters), 'u64', body))


def tail_source():
    return HEADER + b'''exports(compact_tail)
fn compact_tail(count:u64) -> (u64) effects() entry(start)
block start(count:u64)
  zero:u64 = const() {"value":0}
  done:bool = compare.eq(count,zero)
  branch done finished() again(count)
block finished()
  answer:u64 = const() {"value":18364758544493064720}
  ret(answer)
block again(remaining:u64)
  one:u64 = const() {"value":1}
  next:u64 = int.sub.wrap(remaining,one)
  tail_answer:u64 = call(next) {"function":"compact_tail"}
  ret(tail_answer)
end
'''


def five_values_source():
    return compact(views.module('compact_five', ['u64'] * 5, 'u64', '  ret(a0)\n'))


def tuple_source():
    return HEADER + b'''exports(compact_tuple)
fn compact_tuple(first:u64,second:u64) -> (u64) effects() entry(start)
block start(first:u64,second:u64)
  left:u64,right:u64 = call(first,second) {"function":"compact_pair"}
  result:u64 = bit.xor(left,right)
  ret(result)
end
fn compact_pair(first:u64,second:u64) -> (u64,u64) effects() entry(start)
block start(first:u64,second:u64)
  ret(first,second)
end
'''


def refusals():
    rows = {'five-public-values': five_values_source(), 'two-private-scalar-results': tuple_source()}
    rows['five-private-call-values'] = HEADER + b'''exports(compact_private_five)
fn compact_private_five(first:u64,second:u64,third:u64,fourth:u64) -> (u64) effects() entry(start)
block start(first:u64,second:u64,third:u64,fourth:u64)
  fifth:u64 = const() {"value":17}
  result:u64 = call(first,second,third,fourth,fifth) {"function":"private_five"}
  ret(result)
end
fn private_five(first:u64,second:u64,third:u64,fourth:u64,fifth:u64) -> (u64) effects() entry(start)
block start(first:u64,second:u64,third:u64,fourth:u64,fifth:u64)
  ret(fifth)
end
'''
    rows['five-block-edge-values'] = compact(views.module('compact_block_five', ['u64'] * 4, 'u64', '''  fifth:u64 = const() {"value":17}
  jump next(a0,a1,a2,a3,fifth)
block next(first:u64,second:u64,third:u64,fourth:u64,last:u64)
  ret(last)
'''))
    rows['five-import-values'] = compact(views.module('compact_import_five', ['u64'] * 4, 'u64', '''  fifth:u64 = const() {"value":17}
  result:u64 = call(a0,a1,a2,a3,fifth) {"function":"ordinary_five"}
  ret(result)
''', imports='import ordinary_five(u64,u64,u64,u64,u64) -> (u64) effects()\n'))
    leaf = scalar_source(0, ())
    rows['private-owner-result'] = leaf + b'''fn returns_owner(value:buffer) -> (buffer) effects() entry(start)
block start(value:buffer)
  ret(value)
end
'''
    rows['private-view-result'] = leaf + b'''fn returns_view(value:readbuf) -> (readbuf) effects() entry(start) return_loans([0])
block start(value:readbuf)
  ret(value)
end
'''
    rows['eight-public-register-words'] = compact(views.module('compact_four_public_views',
        ['readbuf'] * 4, 'u64', '  size:usize = buffer.len(a0)\n  result:u64 = int.cast(size) {"mode":"wrap"}\n  ret(result)\n'))
    rows['eight-import-register-words'] = compact(views.module('compact_four_import_views',
        ['readbuf'], 'u64', '  result:u64 = call(a0,a0,a0,a0) {"function":"ordinary_four_views"}\n  ret(result)\n',
        imports='import ordinary_four_views(readbuf,readbuf,readbuf,readbuf) -> (u64) effects()\n'))
    rows['privilege-effect'] = leaf.replace(b'effects()', b'effects(privilege)', 1)
    rows['raw-privileged-op'] = compact(views.module('compact_raw', [], 'u64',
        '  _ = x86.cli()\n  result:u64 = const() {"value":0}\n  ret(result)\n', effects='privilege'))
    rows['owned-allocation-effect'] = leaf.replace(b'effects()', b'effects(alloc)', 1)
    rows['executable-output'] = probe_source().replace(b' selfhost_elf\n', b' selfhost_exec\n', 1)
    for name in ('hepta.hia.program.compact.v2', 'hepta.hia.program.vmviews.v1',
                 'hepta.hia.program.userviews.v1', 'hepta.hia.program.anoncall.v1',
                 'hepta.hia.program.bootcall.v1'):
        rows['unsupported-' + name.split('.')[-2] + '-' + name.split('.')[-1]] = (
            probe_source().replace(overlay.PROFILE.encode(), name.encode(), 1))
    rows.update({'inherited-' + name: compact(raw) for name, raw in disjoint.refusals().items()})
    return rows


def compile_twice(directory, name, compiler, source):
    first, a = compile_one(directory, name + '-first', compiler, source, accepted=True)
    second, b = compile_one(directory, name + '-repeat', compiler, source, accepted=True)
    assert first == second
    assert (directory / (name + '-first.o')).read_bytes() == first
    assert (directory / (name + '-repeat.o')).read_bytes() == first
    return first, dict(compiles=[a, b], object_sha256=sha(first), identical_empty_PATH_compiles=2)


def save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def load_subject(directory, raws, exported, parameters):
    directory.mkdir(parents=True, exist_ok=False)
    paths = []
    for index, raw in enumerate(raws):
        path = directory / ('object-' + str(index) + '.o')
        path.write_bytes(raw); paths.append(path)
    with sealed_objects(paths, [sha(raw) for raw in raws]) as sealed:
        binding = observe_generic(directory, sealed['paths'], exported,
            views.parameter_ffi(parameters), C.c_uint64, [], pass_fds=sealed['descriptors'])
        verify_originals(paths, sealed['payloads'])
    shared = directory / (exported + '.so')
    parsed = elf(shared.read_bytes())
    assert parsed['sections']['.hia.abi']['data'] == b''.join(
        elf(raw)['sections']['.hia.abi']['data'] for raw in raws)
    library = C.CDLL(str(shared.resolve()))
    function = getattr(library, exported)
    function.argtypes = views.parameter_ffi(parameters); function.restype = C.c_uint64
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][exported]['value']
    text = parsed['sections']['.text']
    digest = sha(shared.read_bytes())
    def reread():
        assert shared.read_bytes() and sha(shared.read_bytes()) == digest
        assert C.string_at(base + text['address'], text['size']) == text['data']
        assert all(path.read_bytes() == raw for path, raw in zip(paths, raws, strict=True))
    reread()
    function._keep = library
    return function, reread, dict(**binding, ordinary_metadata_bound=True,
        sealed_object_sha256=[sha(raw) for raw in raws])


def expected_case(name, parameters, values):
    bodies = [bytes(value) for typ, value in zip(parameters, values, strict=True)
              if typ in ('readbuf', 'mutbuf')]
    if name == 'compact_probe':
        state, source, destination = bodies
        result = 0xfedcba9876543210 ^ ((len(source) * 11 + state[0] * 3 + state[15] * 7) & MASK)
        after = bytearray(state)
        after[16:32] = bytes([result & 255]) * 16
        after[48] = 211
        take = min(len(source), len(destination))
        return result ^ (len(source) + 3 * len(destination)), [
            bytes(after), source, source[:take] + destination[take:]]
    if name == 'compact_four_views':
        before = bodies[0]; after = bytearray(before)
        after[16:32] = bytes([before[0] ^ 167]) * 16
        after[48:64] = bytes([before[47] ^ 60]) * 16
        return 352 ^ ((before[0] << 32) | (before[47] << 40)), [bytes(after)]
    if name == 'compact_tail':
        return 0xfedcba9876543210, bodies
    assert name.startswith('compact_scalar_')
    result = 0x8000000100000000
    for index, (typ, value) in enumerate(zip(parameters, values, strict=True)):
        amount = len(value) if typ in ('readbuf', 'mutbuf') else int(value)
        result = (result + (amount & MASK) * (1, 3, 7, 11)[index]) & MASK
    return result, bodies


def call_observation(name, function, parameters, values):
    expected, after = expected_case(name, parameters, values)
    roots, arguments, encoded = [], [], []
    for index, (typ, value) in enumerate(zip(parameters, values, strict=True)):
        if typ in ('readbuf', 'mutbuf'):
            root = Guarded(bytes(value), 0x31 + index * 17)
            roots.append(root); arguments.extend((root.pointer, root.size))
            encoded.append(dict(bytes_hex=bytes(value).hex()))
        else:
            arguments.append(value); encoded.append(dict(integer=int(value)))
    ranges = sorted((C.addressof(root.storage), C.addressof(root.storage) + len(root.storage)) for root in roots)
    assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
    actual = int(function(*arguments))
    observed = [root.read() for root in roots]
    assert actual == expected and observed == after, (name, actual, expected)
    return dict(name=name, parameters=list(parameters), values=encoded,
        expected=expected, actual=actual, after_bodies_hex=[raw.hex() for raw in observed],
        guarded_after_hex=[root.storage.raw.hex() for root in roots],
        guards_hex=[root.guard.hex() for root in roots], allocation_ranges=[list(interval) for interval in ranges],
        root_bytes=sum(root.size for root in roots), guard_bytes=64 * len(roots),
        normal_return=True)


def replay_observations(directory, observations):
    path = directory / 'observations.json'
    save_json(path, observations)
    saved = json.loads(path.read_bytes())
    assert saved == observations
    for row in saved:
        values = [bytes.fromhex(value['bytes_hex']) if 'bytes_hex' in value else value['integer']
                  for value in row['values']]
        expected, bodies = expected_case(row['name'], row['parameters'], values)
        assert row['actual'] == row['expected'] == expected
        assert row['after_bodies_hex'] == [raw.hex() for raw in bodies]
        for raw, guard_hex, body in zip(row['guarded_after_hex'], row['guards_hex'], bodies, strict=True):
            guard = bytes.fromhex(guard_hex)
            assert len(guard) == 32 and bytes.fromhex(raw) == guard + body + guard
        ranges = row['allocation_ranges']
        assert ranges == sorted(ranges) and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    return dict(complete_saved_roots_replayed=True, replay_native_calls_added=0,
        observations_sha256=sha(path.read_bytes()), native_subject_calls=len(observations),
        compared_root_bytes=sum(row['root_bytes'] for row in observations),
        compared_guard_bytes=sum(row['guard_bytes'] for row in observations))


def scalar_values(parameters, vector):
    result = []
    widths = dict(u64=64, usize=64, u32=32, u16=16, u8=8, i64=64, isize=64, i32=32, i16=16, i8=8)
    for index, typ in enumerate(parameters):
        if typ in ('readbuf', 'mutbuf'):
            length = (0, 1, 7, 33)[vector]
            result.append(bytes((index * 43 + position * 19 + vector * 31) & 255 for position in range(length)))
        elif typ == 'bool':
            result.append(vector & 1)
        else:
            width = widths[typ]
            value = (0, 1, (1 << (width - 1)), (1 << width) - 1)[vector]
            if typ.startswith('i') and value >= 1 << (width - 1):
                value -= 1 << width
            result.append(value)
    return result


def native_gate(directory, gate, name, raws, *, accepted):
    payload = views.bundle(raws)
    (directory / (name + '.bundle')).write_bytes(payload)
    code, output, scratch = gate_call(gate, payload)
    (directory / (name + '.gate-output')).write_bytes(output)
    (directory / (name + '.gate-workspace')).write_bytes(scratch)
    if accepted:
        assert code == 0, (name, code, output.hex())
        assert output[:8] == b'HIALVO01', (name, output[:8].hex())
        parsed = [elf(raw) for raw in raws]
        records = sum(struct.unpack_from('<Q', row['sections']['.hia.abi']['data'], 16)[0] for row in parsed)
        relocations = sum(row['sections']['.rela.text']['size'] // 24 for row in parsed)
        assert struct.unpack_from('<3Q', output, 8) == (len(raws), records, relocations)
        order = list(struct.unpack_from('<' + 'Q' * len(raws), output, 32))
        assert sorted(order) == list(range(len(raws))) and not any(output[32 + 8 * len(raws):])
    else:
        assert code != 0 and output == b'\xa5' * 256
    return dict(name=name, accepted=accepted, code=code, input_sha256=sha(payload),
        output_sha256=sha(output), workspace_sha256=sha(scratch),
        object_sha256=[sha(raw) for raw in raws], native_gate_cap24_unchanged=True)


def compiler_entry(directory, compiler, source):
    directory.mkdir(parents=True, exist_ok=False)
    source = source.replace(b' selfhost_exec\n', b' selfhost_elf\n', 1)
    raw, compilation = compile_twice(directory, 'entry', compiler, source)
    obj, shared = directory / 'entry-first.o', directory / 'compiler-entry.so'
    with sealed_objects([obj], [sha(raw)]) as sealed:
        linked = subprocess.run([shutil.which('ld'), '-shared', '--no-undefined', '-Bsymbolic',
            '-z', 'noexecstack', '-o', str(shared), *map(str, sealed['paths'])],
            capture_output=True, pass_fds=sealed['descriptors'], timeout=60)
        (directory / 'link.stdout').write_bytes(linked.stdout)
        (directory / 'link.stderr').write_bytes(linked.stderr)
        assert linked.returncode == 0 and not linked.stdout and not linked.stderr
        verify_originals([obj], sealed['payloads'])
    undefined = subprocess.run([shutil.which('nm'), '-u', str(shared)], capture_output=True, timeout=60)
    assert undefined.returncode == 0 and not undefined.stdout and not undefined.stderr
    final, original = elf(shared.read_bytes()), elf(raw)
    assert final['sections']['.text']['data'] == original['sections']['.text']['data']
    library = C.CDLL(str(shared.resolve())); function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3; function.restype = C.c_uint32
    text = final['sections']['.text']
    base = C.cast(function, C.c_void_p).value - final['symbols']['f0']['value']
    digest = sha(shared.read_bytes())
    def reread():
        assert C.string_at(base + text['address'], text['size']) == text['data']
        assert sha(shared.read_bytes()) == digest and obj.read_bytes() == raw
    reread(); function._keep = library
    return function, reread, dict(compilation=compilation, source_sha256=sha(source),
        shared_sha256=digest, complete_loaded_text_sha256=sha(text['data']),
        compiler_entry_only=True, ordinary_subject_gate_claimed=False)


def dirty_workspace(directory, function, new_raw, old_raw, *, expect_match):
    directory.mkdir(parents=True, exist_ok=False)
    new_source, old_source = probe_source(), legacy(probe_source())
    cases = (('old-dirty-first', old_source, old_raw), ('new-after-old', new_source, new_raw),
             ('old-after-new', old_source, old_raw), ('new-refusal', five_values_source(), None),
             ('old-after-refusal', old_source, old_raw), ('new-again', new_source, new_raw))
    rows = []
    for side in ('start', 'end'):
        work = subviews.ExactGuardedView(b'\xa5' * (2 << 20), side=side)
        try:
            for name, source, expected in cases:
                before = work.observed()
                incoming = subviews.ExactGuardedView(source, readonly=True, side=side, salt=0x31)
                output = subviews.ExactGuardedView(b'\x5a' * (1 << 20), side=side, salt=0x79)
                try:
                    code = int(function(incoming.address, incoming.length, output.address,
                        output.length, work.address, work.length))
                    raw = output.observed()
                    body = raw[output.offset:output.offset + output.length]
                    error = struct.unpack_from('<Q', work.observed(), work.offset + 40)[0]
                    if expected is None:
                        matches = code == 0xffffffff and body == b'\x5a' * output.length and error != 0
                    else:
                        matches = (code == len(expected) and body[:code] == expected
                                   and body[code:] == b'\x5a' * (output.length - code) and error == 0)
                    incoming.check(source)
                    assert work.observed()[:work.offset] == work.initial[:work.offset]
                    assert work.observed()[work.offset + work.length:] == work.initial[work.offset + work.length:]
                    assert raw[:output.offset] == output.initial[:output.offset]
                    assert raw[output.offset + output.length:] == output.initial[output.offset + output.length:]
                    prefix = directory / (side + '-' + name)
                    prefix.with_suffix('.hepta').write_bytes(source)
                    prefix.with_suffix('.output').write_bytes(body[:code] if code <= output.length else body)
                    rows.append(dict(name=name, side=side, expected_acceptance=expected is not None,
                        source_sha256=sha(source), expected_sha256=sha(expected) if expected is not None else None,
                        return_u32=code, compiler_error=error, matches=matches,
                        before_workspace_sha256=sha(before), after_workspace_sha256=sha(work.observed()),
                        complete_output_sha256=sha(body), exact_page_guards=True,
                        same_workspace_reused=True, source_readonly_and_unchanged=True))
                finally:
                    incoming.close(); output.close()
        finally:
            work.close()
    assert len(rows) == 12
    mismatches = [row['side'] + '-' + row['name'] for row in rows if not row['matches']]
    assert (not mismatches) is expect_match, mismatches
    save_json(directory / 'observations.json', rows)
    assert json.loads((directory / 'observations.json').read_bytes()) == rows
    return dict(native_compiler_entry_calls=12, subject_target_calls=0,
        observations=rows, mismatches=mismatches, new_and_old_modes_share_dirty_workspace=True,
        exact_page_guards_checked=True)


def compiler_controls(directory, paths, baseline_new, baseline_old):
    directory.mkdir(parents=True, exist_ok=False)
    rows = []
    for name in overlay.CONTROLS:
        child = directory / name; child.mkdir()
        authored = subprocess.run([sys.executable, '-I', '-S', '-B',
            str(ROOT / 'tools/hia_compact_overlay.py'), '--root', str(paths['upstream']),
            '--output', str(child / 'candidate'), '--control', name],
            capture_output=True, timeout=180)
        (child / 'authoring.stdout').write_bytes(authored.stdout)
        (child / 'authoring.stderr').write_bytes(authored.stderr)
        assert authored.returncode == 0, authored.stderr.decode(errors='replace')
        shape = json.loads((child / 'candidate/authoring-report.json').read_bytes())
        assert shape['compiled_control'] == name and shape['instructions'] <= overlay.COMPILER_INSTRUCTIONS
        seed = (child / 'candidate/candidate-seed.hepta').read_bytes()
        executable, compiled = compile_twice(child, 'compiler', paths['disjoint'], seed)
        assert struct.unpack_from('<HHI', executable, 16) == (2, 62, 1)
        compiler = child / 'compiler-executable'; compiler.write_bytes(executable); compiler.chmod(0o755)
        row = dict(name=name, compiler=compiled, compiler_sha256=sha(executable),
                   mutated_subject_executions=0, actual_privileged_executions=0)
        if name in ('wide-values', 'tuple-results'):
            source = five_values_source() if name == 'wide-values' else tuple_source()
            invalid, emission = compile_one(child, 'forbidden-subject', compiler, source, accepted=True)
            assert struct.unpack_from('<HHI', invalid, 16) == (1, 62, 1)
            assert elf(invalid)['sections']['.hia.abi']['data'][:8] == b'HIALVW01'
            row.update(kind='native-compiler-admission-control', detected=True,
                emitted_forbidden_object_sha256=sha(invalid), emission=emission)
        elif name == 'skip-mode-reset':
            function, reread, binding = compiler_entry(child / 'entry', compiler,
                (child / 'candidate/candidate-self.hepta').read_bytes())
            observed = dirty_workspace(child / 'dirty-workspace', function,
                baseline_new, baseline_old, expect_match=False)
            reread()
            assert any('old-after-new' in value for value in observed['mismatches'])
            row.update(kind='native-compiler-dirty-mode-control', detected=True,
                compiler_entry=binding, dirty_workspace=observed)
        else:
            raw, emission = compile_one(child, 'changed-layout', compiler, probe_source(), accepted=True)
            try:
                frames.inspect(raw, probe_source(), compact=True)
            except (AssertionError, ValueError) as error:
                expected_failure = {'old-private-frame': 'private-frame', 'old-export-frame': 'export-frame',
                    'wrong-private-result-offset': 'result-pointer', 'wrong-export-result-offset': 'result-pointer'}[name]
                assert expected_failure in str(error), (name, repr(error))
                row.update(kind='static-emitted-layout-control', detected=True, emission=emission,
                    changed_object_sha256=sha(raw), rejection=repr(error))
            else:
                raise AssertionError('native frame observer missed compiler control: ' + name)
        assert compiler.read_bytes() == executable
        rows.append(row)
        save_json(child / 'control-report.json', row)
    assert len(rows) == 7 and all(row['detected'] for row in rows)
    return rows


def metadata_controls(directory, gate, caller, provider):
    parsed = elf(caller)
    abi = parsed['sections']['.hia.abi']
    rel = parsed['sections']['.rela.text']
    assert rel['size'] == 24
    at = abi['offset'] + 32
    mutations = (
        ('contract-tag', at + 312, struct.pack('<Q', 2)),
        ('owned-public-type', at + 40, struct.pack('<Q', 8)),
        ('privileged-effects', at + 32, struct.pack('<Q', 30)),
        ('invalid-symbol-index', at + 296, struct.pack('<Q', 1 << 32)),
        ('reserved-parameter', at + 40 + 15 * 8, struct.pack('<Q', 1)),
        ('relocation-addend', rel['offset'] + 16, struct.pack('<q', -3)),
    )
    rows = []
    for name, offset, replacement in mutations:
        altered = bytearray(caller)
        assert altered[offset:offset + len(replacement)] != replacement
        altered[offset:offset + len(replacement)] = replacement
        raw = bytes(altered); (directory / (name + '.o')).write_bytes(raw)
        row = native_gate(directory, gate, 'metadata-' + name, [raw, provider], accepted=False)
        row.update(static_mutated_object_executions=0)
        rows.append(row)
    return rows


def qualify(directory, paths):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=False)
    paths = {name: Path(value).resolve() for name, value in paths.items()}
    report = dict(schema='heptakernel.compact-qualification.v1', status='FAIL',
        source_refusals=[], old_profile_objects={}, capacity_cases=[], gate_observations=[],
        native_subject_calls=0, compiler_entry_calls=0, mutated_subject_executions=0,
        actual_privileged_executions=0, guest_executions=0, full_linux_acceptance='HOLD')
    def save():
        save_json(directory / 'report.json', report)
    try:
        pairs = {}
        cases = [('probe', 'compact_probe', ['mutbuf', 'readbuf', 'mutbuf'], probe_source()),
                 ('four-views', 'compact_four_views', ['mutbuf'], four_views_source()),
                 ('tail', 'compact_tail', ['u64'], tail_source())]
        cases += [('scalar-' + str(index), 'compact_scalar_' + str(index), list(parameters),
                   scalar_source(index, parameters)) for index, parameters in enumerate(SIGNATURES)]
        report['native_frames'] = {}
        for label, export, parameters, source in cases:
            current, compiled = compile_twice(directory, label, paths['compiler'], source)
            old, previous = compile_twice(directory, label + '-legacy', paths['disjoint'], legacy(source))
            old_again, preserved = compile_one(directory, label + '-old-mode-new-compiler',
                paths['compiler'], legacy(source), accepted=True)
            assert old_again == old
            binding = frames.compare(current, old, source)
            pairs[label] = dict(source=source, raw=current, legacy=old, export=export, parameters=parameters)
            report['native_frames'][label] = dict(compilation=compiled, predecessor=previous,
                old_mode_preservation=preserved, layout=binding)
        save()
        for name, source in refusals().items():
            _, row = compile_one(directory, 'refuse-' + name, paths['compiler'], source, accepted=False)
            report['source_refusals'].append(row)
        for selected in ('disjoint', 'kernel', 'core'):
            _, row = compile_one(directory, 'old-refuses-compact-' + selected, paths[selected],
                probe_source(), accepted=False)
            report['source_refusals'].append(row)
        for name in ('five-public-values', 'five-private-call-values', 'five-block-edge-values',
                     'five-import-values', 'two-private-scalar-results'):
            source = refusals()[name]
            _, row = compile_one(directory, 'predecessor-admits-' + name, paths['disjoint'],
                legacy(source), accepted=True)
            report.setdefault('new_restrictions_predecessor_acceptance', []).append(row)
        sources = [(name, (ROOT / relative).read_bytes()) for name, relative, _ in OLD_SOURCES]
        sources += [('ordinary-copy-provider', subviews.copy_provider()), ('scalar-provider', SCALAR_PROVIDER)]
        identifier = views.module('compact', ['readbuf'], 'u64',
            '  length:usize = buffer.len(a0)\n  result:u64 = int.cast(length) {"mode":"wrap"}\n  ret(result)\n')
        sources.append(('old-contextual-identifier', identifier.replace(b'a0', b'compact')))
        for name, source in sources:
            original, before = compile_one(directory, 'old-' + name, paths['disjoint'], source, accepted=True)
            current, after = compile_one(directory, 'new-' + name, paths['compiler'], source, accepted=True)
            assert original == current
            report['old_profile_objects'][name] = dict(source_sha256=sha(source), object_sha256=sha(current),
                                                       predecessor=before, current=after)
        old_compiler, row = compile_one(directory, 'old-disjoint-self-rebuild', paths['compiler'],
            paths['disjoint_source'].read_bytes(), accepted=True)
        assert old_compiler == paths['disjoint'].read_bytes()
        report['old_disjoint_self_rebuild'] = row
        payloads = (overlay.PROFILE, 'hepta.hia.program.disjoint.v1', 'hepta.hia.program.subviews.v1',
                    'hepta.hia.program.link-views.v1', 'hepta.hia.program.link-scalar.v1', 'hepta.hia.program.v8')
        compilers = (overlay.COMPILER_PROFILE, 'hepta.hia.link-compiler.v1', 'hepta.hia.view-link-compiler.v1',
                     'hepta.hia.subview-compiler.v1', 'hepta.hia.disjoint-compiler.v1')
        for profile in (*payloads, *compilers):
            bound = 10000 if profile in compilers else 8192
            executable = profile in compilers or profile == 'hepta.hia.program.v8'
            for count, accepted in ((bound, True), (bound + 1, False)):
                source = pressure_source(count, profile=profile, executable=executable)
                if profile == 'hepta.hia.program.link-scalar.v1':
                    source = source.replace(b's:readbuf,o:mutbuf,w:mutbuf', b's:u64,o:u64,w:u64')
                _, row = compile_one(directory, 'capacity-' + profile.split('.')[-2] + '-' + str(count),
                    paths['compiler'], source, accepted=accepted)
                report['capacity_cases'].append(dict(row, profile=profile, instructions=count, accepted=accepted))
        assert len(report['capacity_cases']) == 22
        provider, compiled_provider = compile_twice(directory, 'provider', paths['disjoint'], subviews.copy_provider())
        assert sha(provider) == report['old_profile_objects']['ordinary-copy-provider']['object_sha256']
        report['original_provider'] = dict(compiled_provider, source_sha256=sha(subviews.copy_provider()),
                                          old_profile_unchanged=True)
        gate_dir = directory / 'gate'; gate_dir.mkdir()
        gate_library, gate, gate_binding = load_gate(gate_dir, paths['core'])
        report['native_gate'] = gate_binding
        observations, retained, links = [], [], {}
        for label, export, parameters, source in cases:
            raw = pairs[label]['raw']
            raws = [raw, provider] if label == 'probe' else [raw]
            report['gate_observations'].append(native_gate(gate_dir, gate, label, raws, accepted=True))
            function, reread, binding = load_subject(directory / ('linked-' + label), raws, export, parameters)
            retained.append((function, reread))
            links[label] = binding
            if label == 'probe':
                for seed in range(4):
                    for source_length in (0, 1, 7, 16, 31, 33):
                        for destination_length in (0, 1, 7, 16, 31, 33):
                            state = bytes((seed * 41 + at * 23 + 13) & 255 for at in range(64))
                            incoming = bytes((seed * 31 + at * 17 + 29) & 255 for at in range(source_length))
                            outgoing = bytes((seed * 53 + at * 7 + 91) & 255 for at in range(destination_length))
                            observations.append(call_observation(export, function, parameters, [state, incoming, outgoing]))
            elif label == 'four-views':
                for seed in range(8):
                    data = bytes((seed * 37 + at * 19 + 71) & 255 for at in range(64))
                    observations.append(call_observation(export, function, parameters, [data]))
            elif label == 'tail':
                for value in (0, 1, 2, 17):
                    observations.append(call_observation(export, function, parameters, [value]))
            else:
                for vector in range(4):
                    observations.append(call_observation(export, function, parameters, scalar_values(parameters, vector)))
        assert len(observations) == 204
        transport = replay_observations(directory, observations)
        transport.update(linked_bindings=links, original_provider_admitted_calls=144,
            observed_provider_import_counter_available=False, original_provider_changed=False,
            old_private_frame_bytes_saved_per_function=496, old_export_frame_bytes_saved=48)
        report.update(transport=transport, native_subject_calls=204)
        report['metadata_controls'] = metadata_controls(gate_dir, gate, pairs['probe']['raw'], provider)
        function, reread, entry_binding = compiler_entry(directory / 'compiler-entry',
            paths['compiler'], paths['compiler_source'].read_bytes())
        report['compiler_entry'] = entry_binding
        report['dirty_workspace'] = dirty_workspace(directory / 'dirty-workspace', function,
            pairs['probe']['raw'], pairs['probe']['legacy'], expect_match=True)
        reread()
        report['compiler_controls'] = compiler_controls(directory / 'compiler-controls', paths,
            pairs['probe']['raw'], pairs['probe']['legacy'])
        for subject, verify_loaded in retained:
            verify_loaded()
        assert (directory / 'provider-first.o').read_bytes() == provider
        final_gate = elf((gate_dir / 'gate.so').read_bytes())
        gate_text = final_gate['sections']['.text']
        gate_base = C.cast(gate, C.c_void_p).value - final_gate['symbols']['f0']['value']
        assert C.string_at(gate_base + gate_text['address'], gate_text['size']) == gate_text['data']
        assert all(row['detected'] for row in report['compiler_controls'])
        report.update(status='PASS', compiler_source_refusals=len(report['source_refusals']),
            static_native_metadata_refusals=6, native_compiler_defect_controls=7,
            static_emitted_layout_controls=4, native_admission_controls=2,
            native_dirty_mode_controls=1, compiler_entry_calls=24,
            old_profile_objects_byte_identical=True, old_capacities_unchanged=True,
            all_loaded_text_reread=True, ordinary_native_gate_unchanged=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'compiler-dir', 'disjoint-compiler-dir', 'kernel-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    import bootstrap_hia_compact as bootstrap
    selected = bootstrap.validate_compiler(args.compiler_dir)
    before = bootstrap.identities()
    upstream = bootstrap.disjoint.validate_upstream(args.root)
    report = qualify(args.output, dict(compiler=args.compiler_dir / 'compiler-rebuilt-2',
        compiler_source=args.compiler_dir / 'candidate/candidate-self.hepta',
        disjoint=args.disjoint_compiler_dir / 'compiler-rebuilt-2',
        disjoint_source=args.disjoint_compiler_dir / 'candidate/candidate-self.hepta',
        kernel=args.kernel_compiler_dir / 'compiler-rebuilt-2', core=args.core_compiler, upstream=args.root))
    assert selected == bootstrap.validate_compiler(args.compiler_dir)
    assert before == bootstrap.identities() and upstream == bootstrap.disjoint.validate_upstream(args.root)
    print(json.dumps(dict(status=report['status'], native_subject_calls=report['native_subject_calls'],
        compiler_entry_calls=report['compiler_entry_calls'],
        compiler_source_refusals=report['compiler_source_refusals'],
        native_compiler_defect_controls=report['native_compiler_defect_controls']), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
