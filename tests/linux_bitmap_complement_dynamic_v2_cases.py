#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-integer model and cases for dynamic bitmap complement."""
from __future__ import annotations
from copy import deepcopy
from itertools import product

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
BAD = (-22) & MASK
EXPORTS = {'complement': 'native_linux_bitmap_complement64_v2',
           'inplace': 'native_linux_bitmap_complement_inplace64_v2'}


def case(name, operation='complement', nbits=8, *, destination=None, source=None,
         offsets=(0, 0), lengths=None):
    roots = [b'\xA5'*16 if destination is None else bytes(destination),
             bytes(range(16)) if source is None else bytes(source)]
    if lengths is None:
        lengths = tuple(len(raw)-offset for raw, offset in zip(roots, offsets))
    return dict(id=name, operation=operation, nbits=nbits, roots_hex=[raw.hex() for raw in roots],
                views=[dict(root=index, offset=offset, length=length)
                       for index, (offset, length) in enumerate(zip(offsets, lengths))])


def admission(operation, lengths, raw_nbits, *, variant=None):
    assert operation in EXPORTS and len(lengths) == 2
    assert all(type(value) is int and 0 <= value <= MASK for value in (*lengths, raw_nbits))
    count = raw_nbits % 4294967296
    if variant == 'size-wrap32':
        required = (((count+63) % 4294967296)//64)*8
    elif variant == 'byte-rounding':
        required = (count+7)//8
    else:
        required = ((count+63)//64)*8
    admitted = lengths[0] >= required and (operation == 'inplace' or lengths[1] >= required)
    if variant == 'legacy-capture-cap':
        admitted = admitted and lengths[0] <= 4096
    if variant == 'legacy-count-cap':
        admitted = admitted and count <= 32768
    return dict(admitted=admitted, normalized_nbits=count, computed_extent_bytes=required,
                required_bytes=required if admitted else None, no_access=not admitted or required == 0)


def model(row, *, variant=None):
    roots = [bytes.fromhex(raw) for raw in row['roots_hex']]
    views = row['views']
    assert len(roots) == len(views) == 2
    for index, view in enumerate(views):
        assert set(view) == {'root', 'offset', 'length'} and view['root'] == index
        assert all(type(value) is int for value in view.values())
        assert 0 <= view['offset'] <= len(roots[index])
        assert 0 <= view['length'] <= len(roots[index])-view['offset']
    shape = admission(row['operation'], [view['length'] for view in views], row['nbits'], variant=variant)
    state = roots[0]
    if shape['admitted']:
        required = shape['required_bytes']
        written = max(0, required-1) if variant == 'skips-last-byte' else required
        source_index = 0 if row['operation'] == 'inplace' else 1
        origin = views[source_index]['offset']
        old = roots[source_index][origin:origin+written]
        if variant == 'copy-not-complement':
            prefix = old
        elif variant == 'inplace-clears' and row['operation'] == 'inplace':
            prefix = bytes(written)
        else:
            whole = int.from_bytes(old, 'little')
            prefix = (whole ^ ((1 << (8*written))-1)).to_bytes(written, 'little')
        at = views[0]['offset']
        state = state[:at]+prefix+state[at+written:]
    status = (1 if variant == 'returns-one' else 0) if shape['admitted'] else BAD
    return dict(return_u64=status, roots_after_hex=[state.hex(), roots[1].hex()],
                original_c_admitted=shape['admitted'], **shape)


def cases():
    for operation in EXPORTS:
        for bits in range(259):
            required = ((bits+63)//64)*8
            source = bytes((index*29+bits*7+19) & 255 for index in range(required+16))
            for tail in (0, 1, 7):
                yield case(f'boundary/{operation}/{bits}/{tail}', operation, bits,
                           destination=bytes((index*13+bits+73) & 255 for index in range(required+16)),
                           source=source, lengths=(required+tail, required+tail))
        for value in range(256):
            for bits in (1, 7, 8, 9, 63, 64, 65):
                yield case(f'byte/{operation}/{value}/{bits}', operation, bits,
                           destination=bytes([value])*24, source=bytes([value])*24)
        for bits in (1, 63, 64, 65, 511, 512, 513, 32767, 32768, 32769, 65535, 65536, 65537):
            required = ((bits+63)//64)*8
            for role in (0, 1):
                for size in sorted({0, required-1, required, required+1}):
                    lengths = [required+8, required+8]
                    lengths[role] = size
                    yield case(f'extent/{operation}/{bits}/{role}/{size}', operation, bits,
                               destination=b'\xB3'*(required+8), source=b'\x6C'*(required+8), lengths=tuple(lengths))
        for bits in (0, 1, 63, 64, 65, 129):
            for dst_offset, src_offset in product(range(8), repeat=2):
                yield case(f'offset/{operation}/{bits}/{dst_offset}/{src_offset}', operation, bits,
                           destination=b'\xD3'*64, source=bytes(range(64)),
                           offsets=(dst_offset, src_offset), lengths=(32, 32))
        for low in (0, 1, 63, 64, 65, 129, 32768, 32769):
            required = ((low+63)//64)*8
            for high in (0, 1 << 32, 1 << 63, MASK & ~U32):
                yield case(f'carrier/{operation}/{low}/{high}', operation, high | low,
                           destination=b'\xE5'*(required+8), source=b'\x93'*(required+8))
        for low in range(0xFFFFFFB8, 0x100000000):
            yield case(f'u32-nonwrap/{operation}/{low}', operation, low,
                       destination=b'\xD7'*24, source=b'\x6B'*24)
        for length in (4096, 4097, 8192, 8193, 65536, 65537):
            yield case(f'large-capture/{operation}/{length}', operation, (length//8)*64,
                       destination=bytes((i*11+23) & 255 for i in range(length)),
                       source=bytes((i*37+11) & 255 for i in range(length)))
        for bits in (8*1048576-1, 8*1048576):
            payload = bytes(range(256))*4096
            yield case(f'one-mib/{operation}/{bits}', operation, bits,
                       destination=payload+b'\xD9'*8, source=payload[::-1]+b'\xA6'*8)
        for bits in (0x7FFFFFFF, 0x80000000, 0xFFFFFF80, 0xFFFFFFBF, 0xFFFFFFC0):
            yield case(f'large-extent-refusal/{operation}/{bits}', operation, bits,
                       destination=b'\xA7'*64, source=b'\x39'*64)


def protected_cases():
    for operation in EXPORTS:
        for bits in (0, 1, 7, 8, 31, 32, 63, 64, 65, 127, 128, 129, 32769, 65537):
            required = ((bits+63)//64)*8
            yield case(f'protected/exact/{operation}/{bits}', operation, bits,
                       destination=b'\xE7'*required, source=b'\x93'*required)
            if required:
                yield case(f'protected/short-dst/{operation}/{bits}', operation, bits,
                           destination=b'\xF1'*(required-1), source=b'\x6B'*required)
                yield case(f'protected/short-src/{operation}/{bits}', operation, bits,
                           destination=b'\xF1'*required, source=b'\x6B'*(required-1))
        for bits in range(0xFFFFFFC1, 0x100000000):
            yield case(f'protected/nonwrapping-refusal/{operation}/{bits}', operation, bits,
                       destination=b'', source=b'')


def persistent_cases():
    roots = [bytes((index*17+23) & 255 for index in range(8208)),
             bytes((index*31+17) & 255 for index in range(8208))]
    plan = (('complement', 65, 8208, 8208), ('inplace', 65, 8208, 0),
            ('inplace', 65, 8208, 0), ('complement', 32769, 8208, 8208),
            ('inplace', 65537, 8208, 0), ('complement', 65, 7, 8208),
            ('inplace', U32, 8208, 0), ('complement', 65537, 8208, 8208),
            ('inplace', 0, 0, 0), ('complement', 1, 8208, 8208),
            ('inplace', (1 << 32)+65, 8208, 0), ('complement', 0xFFFFFFC0, 8208, 8208),
            ('complement', 129, 8208, 8), ('inplace', 129, 8208, 0))
    rows = []
    for index, (operation, bits, dst_len, src_len) in enumerate(plan):
        updates = []
        if index in (3, 10):
            updates = [dict(root=1, offset=0, value=0xA0+index), dict(root=0, offset=8207, value=0x40+index)]
        if index == 12:
            updates = [dict(root=1, offset=16, value=0x73)]
        for update in updates:
            raw = bytearray(roots[update['root']]); raw[update['offset']] = update['value']; roots[update['root']] = bytes(raw)
        row = case(f'retained/{index}', operation, bits, destination=roots[0], source=roots[1], lengths=(dst_len, src_len))
        row['caller_updates'] = updates
        rows.append(row)
        roots = [bytes.fromhex(raw) for raw in model(row)['roots_after_hex']]
    return rows


def raw_pointer_cases():
    for operation in EXPORTS:
        for lengths in product((0, 7, 8, 4097, 536870904, 536870912, 1 << 63, MASK), repeat=2):
            for count in (0, 1, 65, 1 << 32, (1 << 32)+65, 0xFFFFFFC0, 0xFFFFFFC1, U32, MASK):
                shape = admission(operation, lengths, count)
                if shape['no_access']:
                    yield dict(id=f'raw/{operation}/{lengths}/{count}', operation=operation, lengths=list(lengths),
                               nbits=count, expected_return=0 if shape['admitted'] else BAD, **shape)


def variants(source):
    names = ('legacy-capture-cap', 'legacy-count-cap', 'size-wrap32', 'byte-rounding',
             'skips-last-byte', 'copy-not-complement', 'inplace-clears', 'returns-one')
    for name in names:
        changed = source
        witness = case('incorrect/'+name, nbits=1)
        if name in ('legacy-capture-cap', 'legacy-count-cap'):
            for operation in EXPORTS:
                prefix = 'source,destination' if operation == 'complement' else 'destination'
                old = '  jump extent_destination('+prefix+',start_required)'
                assert changed.count(old) == 1
                if name == 'legacy-count-cap':
                    new = ('  start_legacy_limit:u64 = const() {"value":32768}\n'
                           '  start_legacy_ok:bool = compare.le(start_nbits,start_legacy_limit)\n')
                else:
                    new = ('  start_legacy_size:usize = buffer.len(destination)\n'
                           '  start_legacy_cap:usize = const() {"value":4096}\n'
                           '  start_legacy_ok:bool = compare.le(start_legacy_size,start_legacy_cap)\n')
                changed = changed.replace(old, new+'  branch start_legacy_ok extent_destination('+prefix+',start_required) invalid()')
            witness = case('incorrect/'+name, nbits=0 if name == 'legacy-capture-cap' else 32769,
                           destination=b'\xA5'*4104, source=b'\x39'*4104)
        elif name == 'size-wrap32':
            changed = changed.replace('  start_words:u64 = int.shr.checked(start_padded,start_word_shift)',
                '  start_wrapped:u64 = bit.and(start_padded,start_u32_mask)\n'
                '  start_words:u64 = int.shr.checked(start_wrapped,start_word_shift)')
            witness = case('incorrect/'+name, nbits=U32)
        elif name == 'byte-rounding':
            changed = changed.replace('start_padding:u64 = const() {"value":63}', 'start_padding:u64 = const() {"value":7}')
            changed = changed.replace('start_word_shift:u64 = const() {"value":6}', 'start_word_shift:u64 = const() {"value":3}')
            changed = changed.replace('start_byte_shift:u64 = const() {"value":3}', 'start_byte_shift:u64 = const() {"value":0}')
        elif name == 'skips-last-byte':
            changed = changed.replace('  initialize_limit:usize = int.cast(initialize_required) {"mode":"wrap"}',
                '  initialize_full_limit:usize = int.cast(initialize_required) {"mode":"wrap"}\n'
                '  initialize_limit:usize = int.sub.wrap(initialize_full_limit,initialize_one)')
        elif name == 'copy-not-complement':
            changed = changed.replace('write_inverse:u64 = int.sub.wrap(write_byte_mask,write_wide)',
                                      'write_inverse:u64 = int.cast(write_wide) {"mode":"wrap"}')
        elif name == 'inplace-clears':
            old = 'write_old:u8 = buffer.load(write_destination,write_at)'
            assert changed.count(old) == 1
            changed = changed.replace(old, 'write_old:u8 = const() {"value":255}')
            witness = case('incorrect/'+name, operation='inplace', nbits=1)
        else:
            changed = changed.replace('success_value:u64 = const() {"value":0}', 'success_value:u64 = const() {"value":1}')
        assert changed != source, name
        yield name, changed, deepcopy(witness)


def incorrect_outcome(name, witness):
    assert name in {'legacy-capture-cap', 'legacy-count-cap', 'size-wrap32', 'byte-rounding',
                    'skips-last-byte', 'copy-not-complement', 'inplace-clears', 'returns-one'}
    return model(witness, variant=name)
