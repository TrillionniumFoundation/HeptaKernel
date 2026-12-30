#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic CRC16 owners, full-width metadata, and returning witnesses."""
from copy import deepcopy

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
BAD = (-22) & MASK
EXPORTS = {'checksum': 'native_linux_crc16_v1'}
SCALAR_FIELDS = ('nbytes', 'raw_crc')


def unsigned(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError('Exact unsigned 64-bit integer required')
    return value


def pattern(length, seed=17):
    return bytes((index * 73 + (index // 256) * 17 + seed) % 256 for index in range(length))


def reverse(value, width):
    result = 0
    for _ in range(width):
        result = result * 2 + value % 2
        value //= 2
    return result


def table_entry(byte):
    """Long division by x^16+x^15+x^2+1, with reflected byte conventions."""
    value = reverse(byte, 8) << 16
    while value.bit_length() > 16:
        value ^= 0x18005 << (value.bit_length() - 17)
    return reverse(value, 16)


TABLE = tuple(table_entry(byte) for byte in range(256))


def checksum(data, raw_crc):
    crc = unsigned(raw_crc) % 65536
    for byte in data:
        crc = (crc // 256) ^ TABLE[(crc % 256) ^ byte]
    return crc


def case(name, operation='checksum', *, root=None, view_offset=0,
         view_length=None, nbytes=0, raw_crc=0):
    if operation not in EXPORTS or type(name) is not str or not name:
        raise ValueError('Named CRC16 checksum operation required')
    owner = pattern(64) if root is None else bytes(root)
    if view_length is None:
        view_length = len(owner) - view_offset
    return dict(id=name, label=name, entry=EXPORTS[operation], operation=operation,
                roots_hex=[owner.hex()], views=[dict(root=0, offset=view_offset, length=view_length)],
                nbytes=nbytes, raw_crc=raw_crc)


def admission(operation, length, nbytes=0, raw_crc=0):
    if operation not in EXPORTS:
        raise ValueError('Unknown CRC16 operation')
    for value in (length, nbytes, raw_crc):
        unsigned(value)
    admitted = nbytes <= length
    return dict(admitted=admitted, no_access=not admitted or nbytes == 0,
                normalized_crc=raw_crc % 65536)


def model(row, *, crc_override=None):
    if row['operation'] not in EXPORTS or row['entry'] != EXPORTS[row['operation']]:
        raise ValueError('Exact CRC16 public entry required')
    if type(row['id']) is not str or not row['id'] or row['id'] != row['label']:
        raise ValueError('Stable complete case label required')
    if len(row['roots_hex']) != 1 or len(row['views']) != 1:
        raise ValueError('One complete owner and one view required')
    owner = bytes.fromhex(row['roots_hex'][0])
    view = row['views'][0]
    if set(view) != {'root', 'offset', 'length'}:
        raise ValueError('Exact view shape required')
    for value in view.values():
        unsigned(value)
    if view['root'] != 0 or view['offset'] > len(owner) or view['length'] > len(owner) - view['offset']:
        raise ValueError('View must fit the complete captured owner')
    values = {name: unsigned(row[name]) for name in SCALAR_FIELDS}
    carry = row.get('crc_from_previous', False)
    if type(carry) is not bool or (carry and crc_override is None):
        raise ValueError('A retained step requires its side-specific previous return')
    if crc_override is not None:
        values['raw_crc'] = unsigned(crc_override)
    shape = admission(row['operation'], view['length'], **values)
    start = view['offset']
    returned = checksum(owner[start:start + values['nbytes']], values['raw_crc']) if shape['admitted'] else BAD
    return dict(return_u64=returned, roots_after_hex=[owner.hex()],
                original_c_admitted=shape['admitted'],
                original_c_return=returned if shape['admitted'] else None,
                effective_raw_crc=values['raw_crc'], **shape)


def cases():
    for byte in range(256):
        offset = byte % 8
        owner = pattern(offset, byte) + bytes([byte]) + pattern(7, byte + 1)
        yield case(f'table/{byte}', root=owner, view_offset=offset, view_length=1, nbytes=1)
    for high in (0, 1, 127, 128, 255):
        for low in range(256):
            for message_index, message in enumerate((b'\x00', b'\xFF', b'123456789')):
                offset = (high + low) % 8
                yield case(f'initial/{high}/{low}/{message_index}',
                    root=pattern(offset) + message + pattern(11, low),
                    view_offset=offset, view_length=len(message), nbytes=len(message),
                    raw_crc=(1 << 63) | (high << 8) | low)
    for low in (0, 1, 255, 256, 0x8000, 0xA55A, 65535):
        for carrier in (0, 1 << 16, 1 << 32, 1 << 63, MASK & ~65535):
            for index, message in enumerate((b'', b'\x00', b'\xFF', bytes(range(256)), b'123456789')):
                yield case(f'carrier/{low}/{carrier}/{index}', root=pattern(5)+message+pattern(7),
                    view_offset=5, view_length=len(message), nbytes=len(message), raw_crc=carrier | low)
    for length in (0, 1, 2, 3, 7, 15, 31, 63, 64, 65, 127, 128, 255, 256,
                   257, 511, 512, 1023, 4095, 4096, 4097, 8192, 8193, 65536, 65537):
        offset = length % 7 + 3
        for count in sorted({0, 1, max(0, length-1), length, length+1, (1 << 32)+1, 1 << 63, MASK}):
            yield case(f'extent/{length}/{count}', root=pattern(offset+length+13, length % 251),
                view_offset=offset, view_length=length, nbytes=count, raw_crc=MASK)
    for bit in range(16):
        for count in (0, 1, 2, 7, 16, 31, 64):
            yield case(f'initial-bit/{bit}/{count}', root=pattern(71, bit),
                view_offset=3, view_length=64, nbytes=count, raw_crc=(1 << 32) | (1 << bit))


def protected_cases():
    for length in (0, 1, 2, 7, 15, 255, 256, 257, 4095, 4096, 4097, 8193):
        offset = 7
        for count in sorted({0, 1, length, length+1, (1 << 32)+1, MASK}):
            yield case(f'protected/{length}/{count}', root=pattern(offset+length),
                view_offset=offset, view_length=length, nbytes=count, raw_crc=(1 << 63) | 0xFFFF)


def raw_pointer_cases():
    for length in (0, 1, 255, 256, 4097, U32, 1 << 32, 1 << 63, MASK):
        for count in (0, 1, 2, 256, 4098, 1 << 32, (1 << 32)+1, 1 << 63, MASK):
            for raw_crc in (0, 1, 65535, (1 << 32) | 0xABCD, MASK):
                shape = admission('checksum', length, count, raw_crc)
                if not shape['no_access']:
                    continue
                name = f'null/checksum/{length}/{count}/{raw_crc}'
                yield dict(id=name, label=name, operation='checksum', entry=EXPORTS['checksum'],
                    lengths=[length], null_pointer=True, nbytes=count, raw_crc=raw_crc,
                    expected_return=raw_crc % 65536 if count == 0 else BAD,
                    original_c_admitted=False, **shape)


def persistent_cases():
    owner = pattern(16 + 8193 + 16, 29)
    carry = None
    plan = [
        dict(nbytes=13, raw_crc=(1 << 63) | 0xDEAD),
        dict(view_offset=29, view_length=8180, nbytes=100, crc_from_previous=True),
        dict(nbytes=0, crc_from_previous=True),
        dict(nbytes=MASK, crc_from_previous=True),
        dict(view_offset=129, view_length=8080, nbytes=4096, crc_from_previous=True,
             caller_updates=[dict(root=0, offset=156, value=0x7B)]),
        dict(view_offset=4225, view_length=3984, nbytes=3984, crc_from_previous=True),
        dict(view_offset=len(owner), view_length=0, nbytes=0, crc_from_previous=True),
        dict(view_length=0, nbytes=1, crc_from_previous=True),
        dict(view_offset=17, view_length=8192, nbytes=8192, raw_crc=0xFFFF),
        dict(nbytes=128, crc_from_previous=True,
             caller_updates=[dict(root=0, offset=16, value=1)]),
        dict(nbytes=8193, crc_from_previous=True),
        dict(view_offset=8208, view_length=1, nbytes=1, crc_from_previous=True),
        dict(nbytes=0, raw_crc=MASK),
        dict(view_offset=len(owner), view_length=0, nbytes=0, crc_from_previous=True),
        dict(nbytes=(1 << 32)+1, crc_from_previous=True),
        dict(nbytes=257, crc_from_previous=True,
             caller_updates=[dict(root=0, offset=272, value=0xAC)]),
        dict(view_offset=0, view_length=16, nbytes=16, crc_from_previous=True),
        dict(view_offset=len(owner)-16, view_length=16, nbytes=16, crc_from_previous=True),
        dict(nbytes=8193, crc_from_previous=True,
             caller_updates=[dict(root=0, offset=8208, value=0x5C)]),
        dict(nbytes=8194, crc_from_previous=True),
    ]
    rows = []
    for index, raw in enumerate(plan):
        spec = deepcopy(raw)
        chained = spec.pop('crc_from_previous', False)
        updates = spec.pop('caller_updates', [])
        mutable = bytearray(owner)
        for change in updates:
            assert change['root'] == 0 and 0 <= change['offset'] < len(owner)
            assert 0 <= change['value'] < 256
            mutable[change['offset']] = change['value']
        owner = bytes(mutable)
        spec.setdefault('view_offset', 16)
        spec.setdefault('view_length', 8193)
        row = case(f'retained/{index}', root=owner, **spec)
        row.update(caller_updates=updates, crc_from_previous=chained, retained_step=index)
        expected = model(row, crc_override=carry if chained else None)
        if expected['admitted']:
            carry = expected['return_u64']
        assert expected['roots_after_hex'] == [owner.hex()]
        rows.append(row)
    return rows


def _replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError('Mutation requires exactly one complete source occurrence')
    changed = source.replace(old, new, 1)
    assert changed != source
    return changed


def variants(source):
    definitions = [
        ('checksum-return-plus-u32', '  ret(result_crc)',
         '  result_extra:u64 = const() {"value":4294967296}\n'
         '  result_wrong:u64 = int.add.wrap(result_crc,result_extra)\n  ret(result_wrong)',
         case('incorrect/checksum-return-plus-u32', root=b'123456789', nbytes=9)),
        ('checksum-low8-initial', 'start_mask:u64 = const() {"value":65535}',
         'start_mask:u64 = const() {"value":255}',
         case('incorrect/checksum-low8-initial', root=b'', nbytes=0, raw_crc=(1 << 63) | 0x1234)),
        ('checksum-low8-result', '  ret(result_crc)',
         '  result_wrong_mask:u64 = const() {"value":255}\n'
         '  result_wrong:u64 = bit.and(result_crc,result_wrong_mask)\n  ret(result_wrong)',
         case('incorrect/checksum-low8-result', root=b'123456789', nbytes=9)),
        ('checksum-wrong-polynomial', 'bit_polynomial:u64 = const() {"value":40961}',
         'bit_polynomial:u64 = const() {"value":40963}',
         case('incorrect/checksum-wrong-polynomial', root=b'\x01', nbytes=1)),
        ('checksum-seven-bit-steps', 'read_bits:u64 = const() {"value":8}',
         'read_bits:u64 = const() {"value":7}',
         case('incorrect/checksum-seven-bit-steps', root=b'\x01', nbytes=1)),
        ('checksum-or-byte', 'read_mixed:u64 = bit.xor(read_crc,read_wide)',
         'read_mixed:u64 = bit.or(read_crc,read_wide)',
         case('incorrect/checksum-or-byte', root=b'\x01', nbytes=1, raw_crc=1)),
        ('checksum-first-byte-only', 'advance_more:bool = compare.ne(advance_left,advance_zero)',
         'advance_more:bool = compare.ne(advance_zero,advance_zero)',
         case('incorrect/checksum-first-byte-only', root=b'\x01\x02', nbytes=2)),
        ('checksum-reject-exact-extent', 'extent_fits:bool = compare.le(extent_nbytes,extent_available)',
         'extent_fits:bool = compare.lt(extent_nbytes,extent_available)',
         case('incorrect/checksum-reject-exact-extent', root=b'\x07', nbytes=1)),
    ]
    for name, old, new, witness in definitions:
        yield name, _replace(source, old, new), deepcopy(witness)
    old = '  start_zero:u64 = const() {"value":0}\n'
    changed = _replace(source, old, old +
        '  start_wrong_mask:u64 = const() {"value":4294967295}\n'
        '  start_wrong_count:u64 = bit.and(nbytes,start_wrong_mask)\n')
    changed = _replace(changed, 'compare.eq(nbytes,start_zero)', 'compare.eq(start_wrong_count,start_zero)')
    changed = _replace(changed, 'extent(data,nbytes,start_crc)', 'extent(data,start_wrong_count,start_crc)')
    yield 'checksum-low32-count', changed, case('incorrect/checksum-low32-count',
        root=b'\x07', nbytes=(1 << 32)+1, raw_crc=0x1234)


def _serial(data, initial, polynomial=0xA001, bits=8, or_byte=False):
    crc = initial % 65536
    for byte in data:
        crc = crc | byte if or_byte else crc ^ byte
        for _ in range(bits):
            crc = (crc // 2) ^ (polynomial if crc % 2 else 0)
    return crc


def incorrect_outcome(name, witness):
    """Change only the expected wrong HIA output; C uses the correct contract."""
    result = deepcopy(model(witness))
    view = witness['views'][0]
    owner = bytes.fromhex(witness['roots_hex'][0])
    data = owner[view['offset']:view['offset'] + witness['nbytes']]
    if name == 'checksum-return-plus-u32':
        result['return_u64'] += 1 << 32
    elif name == 'checksum-low8-initial':
        result['return_u64'] = checksum(data, witness['raw_crc'] % 256)
    elif name == 'checksum-low8-result':
        result['return_u64'] %= 256
    elif name == 'checksum-wrong-polynomial':
        result['return_u64'] = _serial(data, witness['raw_crc'], polynomial=0xA003)
    elif name == 'checksum-seven-bit-steps':
        result['return_u64'] = _serial(data, witness['raw_crc'], bits=7)
    elif name == 'checksum-or-byte':
        result['return_u64'] = _serial(data, witness['raw_crc'], or_byte=True)
    elif name == 'checksum-first-byte-only':
        result['return_u64'] = checksum(data[:1], witness['raw_crc'])
    elif name == 'checksum-reject-exact-extent':
        result['return_u64'] = BAD
    elif name == 'checksum-low32-count':
        changed = deepcopy(witness)
        changed['nbytes'] %= 1 << 32
        result['return_u64'] = model(changed)['return_u64']
    else:
        raise ValueError('Unknown returning CRC16 mutation')
    return result
