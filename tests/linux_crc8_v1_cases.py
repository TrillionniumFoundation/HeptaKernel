#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic CRC8 byte-owner cases, independent model and returning mutants."""
from copy import deepcopy

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
BAD = (-22) & MASK
EXPORTS = {'populate_msb': 'native_linux_crc8_populate_msb_v1',
           'populate_lsb': 'native_linux_crc8_populate_lsb_v1',
           'checksum': 'native_linux_crc8_v1'}
SCALAR_FIELDS = ('raw_polynomial', 'table_offset', 'data_offset', 'nbytes', 'raw_crc')


def unsigned(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError('Exact unsigned 64-bit integer required')
    return value


def pattern(length, seed=17):
    return bytes((index * 73 + (index // 256) * 17 + seed) % 256 for index in range(length))


def bit_byte(value, polynomial, direction):
    """Eight scalar polynomial steps, independent of Linux's table recurrence."""
    if direction not in ('msb', 'lsb'):
        raise ValueError('Unknown bit order')
    value = unsigned(value) % 256
    polynomial = unsigned(polynomial) % 256
    for _ in range(8):
        feedback = value // 128 if direction == 'msb' else value % 2
        value = (value * 2) % 256 if direction == 'msb' else value // 2
        if feedback:
            value ^= polynomial
    return value


def table(polynomial, direction):
    return bytes(bit_byte(value, polynomial, direction) for value in range(256))


def case(name, operation='checksum', *, root=None, view_offset=0,
         view_length=None, raw_polynomial=7, table_offset=0,
         data_offset=256, nbytes=0, raw_crc=0):
    if operation not in EXPORTS or type(name) is not str or not name:
        raise ValueError('Named CRC8 operation required')
    owner = pattern(272) if root is None else bytes(root)
    if view_length is None:
        view_length = len(owner) - view_offset
    return dict(id=name, label=name, entry=EXPORTS[operation], operation=operation,
        roots_hex=[owner.hex()], views=[dict(root=0, offset=view_offset, length=view_length)],
        raw_polynomial=raw_polynomial, table_offset=table_offset,
        data_offset=data_offset, nbytes=nbytes, raw_crc=raw_crc)


def admission(operation, length, raw_polynomial=0, table_offset=0,
              data_offset=0, nbytes=0, raw_crc=0):
    if operation not in EXPORTS:
        raise ValueError('Unknown CRC8 operation')
    for value in (length, raw_polynomial, table_offset, data_offset, nbytes, raw_crc):
        unsigned(value)
    if operation.startswith('populate_'):
        admitted = length >= 256
        no_access = not admitted
    else:
        admitted = (nbytes == 0 or (length >= 256 and table_offset <= length - 256 and
                     data_offset <= length and nbytes <= length - data_offset))
        no_access = not admitted or nbytes == 0
    return dict(admitted=admitted, no_access=no_access,
                normalized_polynomial=raw_polynomial % 256, normalized_crc=raw_crc % 256)


def model(row, *, crc_override=None):
    operation = row['operation']
    if operation not in EXPORTS or row['entry'] != EXPORTS[operation]:
        raise ValueError('Exact public entry required')
    if row['id'] != row['label'] or type(row['id']) is not str:
        raise ValueError('Stable complete case label required')
    if len(row['roots_hex']) != 1 or len(row['views']) != 1:
        raise ValueError('One physical owner and one view required')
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
    if type(carry) is not bool or (carry and operation != 'checksum'):
        raise ValueError('Carry is only defined for checksum steps')
    if carry and crc_override is None:
        raise ValueError('A retained checksum needs the side-specific previous return')
    if crc_override is not None:
        if operation != 'checksum':
            raise ValueError('Populate never consumes a checksum carry')
        values['raw_crc'] = unsigned(crc_override)
    shape = admission(operation, view['length'], **values)
    state = owner
    returned = BAD
    start = view['offset']
    if shape['admitted']:
        if operation.startswith('populate_'):
            data = table(values['raw_polynomial'], operation.removeprefix('populate_'))
            state = owner[:start] + data + owner[start + 256:]
            returned = 0
        else:
            returned = values['raw_crc'] % 256
            for byte in owner[start + values['data_offset']:start + values['data_offset'] + values['nbytes']]:
                returned = owner[start + values['table_offset'] + (returned ^ byte)]
    c_admitted = shape['admitted'] and (operation != 'checksum' or values['nbytes'] != 0 or
        (values['table_offset'] <= view['length'] and values['data_offset'] <= view['length']))
    c_return = returned if c_admitted and operation == 'checksum' else None
    return dict(return_u64=returned, roots_after_hex=[state.hex()],
        original_c_admitted=c_admitted, original_c_return=c_return,
        effective_raw_crc=values['raw_crc'], **shape)


def cases():
    for operation in ('populate_msb', 'populate_lsb'):
        for polynomial in range(256):
            offset = polynomial % 8
            length = 256 + polynomial % 3
            yield case(f'polynomial/{operation}/{polynomial}', operation,
                root=pattern(offset + length + 7, polynomial + 11),
                view_offset=offset, view_length=length, raw_polynomial=polynomial)
        for low in (0, 1, 7, 0x31, 0xAB, 0xD5, 255):
            for high in (1 << 32, 1 << 63, MASK & ~255):
                yield case(f'polynomial-carrier/{operation}/{high}/{low}', operation,
                    root=pattern(279), view_offset=7, view_length=256, raw_polynomial=high | low)
        for length in (0, 1, 127, 254, 255, 256, 257, 511, 512, 4096, 4097, 8193):
            yield case(f'population-extent/{operation}/{length}', operation,
                root=pattern(length + 12), view_offset=5, view_length=length,
                raw_polynomial=(1 << 63) | 7)
    for direction, polynomial in (('msb', 7), ('lsb', 0xAB), ('msb', 0x31), ('lsb', 0x8C)):
        lookup = table(polynomial, direction)
        for initial in range(256):
            for index, message in enumerate((b'', b'\xff', b'\x01\x80', b'123456789')):
                owner = b'\xB7' * 3 + lookup + b'\xC3' * 5 + message + b'\xD9' * 7
                yield case(f'initial/{direction}/{polynomial}/{initial}/{index}',
                    root=owner, view_offset=3, view_length=len(owner) - 10,
                    table_offset=0, data_offset=261, nbytes=len(message), raw_crc=(1 << 63) | initial)
        for length in (1, 2, 7, 8, 31, 63, 127, 128, 255, 256, 257,
                       4095, 4096, 4097, 8192, 8193, 65536, 65537):
            message = pattern(length, length % 251)
            yield case(f'length/{direction}/{polynomial}/{length}',
                root=lookup + message + b'\x91' * 9, view_length=256 + length,
                nbytes=length, raw_crc=MASK)
    arbitrary = (bytes(range(256)), bytes(reversed(range(256))), pattern(256), bytes(256), b'\xff' * 256)
    for table_index, lookup in enumerate(arbitrary):
        for table_at in (0, 17, 256):
            owner = bytearray(pattern(1031, 19))
            owner[5 + table_at:5 + table_at + 256] = lookup
            for data_at in (0, 1, 127, 128, 255, 256, 257, 511):
                for count in (1, 7, 256):
                    yield case(f'alias/{table_index}/{table_at}/{data_at}/{count}',
                        root=owner, view_offset=5, view_length=1024,
                        table_offset=table_at, data_offset=data_at, nbytes=count, raw_crc=0x1AB)
    for length in (0, 1, 255, 256, 257, 4097):
        for table_at, data_at in ((0, 0), (MASK, MASK), (1 << 32, 1 << 63)):
            yield case(f'empty/{length}/{table_at}/{data_at}', root=pattern(length),
                table_offset=table_at, data_offset=data_at, raw_crc=MASK)
    owner = bytes(range(256)) + b'\x07'
    for table_at, data_at, count in ((1, 256, 1), (0, 258, 1), (0, 256, 2),
        (1 << 32, 256, 1), (0, (1 << 32) + 256, 1), (0, 256, (1 << 32) + 1),
        (MASK, 0, 1), (0, MASK, 1), (0, 256, MASK), (MASK, MASK, MASK)):
        yield case(f'full-u64/{table_at}/{data_at}/{count}', root=owner,
            table_offset=table_at, data_offset=data_at, nbytes=count, raw_crc=0x101)


def protected_cases():
    """Complete owner ends immediately before an inaccessible page."""
    for operation in ('populate_msb', 'populate_lsb'):
        for length in (0, 1, 127, 254, 255, 256, 257, 4097):
            yield case(f'protected/population/{operation}/{length}', operation,
                root=pattern(length), raw_polynomial=MASK)
    lookup = bytes(range(256))
    for length in (0, 1, 2, 7, 255, 256, 257, 4096, 4097, 8193):
        message = b'\xff' * length
        yield case(f'protected/message-end/{length}', root=lookup + message, nbytes=length, raw_crc=0)
        yield case(f'protected/table-end/{length}', root=message + lookup,
            table_offset=length, data_offset=0, nbytes=length, raw_crc=0)
    for length in (0, 1, 255, 256, 257):
        for table_at, data_at, count in ((0, 0, 1), (MASK, 0, 1),
            (0, MASK, 1), (0, 0, MASK), (MASK, MASK, 0)):
            yield case(f'protected/extent/{length}/{table_at}/{data_at}/{count}',
                root=pattern(length), table_offset=table_at, data_offset=data_at,
                nbytes=count, raw_crc=MASK)


def persistent_cases():
    """One retained owner, explicit caller mutations and separate checksum carries."""
    roots = [pattern(16 + 256 + 8193 + 16)]
    carry = None
    plan = [
        dict(operation='populate_msb', view_length=256, raw_polynomial=(1 << 63) | 7),
        dict(nbytes=1, raw_crc=(1 << 63) | 0xFA),
        dict(table_offset=MASK, data_offset=MASK, nbytes=0, diverge_from_previous=True),
        dict(operation='populate_msb', view_length=256, raw_polynomial=0x131),
        dict(data_offset=257, nbytes=7, crc_from_previous=True),
        dict(data_offset=264, nbytes=4096, crc_from_previous=True),
        dict(operation='populate_lsb', view_length=255, raw_polynomial=0xAB),
        dict(nbytes=MASK, crc_from_previous=True),
        dict(data_offset=4360, nbytes=4089, crc_from_previous=True,
             caller_updates=[dict(root=0, offset=16 + 4361, value=0xBC),
                             dict(root=0, offset=0, value=0xF1)]),
        dict(operation='populate_lsb', view_length=256, raw_polynomial=(1 << 63) | 0xAB),
        dict(data_offset=0, nbytes=257, crc_from_previous=True),
        dict(table_offset=MASK, data_offset=MASK, nbytes=0, crc_from_previous=True),
        dict(nbytes=8193, raw_crc=0xDE),
        dict(view_offset=len(roots[0]), view_length=0, table_offset=0,
             data_offset=0, nbytes=0, raw_crc=(1 << 63) | 0x33),
        dict(data_offset=64, nbytes=1, crc_from_previous=True),
        dict(nbytes=1, crc_from_previous=True, force_lookup_255=True),
        dict(operation='populate_msb', raw_polynomial=0x107),
        dict(nbytes=0, crc_from_previous=True),
        dict(data_offset=256 + 8192, nbytes=1, crc_from_previous=True),
        dict(view_length=255, data_offset=0, nbytes=1, crc_from_previous=True),
    ]
    rows = []
    for index, raw_spec in enumerate(plan):
        spec = deepcopy(raw_spec)
        chained = spec.pop('crc_from_previous', False)
        updates = spec.pop('caller_updates', [])
        if spec.pop('diverge_from_previous', False):
            assert carry is not None and 0 <= carry < 256
            spec['raw_crc'] = (1 << 63) | (carry ^ 255)
        if spec.pop('force_lookup_255', False):
            assert carry is not None and 0 <= carry < 256
            updates += [dict(root=0, offset=16 + 256, value=carry ^ 255),
                        dict(root=0, offset=16 + 255, value=0xA7)]
        owner = bytearray(roots[0])
        for change in updates:
            owner[change['offset']] = change['value']
        roots = [bytes(owner)]
        spec.setdefault('view_offset', 16)
        spec.setdefault('view_length', 256 + 8193)
        row = case(f'retained/{index}', root=roots[0], **spec)
        row.update(caller_updates=updates, crc_from_previous=chained, retained_step=index)
        expected = model(row, crc_override=carry if chained else None)
        if row['operation'] == 'checksum' and expected['admitted']:
            carry = expected['return_u64']
        roots = [bytes.fromhex(value) for value in expected['roots_after_hex']]
        rows.append(row)
    return rows


def raw_pointer_cases():
    for operation in ('populate_msb', 'populate_lsb'):
        for length in (0, 1, 254, 255):
            for polynomial in (0, 7, 1 << 32, MASK):
                values = dict(raw_polynomial=polynomial, table_offset=0,
                              data_offset=0, nbytes=0, raw_crc=MASK)
                shape = admission(operation, length, **values)
                name = f'null/{operation}/{length}/{polynomial}'
                yield dict(id=name, label=name, operation=operation,
                    entry=EXPORTS[operation], lengths=[length], null_pointer=True,
                    expected_return=BAD, original_c_admitted=False, **values, **shape)
    for length in (0, 1, 255, 256, 257, 4097, 1 << 32, 1 << 63, MASK):
        for table_at, data_at in ((0, 0), (MASK, 0), (0, MASK), (1 << 32, 1 << 32)):
            for count in (0, 1, 256, 1 << 32, MASK):
                values = dict(raw_polynomial=MASK, table_offset=table_at,
                              data_offset=data_at, nbytes=count, raw_crc=MASK)
                shape = admission('checksum', length, **values)
                if shape['no_access']:
                    name = f'null/checksum/{length}/{table_at}/{data_at}/{count}'
                    yield dict(id=name, label=name, operation='checksum',
                        entry=EXPORTS['checksum'], lengths=[length], null_pointer=True,
                        expected_return=255 if count == 0 else BAD,
                        original_c_admitted=False, **values, **shape)


def _function_replace(source, operation, old, new):
    start = source.index('fn ' + EXPORTS[operation] + '(')
    stop = source.index('\nend\n', start) + len('\nend\n')
    body = source[start:stop]
    if body.count(old) != 1:
        raise ValueError('Mutation requires exactly one complete source occurrence')
    changed = source[:start] + body.replace(old, new, 1) + source[stop:]
    assert changed != source
    return changed


def variants(source):
    definitions = [
        ('msb-feedback-bit', 'populate_msb', 'outer_edge:u64 = const() {"value":128}',
         'outer_edge:u64 = const() {"value":64}', case('incorrect/msb-feedback-bit', 'populate_msb', raw_polynomial=7)),
        ('lsb-feedback-bit', 'populate_lsb', 'outer_edge:u64 = const() {"value":1}',
         'outer_edge:u64 = const() {"value":2}', case('incorrect/lsb-feedback-bit', 'populate_lsb', raw_polynomial=0xAB)),
        ('populate-returns-one', 'populate_msb', 'success_status:u64 = const() {"value":0}',
         'success_status:u64 = const() {"value":1}', case('incorrect/populate-returns-one', 'populate_msb')),
        ('checksum-return-plus-u32', 'checksum', '  ret(result_crc)',
         '  result_extra:u64 = const() {"value":4294967296}\n'
         '  result_wrong:u64 = int.add.wrap(result_crc,result_extra)\n  ret(result_wrong)',
         case('incorrect/checksum-return-plus-u32', root=table(7, 'msb') + b'123456789', nbytes=9)),
        ('checksum-or-index', 'checksum', 'read_mixed:u64 = bit.xor(read_crc,read_wide)',
         'read_mixed:u64 = bit.or(read_crc,read_wide)',
         case('incorrect/checksum-or-index', root=bytes(range(256)) + b'\x01', nbytes=1, raw_crc=1)),
        ('checksum-first-byte-only', 'checksum', 'read_more:bool = compare.ne(read_left,read_zero)',
         'read_more:bool = compare.ne(read_zero,read_zero)',
         case('incorrect/checksum-first-byte-only', root=bytes(range(256)) + b'\x01\x02', nbytes=2)),
    ]
    for name, operation, old, new, witness in definitions:
        yield name, _function_replace(source, operation, old, new), deepcopy(witness)
    for field in ('nbytes', 'table_offset', 'data_offset'):
        suffix = {'nbytes': 'count', 'table_offset': 'table-offset', 'data_offset': 'data-offset'}[field]
        name = 'checksum-low32-' + suffix
        insertion = ('  start_wrong_mask:u64 = const() {"value":4294967295}\n'
                     f'  start_wrong_value:u64 = bit.and({field},start_wrong_mask)\n')
        old = '  start_zero:u64 = const() {"value":0}\n'
        changed = _function_replace(source, 'checksum', old, old + insertion)
        old = 'extent_size(pool,table_offset,data_offset,nbytes,start_crc)'
        args = ['pool', 'table_offset', 'data_offset', 'nbytes', 'start_crc']
        args[{'table_offset': 1, 'data_offset': 2, 'nbytes': 3}[field]] = 'start_wrong_value'
        changed = _function_replace(changed, 'checksum', old, 'extent_size(' + ','.join(args) + ')')
        if field == 'nbytes':
            changed = _function_replace(changed, 'checksum', 'compare.eq(nbytes,start_zero)',
                                        'compare.eq(start_wrong_value,start_zero)')
        kwargs = dict(table_offset=0, data_offset=256, nbytes=1)
        kwargs[field] += 1 << 32
        witness = case('incorrect/' + name, root=bytes(range(256)) + b'\x07', **kwargs)
        yield name, changed, witness


def incorrect_outcome(name, witness):
    """Expected wrong HIA outputs; C admission always belongs to the correct contract."""
    result = deepcopy(model(witness))
    if name in ('msb-feedback-bit', 'lsb-feedback-bit'):
        owner = bytes.fromhex(witness['roots_hex'][0])
        at = witness['views'][0]['offset']
        result['roots_after_hex'] = [(owner[:at] + bytes(256) + owner[at + 256:]).hex()]
    elif name == 'populate-returns-one':
        result['return_u64'] = 1
    elif name == 'checksum-return-plus-u32':
        result['return_u64'] += 1 << 32
    elif name == 'checksum-or-index':
        result['return_u64'] = 1
    elif name == 'checksum-first-byte-only':
        changed = deepcopy(witness)
        changed['nbytes'] = 1
        result['return_u64'] = model(changed)['return_u64']
    elif name in ('checksum-low32-count', 'checksum-low32-table-offset', 'checksum-low32-data-offset'):
        field = {'checksum-low32-count': 'nbytes', 'checksum-low32-table-offset': 'table_offset',
                 'checksum-low32-data-offset': 'data_offset'}[name]
        changed = deepcopy(witness)
        changed[field] %= 1 << 32
        result['return_u64'] = model(changed)['return_u64']
    else:
        raise ValueError('Unknown returning CRC8 mutation')
    return result
