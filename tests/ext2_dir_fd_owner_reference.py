#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent tuple-state and complete-context reference for typed directory FDs.

No native function is called here. The mapper result and logical directory bytes
are supplied by independent raw-image fixtures or retained debugfs exports.
"""
from __future__ import annotations
import struct, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory FD reference requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_emit_batch_reference as coordinator

MASK = (1 << 64) - 1
MAX_POSITION = (1 << 63) - 1
CONTEXT = 1336192
OUTPUT = 4096
HEADER, ROWS, STATE, STATE_BYTES, MIRROR = 128, 192, 704, 8992, 9696
REPLY, STAGE, COORD = 18688, 19200, 23296
MAGIC = int.from_bytes(b'DIROFD01', 'little')
INIT, OPEN, DISPATCH = ('native_ext2_dir_fd_' + s for s in ('init', 'open', 'dispatch'))
EXPORTS = (INIT, OPEN, DISPATCH)
poison = coordinator.poison

def get(raw, at=0):
    return struct.unpack_from('<Q', raw, at)[0]

def put(raw, at, *values):
    struct.pack_into('<' + 'Q' * len(values), raw, at, *(x & MASK for x in values))

def decode(raw):
    assert len(raw) == STATE_BYTES
    return dict(fd=[list(struct.unpack_from('<4Q', raw, i * 32)) for i in range(8)],
                flags=[list(struct.unpack_from('<2Q', raw, 256 + i * 16)) for i in range(8)],
                ofd=[list(struct.unpack_from('<6Q', raw, 384 + i * 48)) for i in range(8)],
                inodes=[(get(raw, 768 + i * 4112), get(raw, 776 + i * 4112),
                         raw[784 + i * 4112:4880 + i * 4112]) for i in range(2)])

def encode(state):
    raw = bytearray(STATE_BYTES)
    for i in range(8):
        put(raw, i * 32, *state['fd'][i])
        put(raw, 256 + i * 16, *state['flags'][i])
        put(raw, 384 + i * 48, *state['ofd'][i])
    for i, (generation, size, payload) in enumerate(state['inodes']):
        assert len(payload) == 4096
        put(raw, 768 + i * 4112, generation, size)
        raw[784 + i * 4112:4880 + i * 4112] = payload
    return bytes(raw)

def valid_state(raw):
    if len(raw) != STATE_BYTES:
        return False
    state = decode(raw)
    counts = [0] * 8
    for fd, flags in zip(state['fd'], state['flags']):
        generation, object_id, mode, reserved = fd
        if object_id > 8 or mode > 3 or reserved or flags[0] != generation or flags[1] > 1:
            return False
        if object_id == 0:
            if mode or flags[1]:
                return False
        else:
            if mode == 0:
                return False
            counts[object_id - 1] += 1
            target = state['ofd'][object_id - 1]
            if not target[1] or target[3] != mode or not target[5]:
                return False
    for index, row in enumerate(state['ofd']):
        generation, inode, cursor, mode, append, references = row
        if references != counts[index]:
            return False
        if inode == 0:
            if any(row[2:]):
                return False
        elif not (generation > 0 and 1 <= inode <= 2 and cursor <= MAX_POSITION
                  and 1 <= mode <= 3 and append in (0, 1024) and references > 0):
            return False
    return all(size <= 4096 for _, size, _ in state['inodes'])

def canonical(bindings=()):
    state = dict(fd=[[10 * (i + 1), 0, 0, 0] for i in range(8)],
                 flags=[[10 * (i + 1), 0] for i in range(8)],
                 ofd=[[100 * (i + 1), 0, 0, 0, 0, 0] for i in range(8)],
                 inodes=[(1000, 6, b'abcdef' + bytes(4090)),
                         (2000, 6, b'UVWXYZ' + bytes(4090))])
    for row in bindings:
        fd, index = row['fd'], row.get('object', row['fd'])
        assert state['fd'][fd][1] == 0
        mode = row.get('mode', 1)
        generation = row.get('fd_generation', state['fd'][fd][0])
        state['fd'][fd] = [generation, index + 1, mode, 0]
        state['flags'][fd] = [generation, row.get('cloexec', 0)]
        target = state['ofd'][index]
        proposed = [row.get('ofd_generation', target[0]), row.get('inode', 1),
                    row.get('cursor', 0), mode, row.get('append', 0)]
        if target[5]:
            assert target[:5] == proposed
        target[:5] = proposed
        target[5] += 1
    raw = encode(state)
    assert valid_state(raw)
    return raw

def context(raw_state=None, *, salt=173):
    raw = bytearray(poison(CONTEXT, salt))
    raw[HEADER:STATE] = bytes(STATE - HEADER)
    raw[MIRROR:MIRROR + STATE_BYTES] = bytes(STATE_BYTES)
    raw[STATE:STATE + STATE_BYTES] = canonical() if raw_state is None else raw_state
    return bytes(raw)

def request(raw, nr=217, fd=0, argument=0, count=4096):
    after = bytearray(raw)
    put(after, 0, nr)
    put(after, 24, fd, argument, count)
    return bytes(after)

def refresh(raw, state):
    packed = encode(state)
    raw[STATE:STATE + STATE_BYTES] = packed
    for i, ofd in enumerate(state['ofd']):
        start = ROWS + 64 * i
        if ofd[1] == 0:
            raw[start:start + 64] = bytes(64)
        else:
            put(raw, start + 8, ofd[0], ofd[1])
    raw[MIRROR:MIRROR + STATE_BYTES] = packed

def bound(raw):
    if raw[HEADER:HEADER + 16] != struct.pack('<QQ', MAGIC, 1) or any(raw[144:192]):
        return False
    packed = raw[STATE:STATE + STATE_BYTES]
    if not valid_state(packed) or packed != raw[MIRROR:MIRROR + STATE_BYTES]:
        return False
    state = decode(packed)
    for index, ofd in enumerate(state['ofd']):
        row = struct.unpack_from('<8Q', raw, ROWS + 64 * index)
        kind, generation, carrier, ext_inode, size, *reserved = row
        if ofd[1] == 0:
            if any(row):
                return False
        elif generation != ofd[0] or carrier != ofd[1] or any(reserved):
            return False
        elif kind == 1:
            if ext_inode or size:
                return False
        elif kind == 2:
            if not (ofd[1] == 1 and ofd[3] == 1 and ofd[4] == 0
                    and 1 <= ext_inode <= 0xffffffff and 1024 <= size <= 1048576 and size % 1024 == 0):
                return False
        else:
            return False
    return True

def cursor_commit(raw, state, index, position):
    target = state['ofd'][index]
    if position == target[2]:
        return position
    if target[0] == MASK:
        return -75
    target[0] += 1
    target[2] = position
    refresh(raw, state)
    return position

def close_or_dup(state, nr, fd):
    if fd >= 8 or state['fd'][fd][1] == 0:
        return -9
    source = state['fd'][fd]
    target = state['ofd'][source[1] - 1]
    if target[0] == MASK:
        return -75
    if nr == 3:
        if source[0] == MASK:
            return -75
        source[0] += 1
        source[1:] = [0, 0, 0]
        state['flags'][fd] = [source[0], 0]
        target[0] += 1
        target[5] -= 1
        if target[5] == 0:
            target[1:] = [0] * 5
        return 0
    empty = next((i for i, row in enumerate(state['fd']) if row[1] == 0), None)
    if empty is None:
        return -24
    if state['fd'][empty][0] >= MASK - 1:
        return -75
    state['fd'][empty] = [state['fd'][empty][0] + 1, source[1], source[2], 0]
    state['flags'][empty] = [state['fd'][empty][0], 0]
    target[0] += 1
    target[5] += 1
    return empty

def replace(state, nr, source_fd, destination_fd, flags):
    if nr == 292 and (flags not in (0, 524288) or source_fd == destination_fd):
        return -22
    if source_fd >= 8 or destination_fd >= 8 or state['fd'][source_fd][1] == 0:
        return -9
    if source_fd == destination_fd:
        return destination_fd
    source = state['fd'][source_fd]
    destination = state['fd'][destination_fd]
    if destination[0] >= MASK - 1:
        return -75
    source_index = source[1] - 1
    previous_index = destination[1] - 1 if destination[1] else None
    shared = previous_index == source_index
    if not shared and (state['ofd'][source_index][0] == MASK
                       or previous_index is not None and state['ofd'][previous_index][0] == MASK):
        return -75
    generation = destination[0] + 1
    state['fd'][destination_fd] = [generation, source[1], source[2], 0]
    state['flags'][destination_fd] = [generation, int(nr == 292 and flags == 524288)]
    if not shared:
        state['ofd'][source_index][0] += 1
        state['ofd'][source_index][5] += 1
        if previous_index is not None:
            previous = state['ofd'][previous_index]
            previous[0] += 1
            previous[5] -= 1
            if previous[5] == 0:
                previous[1:] = [0] * 5
    return destination_fd

def regular_seek(state, fd, offset, whence):
    if whence > 4:
        return -22
    row = state['ofd'][state['fd'][fd][1] - 1]
    size = state['inodes'][row[1] - 1][1]
    if whence in (3, 4):
        if offset >= size:
            return -6
        position = offset if whence == 3 else size
    else:
        signed = offset if offset < 1 << 63 else offset - (1 << 64)
        position = (0, row[2], size)[whence] + signed
        if not 0 <= position <= MAX_POSITION:
            return -22
    if position != row[2]:
        if row[0] == MASK:
            return -75
        row[0] += 1
        row[2] = position
    return position

def oracle(exported, image, before_context, before_output, *, linear_return=None, linear_payload=None):
    """Independent complete tuple-state transaction plus provider scratch oracle."""
    assert exported in EXPORTS
    if len(before_context) != CONTEXT or len(before_output) != OUTPUT:
        return -22 & MASK, before_context, before_output
    raw = bytearray(before_context)
    if exported == INIT:
        if any(raw[HEADER:STATE]) or any(raw[MIRROR:MIRROR + STATE_BYTES]):
            return -22 & MASK, before_context, before_output
        if not valid_state(raw[STATE:STATE + STATE_BYTES]):
            return -5 & MASK, before_context, before_output
        state = decode(bytes(raw[STATE:STATE + STATE_BYTES]))
        for i, ofd in enumerate(state['ofd']):
            put(raw, ROWS + i * 64, int(ofd[1] != 0))
        refresh(raw, state)
        put(raw, HEADER, MAGIC, 1)
        return 0, bytes(raw), before_output
    if not bound(raw):
        return -5 & MASK, before_context, before_output
    state = decode(bytes(raw[STATE:STATE + STATE_BYTES]))
    nr, rawfd, argument, raw_count = get(raw), get(raw, 24), get(raw, 32), get(raw, 40)
    fd, count = rawfd & 0xffffffff, raw_count & 0xffffffff
    if exported == OPEN:
        flags = argument & 0xffffffff
        if flags & 3:
            return -21 & MASK, before_context, before_output
        if flags & ~(65536 | 524288):
            return -95 & MASK, before_context, before_output
        slot = next((i for i, row in enumerate(state['fd']) if row[1] == 0), None)
        index = next((i for i, row in enumerate(state['ofd']) if row[1] == 0), None)
        if slot is None or index is None:
            return -24 & MASK, before_context, before_output
        if state['fd'][slot][0] == MASK or state['ofd'][index][0] == MASK:
            return -75 & MASK, before_context, before_output
        assert linear_return is not None and linear_payload is not None
        put(raw, COORD + 32, rawfd)
        if linear_return >= 1 << 63:
            assert linear_payload == b''
            return linear_return, bytes(raw), before_output
        assert 0 < linear_return == len(linear_payload) <= 1048576
        raw[COORD + 128:COORD + 128 + linear_return] = linear_payload
        generation = state['fd'][slot][0] + 1
        state['fd'][slot] = [generation, index + 1, 1, 0]
        state['flags'][slot] = [generation, int(bool(flags & 524288))]
        state['ofd'][index] = [state['ofd'][index][0] + 1, 1, 0, 1, 0, 1]
        put(raw, ROWS + 64 * index, 2, state['ofd'][index][0], 1, rawfd, linear_return, 0, 0, 0)
        refresh(raw, state)
        return slot, bytes(raw), before_output
    if nr in (3, 32, 33, 292):
        result = (close_or_dup(state, nr, fd) if nr in (3, 32) else
                  replace(state, nr, fd, argument & 0xffffffff, count))
        put(raw, REPLY, result, *([0] * 11))
        refresh(raw, state)
        return result & MASK, bytes(raw), before_output
    if nr not in (8, 217, 0, 1, 17, 18, 19, 20, 77, 5, 72):
        return -38 & MASK, before_context, before_output
    if fd >= 8 or state['fd'][fd][1] == 0:
        return -9 & MASK, before_context, before_output
    index = state['fd'][fd][1] - 1
    kind = get(raw, ROWS + index * 64)
    if nr == 217:
        if kind != 2:
            return -20 & MASK, before_context, before_output
        if count > OUTPUT:
            return -22 & MASK, before_context, before_output
        assert linear_return is not None and linear_payload is not None
        put(raw, COORD, get(raw, ROWS + index * 64 + 24), state['ofd'][index][2], count, 0)
        raw[STAGE:STAGE + OUTPUT] = before_output
        result, inner, stage = coordinator.oracle(image, bytes(raw[COORD:]), before_output,
            linear_return=linear_return, linear_payload=linear_payload)
        raw[COORD:] = inner
        raw[STAGE:STAGE + OUTPUT] = stage
        committed = cursor_commit(raw, state, index, get(inner, 8))
        if committed < 0:
            return committed & MASK, bytes(raw), before_output
        return result, bytes(raw), stage
    if nr == 8 and kind == 2:
        if argument != 0 or count not in (0, 1):
            return -95 & MASK, before_context, before_output
        result = state['ofd'][index][2] if count == 1 else cursor_commit(raw, state, index, 0)
        return result & MASK, bytes(raw), before_output
    if nr == 8 or nr == 72 and (argument & 0xffffffff) == 1:
        result = regular_seek(state, fd, argument, count) if nr == 8 else state['flags'][fd][1]
        put(raw, REPLY, result, *([0] * 11))
        refresh(raw, state)
        return result & MASK, bytes(raw), before_output
    if kind != 2 or nr == 72 or nr == 5:
        result = -95
    elif nr in (0, 17, 19):
        result = -21
    elif nr in (1, 18, 20):
        result = -9
    else:
        assert nr == 77
        result = -22
    return result & MASK, before_context, before_output

def initialized(raw_state=None, *, salt=173):
    before = context(raw_state, salt=salt)
    code, after, _ = oracle(INIT, b'', before, poison(OUTPUT, 211))
    assert code == 0 and bound(after)
    return after

def directory_context(image, payload, *, inode=2, cursor=0, generation=None,
                      bindings=(), flags=524288, salt=173):
    before = request(initialized(canonical(bindings), salt=salt), nr=0, fd=inode, argument=flags)
    code, after, _ = oracle(OPEN, image, before, poison(OUTPUT, 211),
                           linear_return=len(payload), linear_payload=payload)
    assert code < 8
    raw = bytearray(after); state = decode(after[STATE:STATE + STATE_BYTES])
    index = state['fd'][code][1] - 1
    state['ofd'][index][2] = cursor
    if generation is not None:
        state['ofd'][index][0] = generation
    refresh(raw, state)
    assert bound(raw)
    return bytes(raw), code

def case(name, exported, image=b'', payload=None, *, before_context=None, output=None,
         linear_return=None, origin='independent-owner-tuple-model'):
    if before_context is None:
        before_context = context()
    if output is None:
        output = poison(OUTPUT, 211)
    if linear_return is None and payload is not None:
        linear_return = len(payload)
    return dict(name=name, exported=exported, image=image, context=before_context, output=output,
                linear_return=linear_return, linear_payload=payload, origin=origin)

def expected(row):
    return oracle(row['exported'], row['image'], row['context'], row['output'],
                  linear_return=row['linear_return'], linear_payload=row['linear_payload'])


def changed_state(raw, change):
    result = bytearray(raw)
    state = decode(bytes(result[STATE:STATE + STATE_BYTES]))
    change(state)
    refresh(result, state)
    return bytes(result)

def changed_word(raw, at, value):
    result = bytearray(raw); put(result, at, value); return bytes(result)

def selected_cases():
    """Selected transaction boundaries; no prior component campaign is rerun."""
    data = coordinator.tombstone_payload(); image = coordinator.with_payload(data)
    empty = initialized()
    regular = initialized(canonical([dict(fd=0, object=0, mode=3, cloexec=1),
        dict(fd=2, object=0, mode=3), dict(fd=5, object=3, inode=2, mode=1)]))
    directory, fd = directory_context(image, data); assert fd == 0
    for exported in EXPORTS:
        for size, capacity in ((0, 0), (CONTEXT - 1, OUTPUT), (CONTEXT + 1, OUTPUT),
                               (CONTEXT, OUTPUT - 1), (CONTEXT, OUTPUT + 1)):
            raw = context() if size == CONTEXT else poison(size)
            yield case(exported + '-shape-%d-%d' % (size, capacity), exported,
                       before_context=raw, output=poison(capacity))
    yield case('init-empty', INIT)
    yield case('init-adopts-regular-aliases', INIT, before_context=context(regular[STATE:STATE + STATE_BYTES]))
    yield case('init-repeated', INIT, before_context=regular)
    for name, at in [('header', HEADER), ('typed-row', ROWS + 63), ('mirror', MIRROR + STATE_BYTES - 1)]:
        raw = bytearray(context()); raw[at] = 1
        yield case('init-not-fresh-' + name, INIT, before_context=bytes(raw))
    for name, at, value in [('fd-reserved', STATE + 24, 1), ('inode-size', STATE + 776, 4097),
                            ('orphan-ofd', STATE + 384 + 8, 1)]:
        yield case('init-invalid-' + name, INIT, before_context=changed_word(context(), at, value))
    errors = [
        ('header-magic', directory, HEADER, MAGIC ^ 1), ('header-version', directory, HEADER + 8, 2),
        ('header-reserved', directory, 184, 1), ('mirror-last-byte', directory, MIRROR + STATE_BYTES - 8, 1),
        ('canonical-payload-only', directory, STATE + 784, 7), ('free-typed-row', directory, ROWS + 7 * 64 + 56, 1),
        ('dir-generation', directory, ROWS + 8, 999), ('dir-carrier', directory, ROWS + 16, 2),
        ('dir-inode-zero', directory, ROWS + 24, 0), ('dir-inode-wide', directory, ROWS + 24, 1 << 32),
        ('dir-size-zero', directory, ROWS + 32, 0), ('dir-size-unaligned', directory, ROWS + 32, 1025),
        ('dir-size-too-large', directory, ROWS + 32, 1049600), ('dir-reserved', directory, ROWS + 56, 1),
        ('regular-external-inode', regular, ROWS + 24, 2), ('regular-size', regular, ROWS + 32, 1024),
        ('unknown-kind', regular, ROWS, 3)]
    for name, original, at, value in errors:
        for exported in (OPEN, DISPATCH):
            yield case(exported + '-guard-' + name, exported,
                before_context=request(changed_word(original, at, value), nr=MASK, fd=MASK, argument=3))
    for flags in (0, 65536, 524288, 65536 | 524288, 1, 2, 3, 4, 1024, (1 << 32) | 524288):
        yield case('open-flags-' + str(flags), OPEN, image, data,
                   before_context=request(empty, nr=MASK, fd=2, argument=flags))
    excluded = {'exact-capacity', 'short-capacity', 'zero-capacity', 'request-short', 'request-long'}
    for row in coordinator.linear.synthetic_cases():
        if row['name'] in excluded:
            continue
        code = row['expected_return']; payload = row['expected_output'][:code] if code < 1 << 63 else b''
        yield case('open-map-' + row['name'], OPEN, row['image'], payload, linear_return=code,
            before_context=request(empty, nr=MASK, fd=get(row['request']), argument=65536),
            origin='original-independent-linear-image-fact')
    for name, raw in [('all-fds-alias-one-ofd', canonical([dict(fd=i, object=0) for i in range(8)])),
                      ('all-ofds-and-fds', canonical([dict(fd=i) for i in range(8)]))]:
        yield case('open-capacity-' + name, OPEN, before_context=request(initialized(raw), fd=2, argument=0))
    for table, value in [('fd', MASK), ('ofd', MASK), ('fd', MASK - 1), ('ofd', MASK - 1)]:
        def edit(state, table=table, value=value):
            state[table][0][0] = value
            if table == 'fd':
                state['flags'][0][0] = value
        before = changed_state(empty, edit)
        yield case('open-selected-generation-%s-%d' % (table, value), OPEN, image, data,
                   before_context=request(before, fd=2, argument=0))
    for nr in (0, 1, 5, 17, 18, 19, 20, 77, 72, 217):
        for kind, before in [('directory', directory), ('regular', regular)]:
            yield case('route-%s-%d' % (kind, nr), DISPATCH, image, data,
                       before_context=request(before, nr=nr, fd=0, argument=2, count=24))
    for nr in (217, 8, 3, 32, 33, 292, 72, 0, 5, 77, MASK, (1 << 32) | 217):
        yield case('invalid-fd-or-unknown-number-' + str(nr), DISPATCH,
                   before_context=request(directory, nr=nr, fd=0xffffffff, argument=1, count=0))
    yield case('fd-narrows-low32', DISPATCH, image, data,
               before_context=request(directory, fd=(0xa5a5 << 32), count=24))
    for count in (0, 23, 24, 47, 48, 80, 4096, 4097, 0xffffffff, (0xfeed << 32) | 24):
        yield case('getdents-count-' + str(count), DISPATCH, image, data,
                   before_context=request(directory, count=count))
    for cursor in (1, len(data) - 1, len(data), len(data) + 1, MAX_POSITION):
        before, _ = directory_context(image, data, cursor=cursor)
        yield case('directory-cursor-' + str(cursor), DISPATCH, image, data,
                   before_context=request(before, count=24))
    for offset, whence in ((0, 0), (0, 1), (0, 2), (1, 0), (MASK, 1), (0, (1 << 32) | 1)):
        before, _ = directory_context(image, data, cursor=1036)
        yield case('directory-seek-%d-%d' % (offset, whence), DISPATCH,
                   before_context=request(before, nr=8, argument=offset, count=whence))
    for offset, whence in ((0, 0), (5, 0), (MASK, 0), (MASK, 1), (MASK, 2), (5, 3),
                          (6, 3), (0, 4), (6, 4), (0, 5), (MAX_POSITION, 0), (1 << 63, 0)):
        yield case('regular-seek-%d-%d' % (offset, whence), DISPATCH,
                   before_context=request(regular, nr=8, argument=offset, count=whence))
    for argument in (1, (1 << 32) | 1, 0, 2, MASK):
        for kind, before in [('directory', directory), ('regular', regular)]:
            yield case('fcntl-%s-%d' % (kind, argument), DISPATCH,
                       before_context=request(before, nr=72, argument=argument, count=0))
    for count in (0, 24):
        before, _ = directory_context(image, data, generation=MASK)
        yield case('getdents-terminal-generation-' + str(count), DISPATCH, image, data,
                   before_context=request(before, count=count))
    deleted = coordinator.model.one_block(1024, [(0, b'', 0)])
    deleted_image = coordinator.with_payload(deleted)
    for cursor, generation in ((0, 101), (0, MASK), (1024, MASK)):
        before, _ = directory_context(deleted_image, deleted, cursor=cursor, generation=generation)
        yield case('deleted-eof-cursor-generation-%d-%d' % (cursor, generation), DISPATCH, deleted_image, deleted,
                   before_context=request(before, count=0))
    for cursor, whence in ((0, 0), (12, 0), (12, 1)):
        before, _ = directory_context(image, data, cursor=cursor, generation=MASK)
        yield case('directory-terminal-seek-%d-%d' % (cursor, whence), DISPATCH,
                   before_context=request(before, nr=8, argument=0, count=whence))
    for raw_name in (b'', b'/', b'a\0/b', b'a\0b', b'\xff\xfe'):
        for prefix in (False, True):
            rows = [(11, b'valid', 1)] if prefix else [(0, b'', 0)]
            payload = coordinator.model.one_block(1024, rows + [(11, raw_name, 1), (0, b'tail', 0)])
            source = coordinator.with_payload(payload); before, _ = directory_context(source, payload)
            yield case('name-%s-prefix-%d' % (raw_name.hex(), prefix), DISPATCH, source, payload,
                       before_context=request(before))
    malformed = bytearray(data); struct.pack_into('<H', malformed, 1028, 0); malformed = bytes(malformed)
    source = coordinator.with_payload(malformed); before, _ = directory_context(source, malformed)
    yield case('late-malformed-record-preserves-state', DISPATCH, source, malformed,
               before_context=request(before, count=24))
    for name, nr, change, fd, target, flags in [
        ('close-ofd-max', 3, lambda s: s['ofd'][0].__setitem__(0, MASK), 0, 0, 0),
        ('close-fd-max', 3, lambda s: (s['fd'][0].__setitem__(0, MASK), s['flags'][0].__setitem__(0, MASK)), 0, 0, 0),
        ('close-fd-max-minus-one', 3, lambda s: (s['fd'][0].__setitem__(0, MASK - 1), s['flags'][0].__setitem__(0, MASK - 1)), 0, 0, 0),
        ('dup-ofd-max', 32, lambda s: s['ofd'][0].__setitem__(0, MASK), 0, 0, 0),
        ('dup-free-fd-max-minus-one', 32, lambda s: (s['fd'][1].__setitem__(0, MASK - 1), s['flags'][1].__setitem__(0, MASK - 1)), 0, 0, 0),
        ('dup-free-fd-max-minus-two', 32, lambda s: (s['fd'][1].__setitem__(0, MASK - 2), s['flags'][1].__setitem__(0, MASK - 2)), 0, 0, 0),
        ('dup2-same-fd-terminal', 33, lambda s: (s['ofd'][0].__setitem__(0, MASK), s['fd'][0].__setitem__(0, MASK), s['flags'][0].__setitem__(0, MASK)), 0, 0, 0),
        ('dup2-target-max-minus-one', 33, lambda s: (s['fd'][1].__setitem__(0, MASK - 1), s['flags'][1].__setitem__(0, MASK - 1)), 0, 1, 0),
        ('dup3-invalid-flags-before-bad-fd', 292, lambda s: None, MASK, MASK, 1),
        ('dup3-same-bad-fd-before-lookup', 292, lambda s: None, 9, 9, 0)]:
        before = changed_state(directory, change)
        yield case(name, DISPATCH, before_context=request(before, nr=nr, fd=fd, argument=target, count=flags))
    state = decode(directory[STATE:STATE + STATE_BYTES]); assert close_or_dup(state, 32, 0) == 1
    shared = bytearray(directory); refresh(shared, state)
    shared = changed_state(bytes(shared), lambda s: s['ofd'][0].__setitem__(0, MASK))
    for nr, flags in ((33, 0), (292, 524288)):
        yield case('replace-existing-alias-terminal-%d' % nr, DISPATCH,
                   before_context=request(shared, nr=nr, fd=0, argument=1, count=flags))
    for nr, offset, whence in ((8, 0, 0), (8, 1, 0), (72, 1, 0)):
        before = changed_state(regular, lambda s: s['ofd'][0].__setitem__(0, MASK))
        yield case('regular-terminal-%d-%d' % (nr, offset), DISPATCH,
                   before_context=request(before, nr=nr, fd=0, argument=offset, count=whence))
    crowded = initialized(canonical([dict(fd=i, object=0, ofd_generation=MASK) for i in range(8)]))
    yield case('dup-source-generation-before-full-table', DISPATCH, before_context=request(crowded, nr=32))
    invalid = changed_state(empty, lambda s: s['ofd'].__setitem__(0, [101, 1, 0, 1, 0, 1]))
    yield case('unreachable-orphan-ofd-is-corruption', OPEN, before_context=request(invalid, fd=2))

    opened = request(directory, fd=2, argument=0)
    newfd, opened, _ = oracle(OPEN, image, opened, poison(OUTPUT, 211),
                              linear_return=len(data), linear_payload=data)
    assert newfd == 1 and get(opened, ROWS + 64) == 2
    yield case('dup2-replaces-directory-last-alias', DISPATCH,
               before_context=request(opened, nr=33, fd=0, argument=1, count=0))

def control_cases():
    payload = coordinator.tombstone_payload(); image = coordinator.with_payload(payload)
    normal, _ = directory_context(image, payload)
    terminal, _ = directory_context(image, payload, generation=MASK)
    return {
        'drop_cursor_commit': case('negative-result-must-commit-first-live', DISPATCH, image, payload,
                                  before_context=request(normal, count=0)),
        'publish_before_generation': case('overflow-must-preserve-user-output', DISPATCH, image, payload,
                                         before_context=request(terminal, count=24)),
        'retain_final_binding': case('last-close-must-clear-sidecar', DISPATCH,
                                    before_context=request(normal, nr=3, fd=0)),
    }
