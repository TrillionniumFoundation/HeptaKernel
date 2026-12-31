#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent pathname selection and retained-vector reference, with no native credit."""
from __future__ import annotations
import functools
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_production_exec_capture_v1_cases as vectors
import disk_init_exec_capture_prepare_v1_cases as consumer
import test_x86_vfs_path_stat_root as names

MASK = (1 << 64) - 1
RAW_BYTES, CONTEXT_BYTES, WORK_BYTES, BINDING_BYTES = 160, 122880, 132096, 131848
CAPTURE, SELECT, GENERATION, PATH, HEAD = 123040, 131808, 131840, 131848, 131912
NAMESPACE, CANONICAL = 65600, 70112
STAGE, REQUEST, PLAN = CAPTURE + 4672, CAPTURE + 4416, CAPTURE + 4480
LEGACY, PATH_LIMIT = 0x600000, 64
PATH_READY = int.from_bytes(b'HKXPC001', 'little')
CAPTURE_READY = int.from_bytes(b'HKXAC001', 'little')
words, get, put = vectors.words, vectors.get, vectors.put
SEED = hashlib.sha256(b'heptakernel-owned-exec-path-capture-reference-v1').digest()


def signed(value):
    value &= MASK
    return value - (1 << 64) if value >> 63 else value


def invalidate(work):
    """The new producer may invalidate only an exactly sized writable view."""
    work = bytearray(work)
    put(work, CAPTURE, 0)
    put(work, HEAD, 0)
    return work


def predict(raw, context, before, pages, *, lengths=None, mode=0, trigger=0):
    """Compute every work byte using only independent, previously released oracles.

    The physical transfer is the same explicit C double as the retained vector
    campaign. Its trace is modeled here; this function never loads native code.
    """
    if lengths is None:
        lengths = (len(raw), len(context), len(before))
    assert len(lengths) == 3 and all(type(n) is int and 0 <= n <= MASK for n in lengths)
    assert len(before) >= min(lengths[2], WORK_BYTES)
    trace = bytearray()
    phases = []
    work = bytearray(before)

    def result(code):
        return dict(status=code & MASK, signed_status=signed(code),
                    work=bytes(work), trace=bytes(trace), phases=list(phases),
                    selected_inode=get(work, HEAD + 80) if len(work) >= WORK_BYTES else None,
                    consumer_allowed=(code & MASK) == 0)

    if lengths[2] != WORK_BYTES:
        phases.append('output-shape')
        return result(-22)
    assert len(before) == WORK_BYTES
    work = invalidate(work)
    if tuple(lengths[:2]) != (RAW_BYTES, CONTEXT_BYTES):
        phases.append('input-shape')
        return result(-22)
    assert len(raw) >= RAW_BYTES and len(context) >= CONTEXT_BYTES
    raw, context = bytes(raw[:RAW_BYTES]), bytes(context[:CONTEXT_BYTES])
    if get(raw, 112) & 0xffffffff != 59:
        phases.append('number')
        return result(-22)

    work[:] = bytes(WORK_BYTES)
    work[:RAW_BYTES] = raw
    work[RAW_BYTES:CAPTURE] = context
    generation = get(context, 272)
    for at, value in ((8, 1), (16, WORK_BYTES), (24, BINDING_BYTES),
                      (32, get(raw, 72)), (40, PATH_LIMIT), (64, generation),
                      (136, RAW_BYTES), (144, CONTEXT_BYTES), (152, PATH_LIMIT)):
        put(work, HEAD + at, value)
    put(work, CAPTURE + 112, generation)
    put(work, GENERATION, generation)
    owners = context[:65600]

    def fail(code, phase):
        nonlocal work
        phases.append(phase)
        work = invalidate(work)
        return result(code)

    address = get(raw, 72)
    request = vectors.ownership.request(address, PATH_LIMIT, 0)
    work[REQUEST:REQUEST + 64] = request
    planned = vectors.ownership.model(request, owners, bytes(work[PLAN:PLAN + 192]))
    work[PLAN:PLAN + 192] = planned['output']
    path_status = planned['signed_status']
    if not path_status:
        prefix = planned['prefix']
        plan = planned['output']
        if prefix > PATH_LIMIT or get(plan, 56) != generation or get(owners, 272) != generation:
            path_status = -5
        else:
            put(work, CAPTURE + 104, 1)
            applied = mode if trigger == 1 else 0
            returned = prefix
            if applied == 1:
                returned = -16
            elif applied == 2:
                returned = prefix + 1
            elif applied == 4:
                returned = -5
            else:
                copied = vectors.read(pages, address, prefix) if prefix else b''
                work[STAGE:STAGE + prefix] = copied
                if applied == 3:
                    returned = prefix - 1 if prefix else 1
                elif applied == 5 and prefix:
                    work[STAGE] ^= 1
            trace.extend(words(1, applied, address, PATH_LIMIT, prefix, returned,
                               generation, get(plan, 48)) + plan)
            path_status = returned if returned < 0 else (returned if returned == prefix else -5)
    work[PATH:PATH + PATH_LIMIT] = work[STAGE:STAGE + PATH_LIMIT]
    put(work, HEAD + 96, path_status)
    put(work, HEAD + 128, get(work, CAPTURE + 104))
    put(work, HEAD + 120, 1)
    phases.append('pathname-copy')

    valid_path = False
    if path_status >= 0:
        put(work, HEAD + 48, path_status)
        captured = bytes(work[PATH:PATH + path_status])
        end = captured.find(b'\0')
        length = end + 1 if end >= 0 else 0
        put(work, HEAD + 56, length)
        valid_path = bool(length) or path_status == PATH_LIMIT
    elif path_status != -14:
        return fail(-5, 'pathname-provider')

    request = bytearray(224)
    put(request, 0, 4)
    put(request, 24, LEGACY if valid_path else 0)
    put(request, 32, LEGACY + 128)
    request[128:] = context[NAMESPACE:NAMESPACE + 96]
    work[CAPTURE:CAPTURE + 224] = request
    state = context[CANONICAL:CANONICAL + 9024]
    resolved = names.expected(bytes(request), bytes(work[STAGE:STAGE + 4096]), state)
    work[STAGE:STAGE + 4096] = resolved['after'][1]
    status = resolved['status']
    put(work, HEAD + 104, status)
    put(work, HEAD + 120, 2)
    phases.append('pathname-stat:' + resolved['phase'])
    if status:
        return fail(status if signed(status) < 0 else -5, 'pathname-stat-refusal')
    inode = get(work, STAGE + 136)
    if inode == 3:
        return fail(-13, 'directory')
    if inode not in (1, 2):
        return fail(-5, 'unexpected-inode')
    epoch = get(state, 9000)
    inode_epoch = get(state, 768 + (inode - 1) * 4112)
    work[SELECT:SELECT + 32] = words(epoch, inode, inode_epoch, 0)
    put(work, GENERATION, generation)
    for at, value in ((72, epoch), (80, inode), (88, inode_epoch), (120, 3)):
        put(work, HEAD + at, value)
    phases.append('selected-from-canonical')

    prior_calls = len(trace) // 256
    captured = vectors.oracle(raw, owners, bytes(work[CAPTURE:CAPTURE + 8768]), pages,
                              mode=mode, trigger=trigger - prior_calls if trigger > prior_calls else 0)
    work[CAPTURE:CAPTURE + 8768] = captured['output']
    tail = bytearray(captured['transport_trace'])
    for at in range(0, len(tail), 256):
        put(tail, at, get(tail, at) + prior_calls)
    trace.extend(tail)
    put(work, HEAD + 112, captured['status'])
    put(work, HEAD + 120, 4)
    phases.append('argv-envp-capture')
    if captured['status']:
        return fail(captured['status'] if signed(captured['status']) < 0 else -5, 'vector-refusal')
    if (get(work, CAPTURE) != CAPTURE_READY or
            get(work, CAPTURE + 112) != generation or
            work[CAPTURE + 128:CAPTURE + 288] != raw):
        return fail(-5, 'vector-binding')
    put(work, HEAD + 120, 5)
    put(work, HEAD + 160, 7)
    put(work, HEAD, PATH_READY)
    phases.append('complete')
    assert consumer.canonical_binding(bytes(work[:BINDING_BYTES]))
    return result(0)


@functools.lru_cache(maxsize=1)
def vector_cases():
    return {row['name']: row for row in vectors.cases()}


@functools.lru_cache(maxsize=1)
def private_context():
    _, context, packet = consumer.preparation.fixture(SEED, 'shared-canonical')
    return context, packet


def existing_ready(size=WORK_BYTES):
    data = bytearray(vectors.pattern(size, 39217))
    for at, value in ((CAPTURE, CAPTURE_READY), (HEAD, PATH_READY)):
        if at + 8 <= size:
            put(data, at, value)
    return bytes(data)


def fixture(name, *, pathname=b'alpha\0', pointer=vectors.DATA + 2048,
            capture_case='ordinary-two-arguments-one-environment', namespace=None,
            raw_changes=(), context_changes=(), mode=0, trigger=0,
            known_status=None, known_inode=None, known_consumer_status=None):
    saved = vector_cases()[capture_case]
    raw = bytearray(saved['raw'])
    put(raw, 72, pointer)
    for at, value in raw_changes:
        put(raw, at, value)
    context, packet = private_context()
    context = bytearray(context)
    context[:65600] = saved['owners']
    context[NAMESPACE:NAMESPACE + 96] = names.old.catalog() if namespace is None else namespace
    for at, value in context_changes:
        if isinstance(value, int):
            put(context, at, value)
        else:
            context[at:at + len(value)] = value
    pages = dict(saved['pages'])
    if pathname is not None:
        for index, value in enumerate(pathname):
            current = pointer + index
            base = current // 4096 * 4096
            if base not in pages:
                break
            page = bytearray(pages[base])
            page[current - base] = value
            pages[base] = bytes(page)
    return dict(name=name, raw=bytes(raw), context=bytes(context), before=existing_ready(),
                pages=pages, mode=mode, trigger=trigger,
                lengths=[RAW_BYTES, CONTEXT_BYTES, WORK_BYTES], packet=packet,
                known_status=known_status, known_inode=known_inode,
                known_consumer_status=known_consumer_status)


def cases():
    rows = []

    def add(name, **kwargs):
        row = fixture(name, **kwargs)
        assert name not in {old['name'] for old in rows}
        rows.append(row)
        return row

    for pathname, code, inode in (
            (b'alpha\0', 0, 1), (b'beta\0', 0, 2), (b'//alpha\0', 0, 1),
            (b'///beta\0', 0, 2), (b'\0', -2, None), (b'missing\0', -2, None),
            (b'.\0', -95, None), (b'..\0', -95, None), (b'alpha/\0', -95, None),
            (b'alpha/beta\0', -95, None), (b'/\0', -13, None), (b'////\0', -13, None),
            (b'x' * 64, -36, None), (b'/' * 64, -36, None),
            (b'/' * 58 + b'alpha\0', 0, 1), (b'/' * 59 + b'alpha\0', -36, None)):
        add('name-' + pathname.hex(), pathname=pathname, known_status=code, known_inode=inode)
    for count in range(1, 64):
        add('root-length-' + str(count), pathname=b'/' * count + b'\0', known_status=-13)
    for high in (1, 0x80000000, 0xffffffff):
        add('number-high-' + str(high), raw_changes=((112, (high << 32) | 59),),
            known_status=0, known_inode=1)
    for nr in (0, 58, 60, 0x4000003b, 0x8000003b, MASK):
        add('number-refusal-' + str(nr), raw_changes=((112, nr),), known_status=-22)

    pointers = (0, 1, vectors.INITIAL - 1, vectors.INITIAL + 4096,
                vectors.INITIAL + 8 * 4096, vectors.ANON + 64 * 4096,
                LEGACY, (1 << 32) + vectors.DATA + 2048, 1 << 47, MASK - 63, MASK)
    for pointer in pointers:
        add('pathname-address-' + hex(pointer), pathname=None, pointer=pointer, known_status=-14)
    for count in (1, 2, 5, 6, 63):
        name = b'alpha\0' if count >= 6 else (b'a\0' if count >= 2 else b'\0')
        namespace = names.old.catalog(((1, b'a'), (2, b'beta'))) if count < 6 else None
        add('nul-before-unmapped-' + str(count), pointer=vectors.INITIAL + 4096 - count,
            pathname=name, namespace=namespace, known_status=0 if count > 1 else -2,
            known_inode=1 if count > 1 else None)
        add('unterminated-before-unmapped-' + str(count), pointer=vectors.INITIAL + 4096 - count,
            pathname=b'x' * count, known_status=-14)
    add('exact-64-readable-without-nul', pointer=vectors.INITIAL + 4096 - 64,
        pathname=b'x' * 64, known_status=-36)
    add('exact-63-plus-nul-before-unmapped', pointer=vectors.INITIAL + 4096 - 64,
        pathname=b'/' * 58 + b'alpha\0', known_status=0, known_inode=1)
    for offset in (1, 2, 3, 7, 31, 63):
        add('pathname-cross-dense-page-' + str(offset),
            pointer=vectors.DATA + 4096 - offset, known_status=0, known_inode=1)

    add('namespace-selects-second-inode',
        namespace=names.old.catalog(((2, b'alpha'), (1, b'beta'))), known_status=0, known_inode=2)
    add('namespace-aliases-same-inode',
        namespace=names.old.catalog(((2, b'alpha'), (2, b'beta'))), known_status=0, known_inode=2)
    bad_namespace = names.old.catalog(((1, b''), (2, b'beta')))
    add('malformed-namespace', namespace=bad_namespace, known_status=-5)
    add('pathname-fault-before-namespace', pathname=None, pointer=0,
        namespace=bad_namespace, known_status=-14)
    add('leading-nul-before-namespace', pathname=b'\0', namespace=bad_namespace, known_status=-2)
    for pathname, pointer in ((None, 0), (b'\0', vectors.DATA + 2048), (b'x' * 64, vectors.DATA + 2048)):
        add('bad-canonical-before-path-' + str(pointer) + '-' + str(pathname),
            pathname=pathname, pointer=pointer, context_changes=((CANONICAL + 24, 1),), known_status=-5)
    add('canonical-pin-refusal', context_changes=((CANONICAL + 8992, 0),), known_status=-5)
    add('lookup-before-pin-refusal', pathname=b'missing\0',
        context_changes=((CANONICAL + 8992, 0),), known_status=-2)
    for epoch in (1, 0xffffffff, 0x100000000, MASK - 1):
        for inode in (1, 2):
            add('canonical-epoch-' + str(epoch) + '-inode-' + str(inode),
                pathname=(b'alpha\0' if inode == 1 else b'beta\0'),
                context_changes=((CANONICAL + 9000, epoch),
                                 (CANONICAL + 768 + (inode - 1) * 4112, epoch)),
                known_status=0, known_inode=inode)

    for offset in (0, 8, 16, 32, 64, 272, 280, 4096, 8208, 53312, 53440):
        base = fixture('owner-base')
        add('owned-mapping-corruption-' + str(offset),
            context_changes=((offset, get(base['context'], offset) ^ 1),), known_status=-5)
    for name in ('null-vectors', 'nonnull-empty-vectors', 'same-argv-envp-vector',
                 'repeated-and-overlapping-strings', 'readonly-code-string',
                 'stack-end-string', 'vector-cross-page-1', 'vector-cross-page-7',
                 'string-capacity-255', 'full-width-argv-0x140004040',
                 'hole-string-cross-page', 'unterminated-through-capacity'):
        add('retained-vector-' + name, capture_case=name)
    for mode in (1, 2, 3, 4):
        for trigger in (1, 2, 3, 5, 9):
            add('transport-' + str(mode) + '-' + str(trigger), mode=mode, trigger=trigger)

    for root, size in enumerate((RAW_BYTES, CONTEXT_BYTES, WORK_BYTES)):
        lengths = (0, 1, size - 1, size + 1, (1 << 32) | size, MASK)
        if root == 2:
            lengths += (CAPTURE + 7, CAPTURE + 8, HEAD + 7, HEAD + 8)
        for length in lengths:
            row = add('shape-' + str(root) + '-' + str(length), known_status=-22)
            row['lengths'][root] = length
            if root == 2 and length <= WORK_BYTES + 1:
                row['before'] = existing_ready(length)
    for root in (0, 1):
        row = add('invalid-' + str(root) + '-before-invalid-number',
                  raw_changes=((112, 60),), known_status=-22)
        row['lengths'][root] = 0
    assert len({row['name'] for row in rows}) == len(rows)
    return rows


def observe_reference(case):
    expected = predict(case['raw'], case['context'], case['before'], case['pages'],
                       lengths=case['lengths'], mode=case['mode'], trigger=case['trigger'])
    if case['known_status'] is not None:
        assert expected['signed_status'] == case['known_status'], (case['name'], expected['signed_status'])
    if case['known_inode'] is not None:
        assert expected['selected_inode'] == case['known_inode'], case['name']
    if expected['status'] == 0:
        work = expected['work']
        inode = expected['selected_inode']
        canonical = case['context'][CANONICAL:CANONICAL + 9024]
        assert work[SELECT:SELECT + 32] == words(get(canonical, 9000), inode,
                                               get(canonical, 768 + (inode - 1) * 4112), 0)
        assert work[GENERATION:GENERATION + 8] == case['context'][272:280]
        assert consumer.canonical_binding(work[:BINDING_BYTES])
    elif case['lengths'][2] == WORK_BYTES:
        assert get(expected['work'], CAPTURE) == get(expected['work'], HEAD) == 0
    else:
        assert expected['work'] == case['before']
    return expected
