#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent expected roots for the planned ordinary path-stat frame route.

This module only constructs Python byte arrays and expected results. The caller
supplies the existing frame-test execute/captured callbacks. Pathname semantics
reuse the frozen, independently authored ordinary component oracle explicitly;
the raw-frame admission and complete context transition below are test-owned.
Importing this module does not load or execute any native component.
"""
from __future__ import annotations

from collections import Counter
import struct

import ext2_vfs_host_support as host
import usercopy_syscall_support as raw
import test_x86_vfs_path_stat as path_model

MASK = (1 << 64) - 1
FRAME_BYTES, USER_BYTES, CONTEXT_BYTES = 160, 4096, 13712
NAMESPACE_AT, PACKET_AT, ARENA_AT, STATE_AT = 0, 96, 320, 4512
SAVED_AT, ADAPTER_AT, PROCESS_AT = 13536, 13664, 13680
FRAME_ORDER = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
               'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax',
               'rip', 'cs', 'flags', 'rsp', 'ss')
SAVED_ORDER = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def capture(frame):
    """Model the retained raw160 -> saved128 admission, with no native code."""
    assert len(frame) == FRAME_BYTES
    registers = dict(zip(FRAME_ORDER, struct.unpack('<20Q', frame)))
    if (registers['cs'], registers['ss']) != (0x43, 0x3b):
        return 3, None
    if not all(4096 <= registers[name] < (1 << 47) for name in ('rip', 'rsp')):
        return 4, None
    flags = registers['flags']
    if flags & ~0x250fd7 or flags & 0x202 != 0x202:
        return 5, None
    if (registers['rcx'], registers['r11']) != (registers['rip'], flags):
        return 6, None
    return 0, words(*(registers[name] for name in SAVED_ORDER))


def expected_frame_path_stat(frame, user, context, lengths=None):
    """Model only the4/6 attachment plus its unchanged outer admission.

    Numeric path errors still publish a new packet, saved snapshot and adapter
    result. That private frame state is distinct from the component's immutable
    request/state contract. Exact outer shape and stopped-process refusals keep
    every root unchanged. Capture refusals only clear adapter-request16.
    """
    before = tuple(bytes(value) for value in (frame, user, context))
    supplied = tuple(map(len, before)) if lengths is None else tuple(lengths)
    if supplied != (FRAME_BYTES, USER_BYTES, CONTEXT_BYTES):
        return dict(status=1, after=before, phase='shape', component_invoked=False,
                    packet_published=False, metadata_published=False, value=None)
    assert tuple(map(len, before)) == (FRAME_BYTES, USER_BYTES, CONTEXT_BYTES)
    if any(context[PROCESS_AT:]):
        return dict(status=17, after=before, phase='stopped-process', component_invoked=False,
                    packet_published=False, metadata_published=False, value=None)
    staged = bytearray(context)
    staged[ADAPTER_AT:PROCESS_AT] = bytes(16)
    status, saved = capture(frame)
    if status:
        return dict(status=status, after=(before[0], before[1], bytes(staged)),
                    phase='capture', component_invoked=False, packet_published=False,
                    metadata_published=False, value=None)
    number = struct.unpack_from('<Q', saved, 0)[0] & 0xffffffff
    assert number in (4, 6), 'this helper models only the explicit4/6 attachment'
    packet = saved + before[2][:96]
    component = path_model.expected(packet, before[1], before[2][STATE_AT:SAVED_AT])
    assert component['after'][0] == packet
    assert component['after'][2] == before[2][STATE_AT:SAVED_AT]
    value = component['status']
    staged[PACKET_AT:ARENA_AT] = packet
    staged[SAVED_AT:ADAPTER_AT] = saved
    staged[ADAPTER_AT:PROCESS_AT] = words(1, value)
    after_frame = before[0][:112] + words(value) + before[0][120:]
    after_context = bytes(staged)
    assert after_context[:PACKET_AT] == before[2][:PACKET_AT]
    assert after_context[ARENA_AT:SAVED_AT] == before[2][ARENA_AT:SAVED_AT]
    assert after_context[PROCESS_AT:] == before[2][PROCESS_AT:]
    return dict(status=0, after=(after_frame, component['after'][1], after_context),
                phase=component['phase'], component_invoked=True, packet_published=True,
                metadata_published=component['publication'], value=value,
                signed_value=component['signed_status'], saved=saved, packet=packet,
                inode=component.get('inode'), size=component.get('size'))


def _context(rng, state, namespace=None):
    assert len(state) == 9024
    namespace = host.namespace() if namespace is None else bytes(namespace)
    assert len(namespace) == 96
    return namespace + rng.randbytes(224 + 4192) + state + rng.randbytes(144) + bytes(32)


def _fixture(rng, captured, label, *, number=4, name=b'alpha\0', path_at=256,
             path=None, output=None, state=None, namespace=None, context=None,
             known_value=0, known_status=0, group='metadata'):
    if output is None:
        output = host.USER_BASE + 17
    if state is None:
        state = host.canonical(host.imported_model(b'alpha', b'beta'))
    if context is None:
        context = _context(rng, state, namespace)
    user = bytearray(rng.randbytes(USER_BYTES))
    if name is not None and 0 <= path_at < USER_BYTES:
        amount = min(len(name), USER_BYTES - path_at)
        user[path_at:path_at + amount] = name[:amount]
    registers = {name: rng.getrandbits(64) for name in raw.SAVED_ORDER}
    registers.update(rax=number, rdi=host.USER_BASE + path_at if path is None else path,
                     rsi=output)
    frame, saved = captured(registers)
    assert capture(frame) == (0, saved), 'caller capture callback differs from explicit register order'
    return dict(label=label, group=group, before=(frame, bytes(user), context),
                lengths=(FRAME_BYTES, USER_BYTES, CONTEXT_BYTES),
                known_value=None if known_value is None else known_value & MASK,
                known_status=known_status)


def frame_cases(rng, captured):
    for first, second in ((0, 4096), (1, 511), (512, 513), (3073, 2399)):
        for description in ('empty', 'shared', 'independent', 'full'):
            model = host.imported_model(rng.randbytes(first), rng.randbytes(second))
            if description == 'shared':
                model.operate(0, 1, 1)
                model.operate(1, 0)
                model.operate(7, 1, 17, 0)
            elif description == 'independent':
                model.operate(0, 1, 1)
                model.operate(0, 1, 3)
                model.operate(0, 2, 3)
                model.operate(7, 1, 31, 0)
            elif description == 'full':
                for index in range(8):
                    model.operate(0, 1 + index % 2, 1 + index % 3)
            state = host.canonical(model)
            for nr in (4, 6, 0x13579bdf00000004, 0x13579bdf00000006):
                for name in (b'alpha\0', b'/beta\0'):
                    for at in (0, 3952):
                        yield _fixture(rng, captured, f'matrix-{first}-{second}-{description}-{nr}-{name.hex()}-{at}',
                                       number=nr, name=name, output=host.USER_BASE + at,
                                       state=state, group='metadata-matrix')

    configurations = [
        ('empty', dict(name=b'\0', known_value=-2)),
        ('missing', dict(name=b'missing\0', known_value=-2)),
        ('root', dict(name=b'/\0', known_value=-95)),
        ('nested', dict(name=b'alpha/beta\0', known_value=-95)),
        ('dots', dict(name=b'..\0', known_value=-95)),
        ('double-leading', dict(name=b'//alpha\0', known_value=-95)),
        ('long', dict(name=b'x' * 64 + b'\0', known_value=-36)),
        ('last-alpha', dict(path_at=4090)),
        ('last-beta', dict(path_at=4091, name=b'beta\0')),
        ('tail-fault', dict(path_at=4092, name=b'beta\0', known_value=-14)),
        ('limit-before-edge', dict(path_at=4032, name=b'x' * 64, known_value=-36)),
        ('edge-before-limit', dict(path_at=4033, name=b'x' * 63, known_value=-14)),
        ('path-zero', dict(path=0, known_value=-14)),
        ('path-high', dict(path=0x100000000 | host.USER_BASE, known_value=-14)),
        ('output-overrun', dict(output=host.USER_BASE + 3953, known_value=-14)),
        ('output-zero', dict(output=0, known_value=-14)),
        ('output-high', dict(output=0x100000000 | host.USER_BASE, known_value=-14)),
        ('overlap-same', dict(path_at=32, output=host.USER_BASE + 32)),
        ('overlap-suffix', dict(path_at=32, output=host.USER_BASE + 34)),
        ('overlap-enclosing', dict(path_at=100, output=host.USER_BASE)),
        ('swap', dict(namespace=path_model.catalog(((2, b'alpha'), (1, b'beta'))))),
        ('alias', dict(name=b'beta\0', namespace=path_model.catalog(((1, b'alpha'), (1, b'beta'))))),
        ('byte-name', dict(name=b'/\x80\xfe\0', namespace=path_model.catalog(((1, b'\x80\xfe'), (2, b'z'))))),
    ]
    for nr in (4, 6):
        for label, options in configurations:
            yield _fixture(rng, captured, f'boundary-{nr}-{label}', number=nr,
                           group='path-and-output-boundaries', **options)

    state = host.canonical(host.imported_model(b'alpha', b'beta'))
    malformed = path_model.with_word(state, 776, 4097)
    bad_pin = path_model.with_word(state, 9000, 0)
    namespace = path_model.with_word(host.namespace(), 0, 3)
    for nr in (4, 6):
        for label, options in (
                ('graph-before-path', dict(state=malformed, path=0, known_value=-5)),
                ('path-before-namespace', dict(namespace=namespace, path=0, known_value=-14)),
                ('namespace-before-missing', dict(namespace=namespace, name=b'missing\0', known_value=-5)),
                ('missing-before-pin-output', dict(state=bad_pin, name=b'missing\0', output=0, known_value=-2)),
                ('pin-before-output', dict(state=bad_pin, output=0, known_value=-5))):
            yield _fixture(rng, captured, f'precedence-{nr}-{label}', number=nr,
                           group='errno-packet-and-order', **options)

    for nr in (4, 6):
        case = _fixture(rng, captured, f'overlap-repeat-first-{nr}', number=nr,
                        path_at=32, output=host.USER_BASE + 32, group='overlap-reuse')
        yield case
        first = expected_frame_path_stat(*case['before'])
        frame, user, context = first['after']
        # Reuse the exact published user bytes: st_dev=1 followed by NUL is now
        # the pathname. The second query must miss, without clearing that stat.
        next_frame = bytearray(frame)
        struct.pack_into('<Q', next_frame, 112, 6 if nr == 4 else 4)
        yield dict(label=f'overlap-repeat-missing-{nr}', group='overlap-reuse',
                   before=(bytes(next_frame), user, context),
                   lengths=(FRAME_BYTES, USER_BYTES, CONTEXT_BYTES),
                   known_value=(-2) & MASK, known_status=0)

    for nr in (4, 6):
        case = _fixture(rng, captured, f'outer-{nr}', number=nr)
        frame, user, context = case['before']
        for root in range(3):
            for delta in (-1, 1):
                lengths = [FRAME_BYTES, USER_BYTES, CONTEXT_BYTES]
                lengths[root] += delta
                yield dict(case, label=f'outer-shape-{nr}-{root}-{delta}', group='outer-shapes',
                           lengths=tuple(lengths), known_status=1, known_value=None)
        for offset, value, status in ((128, 0x18, 3), (152, 0x10, 3),
                (120, 0, 4), (144, 0, 4), (120, 1 << 47, 4), (144, 1 << 47, 4),
                (136, 2, 5), (136, 0x80000202, 5), (96, 0, 6), (32, 0, 6)):
            changed = bytearray(frame)
            struct.pack_into('<Q', changed, offset, value)
            yield dict(case, label=f'capture-refusal-{nr}-{offset}-{value}', group='outer-capture',
                       before=(bytes(changed), user, context), known_status=status, known_value=None)
        for word in range(4):
            for value in (1, 2, MASK):
                changed = bytearray(context)
                struct.pack_into('<Q', changed, PROCESS_AT + 8 * word, value)
                yield dict(case, label=f'stopped-{nr}-{word}-{value}', group='stopped-process',
                           before=(frame, user, bytes(changed)), known_status=17, known_value=None)


def _check_known(case, wanted):
    assert wanted['status'] == case['known_status'], (case['label'], wanted['status'])
    assert wanted['value'] == case['known_value'], (case['label'], wanted['value'], case['known_value'])


def qualify_frame_path_stat(execute, rng, report, captured):
    """Use the existing complete-root/canary callback once for each fixture.

    execute(label, frame, user, context, expected_status, expected_roots,
            lengths=(160,4096,13712)) must return the actual three root bytes.
    The owning harness, not this helper, loads/binds the ordinary native graph.
    """
    groups, statuses, values = Counter(), Counter(), Counter()
    calls = component_requests = publications = complete_bytes = 0
    for case in frame_cases(rng, captured):
        wanted = expected_frame_path_stat(*case['before'], case['lengths'])
        _check_known(case, wanted)
        actual = execute('path-stat-' + case['label'], *case['before'],
                         wanted['status'], wanted['after'], case['lengths'])
        assert actual == wanted['after'], case['label']
        calls += 1
        component_requests += int(wanted['component_invoked'])
        publications += int(wanted['metadata_published'])
        complete_bytes += sum(map(len, actual))
        groups[case['group']] += 1
        statuses[str(wanted['status'])] += 1
        if wanted['value'] is not None:
            values[str(path_model.signed(wanted['value']))] += 1
    report['path_stat_calls'] = component_requests
    report['path_stat'] = dict(bridge_calls=calls, metadata_requests=component_requests,
        stat_publications=publications, errno_returns=component_requests - publications,
        outer_refusals=calls - component_requests, groups=dict(groups),
        bridge_status_counts=dict(statuses), signed_metadata_returns=dict(values),
        complete_root_bytes_compared=complete_bytes, original_arena_and_canonical_state_retained=True,
        errno_still_publishes_packet_saved_and_adapter_result=True,
        full_raw_frame_except_rax_retained=True, actual_cpl3_entries=0)


def preview(rng, captured):
    """Pure fixture/expectation check; performs no native or guest execution."""
    groups, statuses, values = Counter(), Counter(), Counter()
    for case in frame_cases(rng, captured):
        wanted = expected_frame_path_stat(*case['before'], case['lengths'])
        _check_known(case, wanted)
        groups[case['group']] += 1
        statuses[str(wanted['status'])] += 1
        if wanted['value'] is not None:
            values[str(path_model.signed(wanted['value']))] += 1
    return dict(status='PASS', planned_frame_cases=sum(groups.values()), groups=dict(groups),
                bridge_status_counts=dict(statuses), signed_metadata_returns=dict(values),
                native_calls=0, guest_boots=0, actual_syscalls=0)
