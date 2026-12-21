#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure expectations for a future ordinary newfstatat frame attachment.

The raw160 admission and saved128 order are explicit here. Component semantics
reuse the frozen independent newfstatat Python oracle; no native output enters
an expectation. Import and preview neither load nor execute any native code.
The future host harness supplies its existing complete-root/canary callback.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import struct

import test_x86_vfs_newfstatat as component

MASK = (1 << 64) - 1
FRAME_BYTES, USER_BYTES, CONTEXT_BYTES = 160, 4096, 13712
PACKET_AT, ARENA_AT, STATE_AT = 96, 320, 4512
SAVED_AT, ADAPTER_AT, PROCESS_AT = 13536, 13664, 13680
FRAME_ORDER = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
               'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax',
               'rip', 'cs', 'flags', 'rsp', 'ss')
SAVED_ORDER = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
ORACLE_SHA256 = '6cb42036a3770d1c3beba25fffb1574b633cce6f7a24fed30fea50b843469ae9'
COMPONENT_ROOT_BYTES = (224, USER_BYTES, 9024)
COMPONENT_SHAPE_GROUPS = frozenset((
    'exact-root-shapes', 'cwd-exact-root-shapes', 'root-exact-shapes'))
COMPONENT_NUMBER_CASES = frozenset((
    ('cwd-error-precedence', 'number-before-graph'),
    ('root-error-precedence', 'number-before-graph')))
SELECTION_REASONS = {
    'component-root-shape': 'Malformed component roots belong to the component entry; frame root admission has separate outer-shape cases.',
    'component-syscall-number': 'Non-nr262 component entry refusal; the frame dispatches other syscall numbers to their own owners.',
    'bounded-fd-sample': 'Retain the existing five-mask sample of descriptor occupancy and capacity cases.',
    'bounded-history-sample': 'Retain the existing five-step sample of each pure file history.',
}


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def capture(frame):
    """Independently specified retained raw160 -> saved128 admission."""
    assert len(frame) == FRAME_BYTES
    registers = dict(zip(FRAME_ORDER, struct.unpack('<20Q', frame)))
    if (registers['cs'], registers['ss']) != (0x43, 0x3b):
        return 3, None
    if not all(4096 <= registers[name] < 1 << 47 for name in ('rip', 'rsp')):
        return 4, None
    flags = registers['flags']
    if flags & ~0x250fd7 or flags & 0x202 != 0x202:
        return 5, None
    if (registers['rcx'], registers['r11']) != (registers['rip'], flags):
        return 6, None
    return 0, words(*(registers[name] for name in SAVED_ORDER))


def expected_frame_newfstatat(frame, user, context, lengths=None):
    """Model low32 nr262 plus unchanged shape/process/capture admission.

    Component errno still publishes the packet, capture and full64 adapter
    result. Shape/stopped refusals preserve all roots. A capture refusal only
    clears the private adapter16; it does not publish a new capture or packet.
    """
    before = tuple(map(bytes, (frame, user, context)))
    supplied = tuple(map(len, before)) if lengths is None else tuple(lengths)
    if supplied != (FRAME_BYTES, USER_BYTES, CONTEXT_BYTES):
        return dict(status=1, after=before, phase='shape', component_invoked=False,
                    packet_published=False, metadata_published=False, value=None)
    assert tuple(map(len, before)) == (FRAME_BYTES, USER_BYTES, CONTEXT_BYTES)
    if any(before[2][PROCESS_AT:]):
        return dict(status=17, after=before, phase='stopped-process', component_invoked=False,
                    packet_published=False, metadata_published=False, value=None)
    staged = bytearray(before[2])
    staged[ADAPTER_AT:PROCESS_AT] = bytes(16)
    status, saved = capture(before[0])
    if status:
        return dict(status=status, after=(before[0], before[1], bytes(staged)),
                    phase='capture', component_invoked=False, packet_published=False,
                    metadata_published=False, value=None)
    assert component.word(saved, 0) & 0xffffffff == 262, 'helper scope is the nr262 attachment'
    packet = saved + before[2][:96]
    wanted = component.expected(packet, before[1], before[2][STATE_AT:SAVED_AT])
    assert wanted['after'][0] == packet and wanted['after'][2] == before[2][STATE_AT:SAVED_AT]
    value = wanted['status']
    staged[PACKET_AT:ARENA_AT] = packet
    staged[SAVED_AT:ADAPTER_AT] = saved
    staged[ADAPTER_AT:PROCESS_AT] = words(1, value)
    after_frame = before[0][:112] + words(value) + before[0][120:]
    after_context = bytes(staged)
    assert after_context[:96] == before[2][:96]
    assert after_context[ARENA_AT:SAVED_AT] == before[2][ARENA_AT:SAVED_AT]
    assert after_context[PROCESS_AT:] == before[2][PROCESS_AT:]
    return dict(status=0, after=(after_frame, wanted['after'][1], after_context),
                phase=wanted['phase'], component_invoked=True, packet_published=True,
                metadata_published=wanted['publication'], value=value,
                signed_value=wanted['signed_status'], saved=saved, packet=packet,
                inode=wanted.get('inode'), size=wanted.get('size'))


def _context(rng, state, namespace):
    assert len(state) == 9024 and len(namespace) == 96
    return bytes(namespace) + rng.randbytes(224 + 4192) + bytes(state) + rng.randbytes(144) + bytes(32)


def _from_component(rng, captured, fixture):
    packet, user, state = fixture.before
    assert tuple(map(len, fixture.before)) == (224, USER_BYTES, 9024)
    registers = dict(zip(SAVED_ORDER, struct.unpack('<16Q', packet[:128])))
    frame, saved = captured(registers)
    assert capture(frame) == (0, saved), 'capture callback disagrees with explicit register order'
    # These exact raw offsets distinguish the nr262 ABI from stat4/lstat6:
    # RDI dirfd, RSI pathname, RDX output, R10 flags.
    for raw_at, saved_at in ((72, 24), (80, 32), (88, 40), (40, 64)):
        assert component.word(frame, raw_at) == component.word(packet, saved_at)
    return dict(label=fixture.group + ':' + fixture.label, group=fixture.group,
                before=(frame, user, _context(rng, state, packet[128:])),
                lengths=(FRAME_BYTES, USER_BYTES, CONTEXT_BYTES),
                known_value=fixture.known_status & MASK, known_status=0,
                known_inode=fixture.known_inode)


def _component_exclusion_reason(case):
    lengths = tuple(map(len, case.before))
    if case.group in COMPONENT_SHAPE_GROUPS:
        allowed = ((0, 1, 127, 128, 223, 225), (0, 1, 4095, 4097), (0, 1, 8992, 9023, 9025)) \
            if case.group == 'exact-root-shapes' else tuple((size - 1, size + 1) for size in COMPONENT_ROOT_BYTES)
        labels = {f'{root}-{length}' for root, sizes in enumerate(allowed) for length in sizes}
        assert case.label in labels, (case.group, case.label, 'unreviewed component shape label')
        root, length = map(int, case.label.split('-'))
        expected = list(COMPONENT_ROOT_BYTES)
        expected[root] = length
        assert lengths == tuple(expected), (case.group, case.label, 'component shape label mismatch')
        assert case.known_status == -22, (case.group, case.label, 'component shape status')
        return 'component-root-shape'
    assert lengths == COMPONENT_ROOT_BYTES, (case.group, case.label, 'unclassified component root shape')
    number = component.word(case.before[0], 0) & 0xffffffff
    number_case = (case.group, case.label) in COMPONENT_NUMBER_CASES
    if case.group == 'unsupported-low-number' or number_case:
        assert number != 262, (case.group, case.label, 'component number must be unsupported')
        assert case.known_status == -38, (case.group, case.label, 'component number status')
        if number_case:
            assert number == 4, (case.group, case.label, 'unreviewed component precedence number')
        return 'component-syscall-number'
    assert number == 262, (case.group, case.label, 'unclassified component syscall number')
    if case.group in ('every-fd-occupancy-and-slot', 'pathname-independent-of-fd-capacity'):
        if int(case.label.split('-')[0]) not in (0, 1, 0x55, 0xaa, 0xff):
            return 'bounded-fd-sample'
    if case.group == 'pure-file-histories' and int(case.label.split('-')[1]) not in (0, 7, 15, 23, 31):
        return 'bounded-history-sample'
    return None


def selected_component_cases(selection=None):
    """Bounded attachment coverage, without repeating the entire component run."""
    seen = selected = 0
    selected_groups, exclusions = Counter(), Counter()
    labels = {}
    for case in component.cases():
        seen += 1
        reason = _component_exclusion_reason(case)
        if reason is not None:
            key = (case.group, reason)
            exclusions[key] += 1
            if reason in ('component-root-shape', 'component-syscall-number'):
                labels.setdefault(key, []).append(case.label)
            continue
        selected += 1
        selected_groups[case.group] += 1
        yield case
    if selection is not None:
        rows = [dict(group=group, reason=reason, count=count, explanation=SELECTION_REASONS[reason],
                     **({'labels': labels[(group, reason)]} if (group, reason) in labels else {}))
                for (group, reason), count in sorted(exclusions.items())]
        selection.update(component_cases_seen=seen, mapped_component_cases=selected,
            excluded_component_cases=sum(exclusions.values()),
            mapped_group_counts=dict(selected_groups), exclusions=rows,
            mapped_root_bytes=list(COMPONENT_ROOT_BYTES), mapped_syscall_low32=262,
            all_component_cases_classified=True)
        assert seen == selected + sum(exclusions.values())


def frame_cases(rng, captured, component_selection=None):
    for fixture in selected_component_cases(component_selection):
        yield _from_component(rng, captured, fixture)

    # Preserve complete published bytes across consecutive metadata queries.
    # The existing host callback allocates fresh arrays per entry; the state
    # lifetime here is the exact byte-state passed between those entries.
    for description, mask, shared in (('empty', 0, False), ('one', 1, False),
                                       ('shared-full', 255, True), ('independent-full', 255, False)):
        state = component.state_of(component.occupied(mask, shared))
        context = _context(rng, state, component.catalog())
        user = bytearray(component.DIRTY)
        user[32:38] = b'alpha\0'
        # Keep beta outside the first 144-byte output overlapping alpha.
        user[2048:2053] = b'beta\0'
        user = bytes(user)
        actions = (
            ('query-path-overlap', -100, component.BASE + 32, component.BASE + 32, 0, 0),
            ('query-overwritten-path', -100, component.BASE + 32, component.BASE + 512, 0, -2),
            ('query-null-fd', 0, 0, component.BASE + 512, MASK, 0 if mask & 1 else -9),
            ('query-relative-live-dirfd', 0, component.BASE + 2048, component.BASE + 512, 0,
             -20 if mask & 1 else -9),
            ('query-beta', -100, component.BASE + 2048, component.BASE + 3952, component.ALLOWED, 0),
            ('query-output-refusal', -100, component.BASE + 2048, component.BASE + 3953, 0, -14),
            ('query-null-last-fd', component.HIGH | 7, 0, component.BASE + 64, MASK,
             0 if mask & 128 else -9),
            ('query-invalid-flags', -100, component.BASE + 2048, component.BASE, 1, -22),
        )
        for index, (label, fd, pointer, output, flags, value) in enumerate(actions):
            registers = {name: rng.getrandbits(64) for name in SAVED_ORDER}
            registers.update(rax=(component.HIGH if index & 1 else 0) | 262,
                             rdi=fd & MASK, rsi=pointer, rdx=output, r10=flags)
            frame, saved = captured(registers)
            assert capture(frame) == (0, saved)
            case = dict(label=f'{description}-{index}-{label}', group='retained-byte-state-queries',
                        before=(frame, user, context), lengths=(FRAME_BYTES, USER_BYTES, CONTEXT_BYTES),
                        known_value=value & MASK, known_status=0, known_inode=None)
            yield case
            prediction = expected_frame_newfstatat(frame, user, context)
            assert prediction['value'] == value & MASK
            _, user, context = prediction['after']
            assert context[STATE_AT:SAVED_AT] == state

    for number in (262, component.HIGH | 262):
        fixture = component.fixture('outer', str(number), nr=number, known_status=0, known_inode=1)
        case = _from_component(rng, captured, fixture)
        frame, user, context = case['before']
        for root in range(3):
            for delta in (-1, 1):
                lengths = [FRAME_BYTES, USER_BYTES, CONTEXT_BYTES]
                lengths[root] += delta
                yield dict(case, label=f'shape-{number}-{root}-{delta}', group='outer-shapes',
                           lengths=tuple(lengths), known_status=1, known_value=None, known_inode=None)
        changes = ((128, 0x18, 3), (152, 0x10, 3), (120, 0, 4), (144, 0, 4),
                   (120, 1 << 47, 4), (144, 1 << 47, 4), (136, 2, 5),
                   (136, 0x80000202, 5), (96, 0, 6), (32, 0, 6))
        for offset, value, status in changes:
            bad_frame = component.with_word(frame, offset, value)
            yield dict(case, label=f'capture-{number}-{offset}-{value}', group='outer-capture',
                       before=(bad_frame, user, context), known_status=status,
                       known_value=None, known_inode=None)
        for field in range(4):
            for value in (1, 2, MASK):
                stopped = component.with_word(context, PROCESS_AT + field * 8, value)
                yield dict(case, label=f'stopped-{number}-{field}-{value}', group='stopped-process',
                           before=(frame, user, stopped), known_status=17,
                           known_value=None, known_inode=None)
        # Earlier admission must win even when several later conditions fail.
        stopped = component.with_word(context, PROCESS_AT, 1)
        bad_frame = component.with_word(frame, 128, 0x18)
        yield dict(case, label=f'shape-before-stopped-{number}', group='outer-precedence',
                   before=(bad_frame, user, stopped), lengths=(159, 4096, CONTEXT_BYTES),
                   known_status=1, known_value=None, known_inode=None)
        yield dict(case, label=f'stopped-before-capture-{number}', group='outer-precedence',
                   before=(bad_frame, user, stopped), known_status=17,
                   known_value=None, known_inode=None)
        bad_context = component.with_word(context, STATE_AT + 776, 4097)
        yield dict(case, label=f'capture-before-component-{number}', group='outer-precedence',
                   before=(bad_frame, user, bad_context), known_status=3,
                   known_value=None, known_inode=None)
        bad_frame = component.with_word(component.with_word(frame, 136, 2), 96, 0)
        yield dict(case, label=f'flags-before-return-binding-{number}', group='outer-precedence',
                   before=(bad_frame, user, context), known_status=5,
                   known_value=None, known_inode=None)


def _check_known(case, wanted):
    assert wanted['status'] == case['known_status'], (case['label'], wanted['status'])
    assert wanted['value'] == case['known_value'], (case['label'], wanted['value'], case['known_value'])
    if case['known_inode'] is not None:
        assert wanted.get('inode') == case['known_inode'], (case['label'], wanted)


def _oracle_binding():
    path = Path(component.__file__).resolve()
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == ORACLE_SHA256
    return dict(path=str(path), bytes=len(data), sha256=ORACLE_SHA256,
                reused_python_component_semantics=True, native_outputs_not_used=True)


def qualify_frame_newfstatat(execute, rng, report, captured):
    """Invoke an existing complete-root/canary callback for each authored case.

    execute(label, frame, user, context, expected_status, expected_roots,
            lengths=(160,4096,13712)) returns the actual three root byte strings.
    Loading, code/graph binding, source snapshots and raw trace persistence stay
    with the owning frame harness. This helper introduces no transport changes.
    """
    binding = _oracle_binding()
    groups, statuses, values = Counter(), Counter(), Counter()
    calls = requests = publications = compared = 0
    selection = {}
    for case in frame_cases(rng, captured, selection):
        wanted = expected_frame_newfstatat(*case['before'], case['lengths'])
        _check_known(case, wanted)
        actual = execute('newfstatat-' + case['label'], *case['before'],
                         wanted['status'], wanted['after'], case['lengths'])
        assert actual == wanted['after'], case['label']
        calls += 1
        requests += int(wanted['component_invoked'])
        publications += int(wanted['metadata_published'])
        compared += sum(map(len, actual))
        groups[case['group']] += 1
        statuses[str(wanted['status'])] += 1
        if wanted['value'] is not None:
            values[str(component.signed(wanted['value']))] += 1
    report['newfstatat_calls'] = requests
    report['newfstatat'] = dict(bridge_calls=calls, metadata_requests=requests,
        stat_publications=publications, errno_returns=requests - publications,
        outer_refusals=calls - requests, groups=dict(groups),
        bridge_status_counts=dict(statuses), signed_metadata_returns=dict(values),
        complete_root_bytes_compared=compared, component_oracle=binding, component_selection=selection,
        original_arena_and_complete_canonical_state_retained=True,
        errno_still_publishes_packet_saved_and_full64_adapter_result=True,
        full_raw_frame_except_rax_retained=True, retained_byte_state_queries=True,
        actual_cpl3_entries=0, guest_boots=0)


def preview(rng, captured):
    """Pure expectations only: no supplied execute callback is called here."""
    binding = _oracle_binding()
    groups, statuses, values = Counter(), Counter(), Counter()
    requests = publications = expected_bytes = 0
    digest = hashlib.sha256()
    selection = {}
    for case in frame_cases(rng, captured, selection):
        wanted = expected_frame_newfstatat(*case['before'], case['lengths'])
        _check_known(case, wanted)
        before, after = case['before'], wanted['after']
        if wanted['component_invoked']:
            assert after[0][:112] == before[0][:112] and after[0][120:] == before[0][120:]
            assert after[2][:96] == before[2][:96]
            assert after[2][ARENA_AT:SAVED_AT] == before[2][ARENA_AT:SAVED_AT]
            assert after[2][PROCESS_AT:] == before[2][PROCESS_AT:]
            if not wanted['metadata_published']:
                assert after[1] == before[1]
        elif wanted['status'] in (1, 17):
            assert after == before
        else:
            assert after[:2] == before[:2]
            assert after[2] == before[2][:ADAPTER_AT] + bytes(16) + before[2][PROCESS_AT:]
        requests += int(wanted['component_invoked'])
        publications += int(wanted['metadata_published'])
        expected_bytes += sum(map(len, after))
        groups[case['group']] += 1
        statuses[str(wanted['status'])] += 1
        if wanted['value'] is not None:
            values[str(component.signed(wanted['value']))] += 1
        digest.update(case['label'].encode() + b'\0')
        digest.update(words(*case['lengths'], wanted['status']))
        for root in before + after:
            digest.update(words(len(root)))
            digest.update(root)
    return dict(status='PASS', planned_frame_cases=sum(groups.values()), metadata_requests=requests,
                planned_publications=publications, planned_errno_returns=requests - publications,
                outer_refusals=sum(groups.values()) - requests, groups=dict(groups),
                bridge_status_counts=dict(statuses), signed_metadata_returns=dict(values),
                expected_complete_root_bytes=expected_bytes, component_oracle=binding, component_selection=selection,
                fixture_expected_root_sha256=digest.hexdigest(), source_scope='future ordinary frame attachment',
                runtime_integrated=False, native_calls=0, guest_boots=0, actual_syscalls=0)
