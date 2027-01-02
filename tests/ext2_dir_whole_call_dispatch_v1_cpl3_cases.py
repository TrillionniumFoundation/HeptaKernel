# SPDX-License-Identifier: GPL-2.0-only
"""Independent public-call stimuli for the real CPL3 whole-call directory guest.

The six complete-directory cases retain the unbounded flat-record predictions
from the earlier whole-call guest.  The four additional families spell out
public errno, cursor and record expectations for real usercopy refusals, a
partial record prefix and shared dup state.  No native bytes supply an expected
result, and no expected result is passed to the guest user program.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import struct

import ext2_dir_whole_call_guest_cases as complete
import ext2_dir_whole_call_reference as reference

enumeration, fd = reference.enumeration, reference.enumeration.fd
MASK = (1 << 64) - 1
ENTRY_LABELS = ('snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'dispatch', 'syscall_start', 'initial_iret')
sha, compact = complete.sha, complete.compact


def source_paths():
    return sorted(set(complete.source_paths()) | {Path(__file__).resolve()})


def source_binding():
    return dict(complete.source_binding(),
        actual_cpl3_requested=True, independent_public_fault_predictions=True)


def _finish_case(build, case):
    system = bytearray(case['system'])
    system[reference.OUTER:reference.OUTER+128] = bytes(128)
    case['system'] = bytes(system)
    case.update(input_frames=list(case['frames']),
        initial_physical=dict(case['physical']),
        finish_frame=build.finish_frame(len(case['frames'])))
    assert len(case['expected_transactions']) == len(case['frames'])
    assert [record for row in case['expected_transactions'] for record in row['records']] == case['expected_records']
    return case


def cases(build):
    source_binding()
    assert tuple(build.ENTRY_LABELS) == ENTRY_LABELS
    images = build.fd_guest.cases()
    owners = reference.owner_fixture()
    result = []
    for spec in complete.specifications(images):
        row = build.make_case(spec['name'], spec['image_case'], owners, spec['frames'])
        row.update({key: spec[key] for key in (
            'expected_transactions', 'expected_records', 'coverage',
            'complete_directory_walk', 'fully_mapped_bounded_write_window',
            'injected_provider_controls', 'large_count_single_call_equivalence')})
        row['public_expectation_kind'] = 'unbounded-flat-records'
        result.append(_finish_case(build, row))

    image = next(row for row in images if row['name'] == 'tombstones')
    block, inode_limit, feature = fd.coordinator.metadata(image['image'])
    live = [row for row in fd.coordinator.model.parse_directory(
        image['payload'], block, inode_limit) if row['inode']]
    # The independently constructed tombstone image intentionally puts the
    # second live row in the next filesystem block; these cookies are not the
    # public output offsets 24, 56 and 80.
    assert len(live) == 3
    assert [row['name'] for row in live] == [b'a', b'second', b'z']
    assert [row['offset'] for row in live] == [12, 1036, 1052]
    assert len(image['payload']) == 2048
    records = [dict(inode=row['inode'], name=fd.coordinator.model.encoded(row['name']),
        dtype=fd.coordinator.model.dtype(row['raw_type'], feature),
        cookie=live[index+1]['offset'] if index+1 < len(live) else len(image['payload']))
        for index, row in enumerate(live)]
    assert records == fd.coordinator.live_records(image['image'], image['payload'])
    frame, edge = reference.raw_frame, 0x40008000
    # (return, cursor, record slice, copy_fault) is an independent public
    # expectation.  A failed first NUL follows a partial scalar header, but
    # commits no record; failure at the second NUL retains the complete first
    # record and its final cookie.
    definitions = [
        ('whole-NUL-fault-before-body-retry',
            [frame(address=edge-20, count=24), frame(count=24), frame(), frame(count=0)],
            (), [(-14, 12, (0, 0), 1), (24, 1036, (0, 1), 0),
                 (56, 2048, (1, 3), 0), (0, 2048, (3, 3), 0)],
            ['unmapped-NUL-refusal', 'retained-cursor-retry']),
        ('whole-partial-second-NUL-retry',
            [frame(address=edge-49), frame(), frame(address=MASK, count=0)],
            (), [(24, 1036, (0, 1), 1), (56, 2048, (1, 3), 0),
                 (0, 2048, (3, 3), 0)],
            ['partial-prefix-before-usercopy-refusal', 'retained-cursor-retry']),
        ('whole-cross-page-shared-cursor',
            [frame(address=0x40005000-13, count=24),
             frame(descriptor=1, address=0x40004100, count=32),
             frame(address=0x40004200), frame(descriptor=1, address=MASK, count=0)],
            ((2, 32, 0, 0, 0),),
            [(24, 1036, (0, 1), 0), (32, 1052, (1, 2), 0),
             (24, 2048, (2, 3), 0), (0, 2048, (3, 3), 0)],
            ['mapped-page-crossing', 'dup-shared-open-description']),
        ('whole-errors-before-complete-retry',
            [frame(descriptor=7, address=MASK, count=MASK),
             frame(address=0x40000080),
             frame(count=0x80000000, address=MASK),
             frame(count=1 << 32, address=MASK),
             frame(number=(0xfeed << 32) | 217, descriptor=0xbeef << 32,
                   count=(1 << 32)+4096),
             frame(count=0, address=MASK)],
            (), [(-9, 0, (0, 0), 0), (-14, 12, (0, 0), 1),
                 (-22, 12, (0, 0), 0), (-22, 12, (0, 0), 0),
                 (80, 2048, (0, 3), 0), (0, 2048, (3, 3), 0)],
            ['fd-before-count-error-ordering', 'readonly-code-usercopy-refusal',
             'signed-low32-count', 'high32-original-register-binding']),
    ]
    for name, frames, setup, predictions, coverage in definitions:
        wanted = [dict(result=value & MASK, signed_result=value, cursor=cursor,
            records=records[start:end], raw_count=reference.get(raw, 88), copy_fault=fault)
            for raw, (value, cursor, (start, end), fault) in zip(frames, predictions, strict=True)]
        case = build.make_case(name, image, owners, frames, setup)
        case.update(expected_transactions=wanted, expected_records=records,
            public_expectation_kind='explicit-fault-and-shared-cursor',
            coverage=['single-public-call', 'full-raw-binding', *coverage],
            complete_directory_walk=True, fully_mapped_bounded_write_window=False,
            injected_provider_controls=False, large_count_single_call_equivalence=False)
        result.append(_finish_case(build, case))
    assert len(result) == len({row['name'] for row in result}) == 10
    return result


def transaction_check(case, index, frame, before_pages, current, events):
    """Check public effects independently from the internal stage oracle."""
    if case['public_expectation_kind'] == 'unbounded-flat-records':
        transaction, records = complete._transaction_check(
            case, index, frame, before_pages, current, events)
        assert reference.control_get(current['system'], 'copy_fault') == 0
        return dict(transaction, copy_fault=0), records

    assert case['public_expectation_kind'] == 'explicit-fault-and-shared-cursor'
    wanted = case['expected_transactions'][index]
    raw, system, owner = current['raw'], current['system'], current['owner']
    value = reference.get(raw, 112)
    assert value == wanted['result'], (case['name'], index, value, wanted)
    assert raw[:112] == frame[:112] and raw[120:] == frame[120:]
    assert system[reference.SAVED:reference.SAVED+128] == reference.saved_frame(frame)
    assert system[reference.RAW_SNAPSHOT:reference.RAW_SNAPSHOT+160] == frame
    assert owner[:128] == owner[enumeration.PROTOCOL+192:enumeration.PROTOCOL+320]
    assert reference.get(owner, 40) == enumeration.pget(owner, 'raw_original_count') <= 4096
    assert reference.outer(system, 16) == 2 and reference.control_phase(system) == reference.DONE
    assert reference.control_get(system, 'fatal_reason') == 0
    assert enumeration.pget(owner, 'sequence') == reference.control_get(system, 'sequence')
    assert reference.outer(system, 80)+reference.outer(system, 72) == reference.control_get(system, 'sequence')
    # FD7 refusal has no selected descriptor, but the retained FD0/OFD0 must
    # remain unchanged; every successful dup aliases this same open description.
    assert reference.get(owner, fd.STATE+384+16) == wanted['cursor']
    assert reference.outer(system, 64) == wanted['cursor']
    assert reference.outer(system, 32) == max(0, wanted['signed_result'])
    assert reference.outer(system, 40) == len(wanted['records'])
    assert reference.control_get(system, 'copy_fault') == wanted['copy_fault']
    publications = [event for event in events if event['operation'] == 'publication']
    assert len(publications) == 1 and publications[0]['result'] == wanted['result']
    assert not any(event.get('injected_control') for event in events)
    final_patches = sum(event.get('field') == 'final_d_off' and event['operation'] == 'terminal'
        for event in events)
    records = []
    if wanted['signed_result'] > 0:
        data = complete._read_output(system, current['physical'], reference.get(frame, 80), value)
        records = fd.coordinator.model.parse_dirents(data, value)
        assert records == wanted['records'] and final_patches == 1
    else:
        assert final_patches == 0 and not wanted['records']
        if case['name'] == 'whole-NUL-fault-before-body-retry' and index == 0:
            # In the fixed fixture, virtual page seven maps initial frame
            # five.  The six-field order stores the scalar header before
            # checking the name terminator across the unmapped boundary.
            # Compare the complete memory set, including the unwritten name
            # byte, instead of incorrectly assuming EFAULT rolls it back.
            assert reference.get(frame, 80) == 0x40008000-20
            state = reference.usercopy.owner_model(system[:65600])
            assert state is not None
            page = state['initial'][5]
            expected_pages = dict(before_pages)
            expected_page = bytearray(expected_pages[page])
            expected_page[4096-20:4096-1] = struct.pack('<QQHB', 11, 12, 24, 8)
            expected_pages[page] = bytes(expected_page)
            assert current['physical'] == expected_pages
        else:
            assert current['physical'] == before_pages
    return dict(index=index, return_code=value, signed_return=wanted['signed_result'],
        cursor=wanted['cursor'], raw_count=wanted['raw_count'], records=compact(records), published=True,
        committed_bytes=reference.outer(system, 32), committed_records=reference.outer(system, 40),
        continued_batches=reference.outer(system, 72), raw_and_saved_count_preserved=True,
        final_patch_count=final_patches, copy_fault=wanted['copy_fault'],
        model_operation_counts=dict(Counter(event['operation'] for event in events))), records
