#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fully mapped guest inputs and independent count-budget observations.

Expected results and cursors come from flat directory records, separately from
the published complete-root transaction model. The visit callback must return
actual preceding roots. This module starts no compiler, native function or VM.
"""
from __future__ import annotations
from collections import Counter
import hashlib
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Count-budget guest observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import ext2_dir_owned_count_budget_reference as reference

enumeration, fd = reference.enumeration, reference.enumeration.fd
MASK = (1 << 64)-1
PUBLISHED_COMMIT = 'aaccc8317eb8fea9a7ec979dcbd72173840b5e82'
REFERENCE_SHA256 = 'e2a34f820621d2435ba8467fbfa185f4082caa1985080c0339bc0426a4f2bc9b'
ENTRY_LABELS = ('snapshot', 'fd_init', 'fd_open', 'fd_dispatch',
                'begin', 'probe', 'copy', 'replay', 'finalize')
HIGH32 = 0xfedcba98 << 32

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def compact(value):
    if isinstance(value, bytes):
        return dict(bytes=len(value), hex=value.hex())
    if isinstance(value, dict):
        return {str(key): compact(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [compact(item) for item in value]
    return value

def source_paths():
    return sorted(set(reference.source_paths()) | {Path(__file__).resolve()})

def source_binding():
    path = Path(reference.__file__).resolve()
    raw = path.read_bytes()
    assert sha(raw) == REFERENCE_SHA256
    assert (reference.BEGIN, reference.COPY) == (
        'native_ext2_dir_owned_count_budget_begin', 'native_ext2_dir_owned_count_budget_copy')
    return dict(published_commit=PUBLISHED_COMMIT,
        reference=dict(path=str(path), bytes=len(raw), sha256=sha(raw)),
        source=dict(path=str(Path(__file__).resolve()), bytes=Path(__file__).stat().st_size,
                    sha256=sha(Path(__file__).read_bytes())),
        new_author_imported=False, native_executions=0, guest_executions=0)

def budget(raw_count):
    narrowed = raw_count & 0xffffffff
    return 0 if narrowed >= 0x80000000 else min(narrowed, 4096)

def _directory_records(image_case):
    block, inodes, feature = fd.coordinator.metadata(image_case['image'])
    payload = image_case['payload']
    parsed = fd.coordinator.model.parse_directory(payload, block, inodes)
    live = [row for row in parsed if row['inode']]
    records = []
    for index, row in enumerate(live):
        assert row['name'] and b'/' not in row['name']
        records.append(dict(inode=row['inode'], name=fd.coordinator.model.encoded(row['name']),
            dtype=fd.coordinator.model.dtype(row['raw_type'], feature),
            cookie=live[index+1]['offset'] if index+1 < len(live) else len(payload)))
    return live, records

def _expectations(image_case, frames, setup=()):
    """Flat-record count/cursor prediction, independent of begin/probe/copy."""
    assert tuple(setup) in ((), ((2, 32, 0, 0, 0),))
    live, records = _directory_records(image_case)
    size, cursor, generation = len(image_case['payload']), 0, 101+int(bool(setup))
    directory_fds = {0, 1} if setup else {0}
    result = []
    for index, frame in enumerate(frames):
        raw_count = reference.get(frame, 88)
        count, descriptor = budget(raw_count), reference.get(frame, 72) & 0xffffffff
        assert reference.get(frame, 112) & 0xffffffff == 217
        emitted, next_cursor = [], cursor
        if descriptor == 5:
            returned = -20
        elif descriptor not in directory_fds:
            returned = -9
        else:
            remaining = [i for i, row in enumerate(live) if row['offset'] >= cursor]
            if not remaining:
                returned, next_cursor = 0, size
            else:
                first, used = remaining[0], 0
                next_cursor = live[first]['offset']
                for record_index in remaining[:64]:
                    length = (20+len(live[record_index]['name'])+7)//8*8
                    if used+length > count:
                        break
                    used += length
                    emitted.append(records[record_index])
                    next_cursor = records[record_index]['cookie']
                returned = used if emitted else -22
        generation += int(next_cursor != cursor)
        cursor = next_cursor
        selected = 0 if descriptor in directory_fds else 3 if descriptor == 5 else MASK
        selected_cursor = cursor if selected == 0 else 0
        selected_generation = generation if selected == 0 else 400 if selected == 3 else 0
        result.append(dict(index=index, raw_count=raw_count, count32=raw_count & 0xffffffff,
            budget=count, descriptor32=descriptor, result=returned & MASK, signed_result=returned,
            selected_ofd=selected, cursor=selected_cursor, generation=selected_generation,
            directory_cursor=cursor, directory_generation=generation, records=emitted,
            provider_action=int(returned > 0), requires_replay=returned > 0))
    return result, records

def specifications(image_cases):
    """Eight finite families, each repeated separately on PC and Q35."""
    images = {row['name']: row for row in image_cases}
    tombstone, real = images['tombstones'], images['real-1024']
    frame = reference.raw_frame
    definitions = []
    for name, count in (('large-count-4097', 4097), ('large-count-65536', 65536),
                        ('large-count-intmax', 0x7fffffff)):
        definitions.append((name, tombstone, [frame(count=count), frame(count=0)], (),
            ['valid-initial-large-count', 'complete-small-directory', 'zero-count-eof']))
    definitions.extend([
        ('signed-negative-first-live', tombstone,
            [frame(count=count) for count in (0x80000000, 0xffffffff, HIGH32|0x80000000,
                0, 1<<32, MASK, 65536, 0, 0x80000000, 0xffffffff, HIGH32|0x7fffffff)], (),
            ['signed-negative-first-live', 'leading-tombstone-cursor', 'zero-budget-aliases',
             'raw64-preserved', 'trailing-tombstone-eof', 'nonpositive-no-copy']),
        ('descriptor-before-negative-count', tombstone,
            [frame(descriptor=9, count=0x80000000), frame(descriptor=MASK, count=0xffffffff),
             frame(descriptor=5, count=0x80000000), frame(descriptor=HIGH32|5, count=MASK),
             frame(count=0x80000000), frame(count=4097), frame(count=0)], (),
            ['bad-fd-before-count', 'regular-fd-before-count', 'no-user-stores-on-error',
             'retained-directory-authority']),
        ('high32-shared-dup', tombstone,
            [frame(number=(0x1234<<32)|217, descriptor=HIGH32, count=HIGH32|24),
             frame(number=(0x5678<<32)|217, descriptor=HIGH32|1, count=HIGH32|4097),
             frame(number=(0xabcd<<32)|217, descriptor=1, count=HIGH32|0x80000000),
             frame(number=(0xef01<<32)|217, descriptor=0, count=HIGH32|0x7fffffff)],
            ((2, 32, 0, 0, 0),),
            ['low32-syscall-selector', 'low32-fd', 'high32-count', 'actual-dup-setup',
             'shared-cursor', 'phase-reuse']),
        ('mapped-cross-page', tombstone,
            [frame(address=0x40005000-13, count=0x7fffffff),
             frame(address=0x40005000-13, count=0)], (),
            ['fully-mapped-cross-page-fields', 'actual-physical-stores', 'final-d-off',
             'large-count-bounded-write-window']),
    ])
    # Expand input frames from flat records. No expected result or post-call
    # root is placed in the guest's instruction stream.
    real_frames = []
    raw_counts = (4097, 65536, 0x7fffffff, HIGH32|4097, HIGH32|65536, HIGH32|0x7fffffff)
    for index in range(128):
        real_frames.append(frame(count=raw_counts[index % len(raw_counts)]))
        predictions, _ = _expectations(real, real_frames)
        if predictions[-1]['result'] == 0:
            break
    else:
        raise AssertionError('Real-image bounded walk exceeded 128 transactions')
    real_frames.extend([frame(count=0), frame(count=0x80000000)])
    definitions.append(('real-root-large-count-walk', real, real_frames, (),
        ['locked-unmounted-real-image', 'large-count-bounded-continuation', 'complete-walk',
         'zero-and-negative-count-eof']))
    result = []
    for name, image_case, frames, setup, coverage in definitions:
        predictions, records = _expectations(image_case, frames, setup)
        walked = [record for row in predictions for record in row['records']]
        assert walked == records and predictions[-1]['cursor'] == len(image_case['payload'])
        result.append(dict(name=name, image_case=image_case, frames=frames, setup=setup,
            expected_transactions=predictions, expected_records=records, coverage=coverage,
            fully_mapped_bounded_write_window=True, injected_provider_controls=False,
            complete_directory_walk=True, large_count_single_call_equivalence=False))
    assert len(result) == 8 and len({row['name'] for row in result}) == 8
    return result

def cases(build):
    source_binding()
    assert build.reference.BEGIN == reference.BEGIN and build.reference.COPY == reference.COPY
    assert tuple(build.ENTRY_LABELS) == ENTRY_LABELS
    owners = reference.owner_fixture()
    result = []
    for spec in specifications(build.fd_guest.cases()):
        item = build.make_case(spec['name'], spec['image_case'], owners, spec['frames'], spec['setup'])
        item.update({key: spec[key] for key in ('expected_transactions', 'expected_records', 'coverage',
            'fully_mapped_bounded_write_window', 'injected_provider_controls',
            'complete_directory_walk', 'large_count_single_call_equivalence')})
        assert item['setup'] == [(0,0,0,0,0),(1,0,2,0,0),*spec['setup']]
        # The complete bounded write window is mapped, including for no-copy
        # cases. This does not assert that an INT_MAX-sized span is mapped.
        for raw in item['frames']:
            reference.read_virtual(owners, item['physical'], reference.get(raw, 80), 4096)
        result.append(item)
    return result

def _transaction_check(case, index, frame, before_pages, current, events):
    wanted = case['expected_transactions'][index]
    raw, system, owner = current['raw'], current['system'], current['owner']
    result = reference.get(raw, 112)
    assert result == wanted['result'], ('published result', case['name'], index, result, wanted)
    assert raw[:112] == frame[:112] and raw[120:] == frame[120:]
    captured = reference.saved_frame(frame)
    assert system[reference.SAVED:reference.SAVED+128] == captured
    assert system[reference.RAW_SNAPSHOT:reference.RAW_SNAPSHOT+160] == frame
    internal = bytearray(captured)
    reference.put(internal, 0, 217)
    reference.put(internal, 40, wanted['budget'])
    assert owner[:128] == internal
    assert owner[enumeration.PROTOCOL+192:enumeration.PROTOCOL+320] == internal
    assert enumeration.pget(owner, 'raw_original_count') == wanted['budget']
    assert reference.get(system, reference.SAVED+40) == wanted['raw_count']
    assert reference.get(owner, 40) == wanted['budget']
    assert enumeration.pget(owner, 'sequence') == reference.control_get(system, 'sequence') == index+1
    assert enumeration.protocol(owner) == enumeration.DONE
    assert reference.control_phase(system) == reference.DONE
    assert reference.control_get(system, 'copy_fault') == 0
    assert reference.control_get(system, 'fatal_reason') == 0
    assert reference.control_get(system, 'linux_result') == result
    state = fd.decode(owner[fd.STATE:fd.STATE+fd.STATE_BYTES])
    assert state['ofd'][0][2] == wanted['directory_cursor']
    assert state['ofd'][0][0] == wanted['directory_generation']
    assert enumeration.selected(owner) == (wanted['selected_ofd'], wanted['cursor'], wanted['generation'])
    assert enumeration.pget(owner, 'ofd_index') == wanted['selected_ofd']
    assert enumeration.at_index(owner, wanted['selected_ofd']) == (wanted['cursor'], wanted['generation'])
    if case['name'] == 'high32-shared-dup':
        assert state['fd'][0][1] == state['fd'][1][1] == 1 and state['ofd'][0][5] == 2
    assert not any(event.get('injected_control') for event in events)
    batch = []
    if wanted['requires_replay']:
        assert 0 < result <= 4096
        assert reference.control_get(system, 'completed_bytes') == result
        assert reference.control_get(system, 'completed_records') == len(wanted['records'])
        assert enumeration.pget(owner, 'replay_result') == result
        data = reference.read_virtual(system[:65600], current['physical'], reference.get(frame, 80), result)
        batch = fd.coordinator.model.parse_dirents(data, result)
        assert batch == wanted['records']
        assert any(event['operation'] == 'terminal' for event in events)
        assert any(event.get('field') == 'final_d_off' and event['operation'] == 'terminal' for event in events)
    else:
        assert result == 0 or result in {(-22)&MASK, (-9)&MASK, (-20)&MASK}
        assert reference.control_get(system, 'completed_bytes') == 0
        assert reference.control_get(system, 'completed_records') == 0
        assert [event['operation'] for event in events] == ['publication']
        assert current['physical'] == before_pages, 'nonpositive publication changed physical user bytes'
    return dict(index=index, return_code=result, signed_return=wanted['signed_result'],
        raw_count=wanted['raw_count'], count32=wanted['count32'], internal_budget=wanted['budget'],
        selected_ofd=wanted['selected_ofd'], cursor=wanted['cursor'], generation=wanted['generation'],
        directory_cursor=wanted['directory_cursor'], directory_generation=wanted['directory_generation'],
        records=compact(batch),
        published=True, replay_performed=wanted['requires_replay'],
        raw_and_saved_count_preserved=True, complete_internal_request_bound=True,
        model_operation_counts=dict(Counter(event['operation'] for event in events))), batch

def drive(case, visit):
    """Compose independent byte models and consume actual roots after each call.

    visit(entry_index, transaction_index, expected_u64_action, expected_roots,
          events=()) -> actual_roots

    Roots are exactly raw/system/owner/physical. Setup transaction indices are
    MASK; all others are frame indices. The binary observer must verify actual
    return codes and complete bytes before returning these roots.
    """
    current = dict(raw=case['raw'], system=case['system'], owner=case['owner'],
                   physical=dict(case['physical']))
    counts, transactions, walked = Counter(), [], []
    def step(entry, transaction, code, expected, events=()):
        counts[ENTRY_LABELS[entry]] += 1
        actual = visit(entry, transaction, code, expected, events)
        assert set(actual) == {'raw', 'system', 'owner', 'physical'}
        assert len(actual['raw']) == 160 and len(actual['system']) == 122880 and len(actual['owner']) == 1336192
        assert set(actual['physical']) == set(expected['physical'])
        assert all(len(payload) == 4096 for payload in actual['physical'].values())
        return actual
    current = step(0, MASK, 0, current)
    for entry, nr, descriptor, argument, count in case['setup']:
        before = fd.request(current['owner'], nr, descriptor, argument, count)
        code, owner, stage = fd.oracle(fd.EXPORTS[entry], case['image'], before,
            current['system'][reference.STAGE:reference.STAGE+4096],
            linear_return=len(case['payload']), linear_payload=case['payload'])
        assert code < (1 << 63)
        system = bytearray(current['system'])
        system[reference.STAGE:reference.STAGE+4096] = stage
        current = step(entry+1, MASK, code, dict(current, owner=owner, system=bytes(system)))
    for index, frame in enumerate(case['frames']):
        wanted = case['expected_transactions'][index]
        before_pages = dict(current['physical'])
        current = dict(current, raw=frame)
        action, raw, system, owner = reference.begin(frame, current['system'], current['owner'])
        assert action == reference.NEED_PROBE
        current = step(4, index, action, dict(current, raw=raw, system=system, owner=owner))
        action, owner, system = enumeration.probe(case['image'], current['owner'], current['system'],
            linear_return=len(case['payload']), linear_payload=case['payload'])
        assert action == wanted['provider_action']
        current = step(5, index, action, dict(current, owner=owner, system=system))
        action, raw, system, owner, pages, events = reference.copy(current['raw'],
            current['system'], current['owner'], current['physical'])
        assert action == (reference.NEED_REPLAY if wanted['requires_replay'] else reference.COMPLETE)
        current = step(6, index, action,
            dict(raw=raw, system=system, owner=owner, physical=pages), events)
        if wanted['requires_replay']:
            action, owner, system = enumeration.replay(case['image'], current['owner'], current['system'],
                linear_return=len(case['payload']), linear_payload=case['payload'])
            assert action == 0, 'replay errno is not a phase action'
            current = step(7, index, action, dict(current, owner=owner, system=system))
            action, raw, system, owner, pages, final_events = reference.copy(current['raw'],
                current['system'], current['owner'], current['physical'])
            assert action == reference.COMPLETE
            current = step(8, index, action,
                dict(raw=raw, system=system, owner=owner, physical=pages), final_events)
            events = [*events, *final_events]
        observed, batch = _transaction_check(case, index, frame, before_pages, current, events)
        transactions.append(observed)
        walked.extend(batch)
    assert walked == case['expected_records'] == fd.coordinator.live_records(case['image'], case['payload'])
    assert transactions[-1]['cursor'] == len(case['payload'])
    return dict(entries=dict(counts), transactions=transactions, complete_directory_walk=True,
        directory_record_count=len(walked), final_raw_sha256=sha(current['raw']),
        final_system_sha256=sha(current['system']), final_owner_sha256=sha(current['owner']),
        final_physical={hex(page):sha(payload) for page,payload in current['physical'].items()},
        retained_states_consumed=True, fully_mapped_bounded_write_window=True,
        signed_negative_results_are_published_errno=True, original_raw_count_preserved=True,
        internal_budget_bound_separately=True, large_count_single_call_equivalence=False,
        scope='Complete bounded multi-call walk with stable owned mappings; no injected provider or mapping faults')

def preflight(case):
    return dict(drive(case, lambda entry, transaction, code, expected, events: expected),
        mode='independent-model-only', actual_hia_compiler_processes=0,
        actual_guest_executions=0, actual_native_calls=0)
