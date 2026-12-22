#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-byte model for 327-page retirement proposals.

Recovery candidate: the original 19,090-byte file was lost when the execution
host reset. This is a new source generation, reconstructed from the established
mapping relation, owner-v2 retirement oracle, original retirement contract and
327-page geometry. No earlier qualification or source identity applies to it.

This compatibility generation targets published commit
295b6158af9acef79f34a9a0786765958aec00b8 and its HKD327I1 input identifier.
All table, phase and proposal relations retain the independently reviewed
recovery candidate's definitions; the earlier candidate remains preserved.

Addresses, phases and tables are supplied data. This module does not interpret
HIA, load machine code, observe CR3, retire aliases, install tables, grant a
lease or zero physical pages. The two direct model imports are pure Python
relations. New retirement author/native outputs are not inputs to this model.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('The retirement reference requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import directory_workspace327_mapping_reference as mapping
import directory_workspace327_cases as mapping_cases

MODEL_SCHEMA = 'heptakernel.directory-workspace327-retirement-reference.v1'
RECOVERY_GENERATION = 'published-295b6158-input-I1-20261222-r1'
HISTORICAL_SOURCE = dict(bytes=19090,
    sha256='7e81701874c8df0b216250f8dd4c523584a5f102dc6a333d05d659d2b46cb925',
    available=False, identity_applies_to_this_file=False,
    prior_qualification_reused=False)
MASK = (1 << 64) - 1
PAGE, TABLE_BYTES, TABLE_WORDS = 4096, 24576, 3072
INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES = 320320, 369728, 24576
MAPPING_AT, MAPPING_BYTES = 64, 271104
ORIGINAL_AT, ORIGINAL_BYTES = 320, 221696
INITIAL_OFFSETS = (106944, 197312)
MAPPED_OFFSETS = (222016, 246592)
CURRENT_OFFSETS = (271168, 295744)
SNAPSHOT_AT, CANDIDATE_OFFSETS = 256, (320576, 345152)
INPUT_MAGIC = int.from_bytes(b'HKD327I1', 'little')
RECORD_MAGIC = int.from_bytes(b'HKD327R1', 'little')
INITIAL, RETIRED_UNMAPPED, RETIRED_MAPPED = 0, 1, 2
PAYLOAD_BASE, PAYLOAD_END = 0x620000, 0x767000
PAYLOAD_PAGES, PAYLOAD_BYTES, LOGICAL_BYTES = 327, 0x147000, 1336192
TAIL_BYTES = PAYLOAD_BYTES - LOGICAL_BYTES
WORKSPACE_FIRST, WORKSPACE_AFTER = 1568, 1895
LOADER_WORDS = tuple(range(1552, 1557))
GUARD_WORDS = (1567, 1895)
SIZES = {'check': (INPUT_BYTES, RAMWORK_BYTES),
    'prepare': (INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES),
    'validate': (INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES)}
EXPORTS = {entry: 'native_directory_workspace327_retirement_' + entry for entry in SIZES}
MUTABLE_INDICES = {'check': (1,), 'prepare': (1, 2), 'validate': (2,)}
ERR_INVALID, ERR_IO, ERR_STALE, ERR_SCOPE = -22, -5, -11, -95
DEFAULT_SEED = mapping_cases.DEFAULT_SEED
CASE_KEYS = frozenset(('name', 'entry', 'phases', 'ad_mode', 'construction',
    'sequence', 'step', 'root_ids', 'lengths', 'dormant_root_ids', 'release_ids',
    'wanted_status'))
MODEL_FILES = (
    'tests/directory_workspace327_mapping_reference.py',
    'tests/directory_workspace327_memory_reference.py',
    'tests/directory_workspace327_cases.py',
    'tests/default_task_domain_paging_oracle.py',
    'tests/default_task_domain_owner_oracle.py',
    'tests/default_task_domain_owner_cases.py',
    'tests/default_task_pool_pair_oracle.py',
    'tests/default_task_pool_pair_cases.py',
)
SPEC_FILES = (
    'tests/fixtures/default_task_workspace_retirement_a441.hepta',
    'tests/default_task_workspace_retirement_owner_v2_oracle.py',
    'src/directory_workspace327_mapping.hepta',
    'compatibility/directory-workspace327-mapping-abi.json',
    'src/directory_workspace327_activation.hepta',
    'compatibility/directory-workspace327-activation-abi.json',
    'src/default_task_domain_owner_v2.hepta',
    'docs/native-directory-workspace327.md',
)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def source_paths():
    return sorted({Path(__file__).resolve(), *(ROOT / name for name in MODEL_FILES + SPEC_FILES)})


def source_binding():
    rows = {}
    for path in source_paths():
        raw = path.read_bytes()
        rows[path.relative_to(ROOT).as_posix()] = dict(bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest())
    return dict(schema='heptakernel.directory-workspace327-retirement-reference-sources.v1',
        sources=rows, recovery_generation=RECOVERY_GENERATION,
        historical_source=dict(HISTORICAL_SOURCE),
        direct_model_imports=['tests/directory_workspace327_mapping_reference.py',
            'tests/directory_workspace327_cases.py'],
        actual_compiler_invocations=0, actual_native_entries=0, actual_guest_executions=0)


def allowed_current_values(expected, index):
    """Finite original A/D alternatives, selected by the expected topology.

    A present PD entry with PS is a huge leaf. Low/user PT entries are leaves;
    all other present entries are parents. An absent entry must remain exactly
    zero, so a changed actual word cannot select a more permissive category.
    """
    assert 0 <= index < TABLE_WORDS and 0 <= expected <= MASK
    if expected == 0:
        return frozenset((0,))
    table = index // 512
    leaf = (table == 2 and bool(expected & 128)) or table in (3, 5)
    additions = (0, 32, 64, 96) if leaf else (0, 32)
    return frozenset(expected | bits for bits in additions)


def expected_current_tables(packet):
    """Complete canonical phase relation before checking the actual tables."""
    assert len(packet) == INPUT_BYTES
    phases = word(packet, 24), word(packet, 32)
    assert all(phase in (INITIAL, RETIRED_UNMAPPED, RETIRED_MAPPED) for phase in phases)
    result = []
    for task, phase in enumerate(phases):
        base = MAPPED_OFFSETS[task] if phase == RETIRED_MAPPED else INITIAL_OFFSETS[task]
        table = list(struct.unpack('<3072Q', packet[base:base+TABLE_BYTES]))
        if phase != INITIAL:
            for index in LOADER_WORDS:
                table[index] = 0
        result.append(tuple(table))
    return tuple(result)


def make_input(mapping_record, phases=(1, 1), ad_mode=0):
    """Construct ordinary fixture bytes; this does not authenticate a phase."""
    mapping_record, phases = bytes(mapping_record), tuple(phases)
    assert len(mapping_record) == MAPPING_BYTES and len(phases) == 2
    assert all(phase in (0, 1, 2) for phase in phases) and ad_mode in range(4)
    header = words(INPUT_MAGIC, 1, INPUT_BYTES, *phases, TABLE_BYTES, 2, 0)
    packet = bytearray(header + mapping_record + bytes(2 * TABLE_BYTES))
    requested = (0, 32, 64, 96)[ad_mode]
    for task, reference in enumerate(expected_current_tables(packet)):
        values = []
        for index, value in enumerate(reference):
            allowed = allowed_current_values(value, index)
            selected = 0 if value == 0 else value | requested
            if selected not in allowed:
                selected = value | (requested & 32)
            assert selected in allowed
            values.append(selected)
        at = CURRENT_OFFSETS[task]
        packet[at:at+TABLE_BYTES] = words(*values)
    assert len(packet) == INPUT_BYTES
    return bytes(packet)


def canonical_header():
    values = (RECORD_MAGIC, 1, RECORD_BYTES, INPUT_BYTES, SNAPSHOT_AT, INPUT_BYTES,
        SNAPSHOT_AT + INPUT_BYTES, *CANDIDATE_OFFSETS, TABLE_BYTES, TABLE_WORDS,
        2, RETIRED_UNMAPPED, RETIRED_MAPPED, PAYLOAD_BASE, PAYLOAD_END, PAYLOAD_BYTES,
        WORKSPACE_FIRST, PAYLOAD_PAGES, LOADER_WORDS[0], len(LOADER_WORDS),
        *GUARD_WORDS, MAPPING_BYTES, 0, 0, 0, 0, 0, 0, 0, 0)
    assert len(values) == 32
    return words(*values)


def candidate_tables(packet):
    """Substitute 327 leaves, retaining all 2745 other words byte for byte.

    Retired loader entries and both guards are outside the substituted range.
    Existing A/D bits outside that range remain part of the private proposal.
    The workspace entries come from the complete admitted initial mapping.
    """
    assert len(packet) == INPUT_BYTES
    first, after = WORKSPACE_FIRST * 8, WORKSPACE_AFTER * 8
    result = []
    for current, mapped in zip(CURRENT_OFFSETS, MAPPED_OFFSETS, strict=True):
        table = bytearray(packet[current:current+TABLE_BYTES])
        table[first:after] = packet[mapped+first:mapped+after]
        assert len(table) == TABLE_BYTES
        result.append(bytes(table))
    return tuple(result)


def canonical_record(packet):
    packet = bytes(packet)
    assert len(packet) == INPUT_BYTES
    result = canonical_header() + packet + b''.join(candidate_tables(packet))
    assert len(result) == RECORD_BYTES
    return result


def predict(entry, roots, lengths=None):
    """Return unsigned status, every complete post-root and model-only detail.

    The order is shape, phase header, original mapping check, two complete
    current tables, proposal scope, then proposal header/snapshot/tables.
    Imported RAM-work effects survive later refusals. Preparation writes the
    proposal only after every admission; validation leaves it unchanged.
    """
    if entry not in SIZES:
        raise ValueError('unknown retirement entry')
    before = tuple(bytes(root) for root in roots)
    sizes = SIZES[entry]
    declared = tuple(sizes if lengths is None else lengths)
    if (len(before) != len(sizes) or len(declared) != len(sizes)
            or any(type(length) is not int or not 0 <= length <= len(root)
                   or len(root) < size
                   for root, length, size in zip(before, declared, sizes, strict=True))):
        raise ValueError('all declared views require complete ordinary backing')
    after, work_index = list(before), len(sizes) - 1
    info = dict(schema=MODEL_SCHEMA, recovery_generation=RECOVERY_GENERATION,
        entry=entry, stage='shape', model_only=True,
        model_import_path=[], provider_results=[], modeled_direct_provider_calls=0,
        observed_import_calls=False, phase_header_admitted=False, phase_pair=None,
        mapping_admitted=False, current_tables_admitted=[False, False],
        model_current_word_comparisons=[0, 0], model_current_ad_words=[0, 0],
        both_retired_unmapped=False, model_state_checked=False,
        model_record_prepared=False, model_record_validated=False,
        model_record_header_words_compared=0, complete_snapshot_compared=False,
        model_candidate_word_comparisons=[0, 0],
        record_cleared=False, complete_input_snapshot_copied=False,
        private_table_bodies_written=0, record_header_written=False,
        ramwork_recomputed=False, ramwork_changed=False,
        physical_addresses_are_data=True, actual_boot_authenticated=False,
        actual_task_authenticated=False, actual_physical_ownership=False,
        actual_cr3_observed=False, actual_alias_retirement=False,
        actual_mapping_activated=False, actual_guard_page_installed=False,
        actual_workspace_lease=False, actual_zero_completed=False,
        actual_commit=False, actual_syscall_completed=False,
        actual_compiler_invocations=0, actual_native_entries=0,
        actual_provider_entries=0, actual_privileged_entries=0,
        actual_guest_executions=0)

    def finish(code, stage):
        info['stage'] = stage
        info['modeled_direct_provider_calls'] = len(info['model_import_path'])
        info['ramwork_changed'] = after[work_index] != before[work_index]
        info['record_changed'] = entry != 'check' and after[1] != before[1]
        info['readonly_roots_unchanged'] = all(after[index] == before[index]
            for index in range(len(sizes)) if index not in MUTABLE_INDICES[entry])
        info['all_allocation_tails_unchanged'] = all(after[index][size:] == before[index][size:]
            for index, size in enumerate(sizes))
        assert info['readonly_roots_unchanged'] and info['all_allocation_tails_unchanged']
        assert tuple(map(len, after)) == tuple(map(len, before))
        if code and entry == 'prepare':
            assert after[1] == before[1]
        return code & MASK, tuple(after), info

    if declared != sizes:
        return finish(ERR_INVALID, 'shape')
    packet = before[0][:INPUT_BYTES]
    header = struct.unpack('<8Q', packet[:64])
    if (header[:3] != (INPUT_MAGIC, 1, INPUT_BYTES)
            or header[3] > 2 or header[4] > 2
            or header[5:] != (TABLE_BYTES, 2, 0)):
        return finish(ERR_INVALID, 'phase-header')
    info.update(phase_header_admitted=True, phase_pair=list(header[3:5]))
    nested = (packet[ORIGINAL_AT:ORIGINAL_AT+ORIGINAL_BYTES],
        packet[MAPPING_AT:MAPPING_AT+MAPPING_BYTES], before[work_index])
    status, returned, detail = mapping.predict('check', nested)
    assert returned[:2] == nested[:2]
    after[work_index] = returned[2]
    imported = 'native_directory_workspace327_mapping_check'
    info['model_import_path'].append(imported)
    info['provider_results'].append(dict(name=imported, return_u64_decimal=str(status),
        return_u64_le_hex=words(status).hex(), model_stage=detail['stage'],
        nested_model=mapping._wire(detail), observed_import=False))
    info['ramwork_recomputed'] = detail['ramwork_recomputed']
    if status:
        return finish(status, 'mapping-refusal')
    info['mapping_admitted'] = True
    for task, wanted in enumerate(expected_current_tables(packet)):
        at = CURRENT_OFFSETS[task]
        actual = struct.unpack('<3072Q', packet[at:at+TABLE_BYTES])
        for index, (value, expected) in enumerate(zip(actual, wanted, strict=True)):
            info['model_current_word_comparisons'][task] = index + 1
            if value not in allowed_current_values(expected, index):
                info['current_mismatch'] = dict(task=task, index=index,
                    actual_u64_decimal=str(value), expected_u64_decimal=str(expected))
                return finish(ERR_IO, 'current' + str(task))
            info['model_current_ad_words'][task] += value != expected
        info['current_tables_admitted'][task] = True
    info['model_state_checked'] = True
    info['both_retired_unmapped'] = header[3:5] == (1, 1)
    if entry == 'check':
        return finish(0, 'checked')
    if not info['both_retired_unmapped']:
        return finish(ERR_SCOPE, 'scope')
    if entry == 'prepare':
        after[1] = canonical_record(packet) + before[1][RECORD_BYTES:]
        info.update(record_cleared=True, complete_input_snapshot_copied=True,
            private_table_bodies_written=2, record_header_written=True, model_record_prepared=True)
        return finish(0, 'prepared')
    record = before[1][:RECORD_BYTES]
    for index, (actual, wanted) in enumerate(zip(struct.unpack('<32Q', record[:256]),
            struct.unpack('<32Q', canonical_header()), strict=True)):
        info['model_record_header_words_compared'] = index + 1
        if actual != wanted:
            return finish(ERR_IO, 'record-header')
    info['complete_snapshot_compared'] = True
    if record[SNAPSHOT_AT:SNAPSHOT_AT+INPUT_BYTES] != packet:
        return finish(ERR_STALE, 'snapshot')
    for task, wanted in enumerate(candidate_tables(packet)):
        at = CANDIDATE_OFFSETS[task]
        actual = struct.unpack('<3072Q', record[at:at+TABLE_BYTES])
        for index, (value, expected) in enumerate(zip(actual, struct.unpack('<3072Q', wanted), strict=True)):
            info['model_candidate_word_comparisons'][task] = index + 1
            if value != expected:
                return finish(ERR_IO, 'candidate' + str(task))
    info['model_record_validated'] = True
    return finish(0, 'validated')


def expected(entry, input, record_or_None, ramwork):
    if entry == 'check':
        if record_or_None is not None: raise ValueError('check has no proposal argument')
        roots = input, ramwork
    else:
        if record_or_None is None: raise ValueError('prepare/validate require a complete proposal')
        roots = input, record_or_None, ramwork
    return predict(entry, roots)


def continuation_input(actual_input, actual_record):
    """Use supplied actual candidate bytes after their separate validation.

    This helper does not replace the candidate tables with a prediction. The
    next phase check must consume the resulting bytes as retained input.
    """
    assert len(actual_input) >= INPUT_BYTES and len(actual_record) >= RECORD_BYTES
    assert (word(actual_input, 24), word(actual_input, 32)) == (1, 1)
    assert actual_record[:256] == canonical_header()
    assert actual_record[SNAPSHOT_AT:SNAPSHOT_AT+INPUT_BYTES] == actual_input[:INPUT_BYTES]
    result = bytearray(actual_input)
    result[24:40] = words(2, 2)
    for source, destination in zip(CANDIDATE_OFFSETS, CURRENT_OFFSETS, strict=True):
        result[destination:destination+TABLE_BYTES] = actual_record[source:source+TABLE_BYTES]
    return bytes(result)


def fixture(seed=DEFAULT_SEED):
    selected = mapping_cases._fixtures(bytes(seed))[0]
    packet = mapping_cases._packet(selected)
    work = mapping_cases.pattern(RAMWORK_BYTES, 83)
    status, after, _ = mapping.predict('prepare', (packet, mapping_cases.pattern(MAPPING_BYTES, 71), work))
    assert status == 0 and after[0] == packet
    return dict(mapping_input=packet, mapping_record=after[1], ramwork=work,
        proposal=mapping_cases.pattern(RECORD_BYTES, 107), fixture_number=selected['number'],
        model_only=True, actual_native_entries=0, actual_guest_executions=0)


def cases():
    """Describe exactly 36 phase checks and four three-step retained histories.

    Descriptors contain no author-produced or predicted native output. A
    native observer must keep the named allocations and consume the actually
    returned proposal/work bytes at each subsequent step.
    """
    result = []

    def row(name, entry, phases, ad, construction, sequence, step, ids,
            dormant=(), release=()):
        value = dict(name=name, entry=entry, phases=tuple(phases), ad_mode=ad,
            construction=construction, sequence=sequence, step=step, root_ids=tuple(ids),
            lengths=SIZES[entry], dormant_root_ids=tuple(dormant),
            release_ids=tuple(release), wanted_status=0)
        assert set(value) == CASE_KEYS
        result.append(value)

    for ad in range(4):
        for first in range(3):
            for second in range(3):
                name = f'phase-pair-{first}-{second}/ad-{ad}'
                ids = name + '/input', name + '/ramwork'
                row(name, 'check', (first, second), ad, 'fresh', None, 0, ids, release=ids)
    for ad in range(4):
        name = f'retained/ad-{ad}'
        ids = name + '/input', name + '/record', name + '/ramwork'
        row(name + '/prepare', 'prepare', (1, 1), ad, 'fresh', name, 0, ids)
        row(name + '/validate', 'validate', (1, 1), ad, 'retain', name, 1, ids)
        row(name + '/check', 'check', (2, 2), ad, 'actual-candidates', name, 2,
            (ids[0], ids[2]), dormant=(ids[1],), release=ids)
    assert len(result) == 48 and len({value['name'] for value in result}) == 48
    return tuple(result)


def self_check():
    """Exercise 48 normal transitions of this pure relation, without native calls."""
    assert PAYLOAD_END - PAYLOAD_BASE == PAYLOAD_BYTES == PAYLOAD_PAGES * PAGE
    assert WORKSPACE_AFTER - WORKSPACE_FIRST == PAYLOAD_PAGES
    assert TAIL_BYTES == 3200 and TABLE_WORDS - PAYLOAD_PAGES == 2745
    supplied, rows, retained = fixture(), cases(), {}
    phase_matrix = {(first, second, ad) for first in range(3)
        for second in range(3) for ad in range(4)}
    assert {(row['phases'][0], row['phases'][1], row['ad_mode']) for row in rows[:36]} == phase_matrix
    counts = dict.fromkeys(SIZES, 0)
    for row in rows:
        ids = row['root_ids']
        if row['construction'] == 'fresh':
            assert not set(ids) & set(retained)
            packet = make_input(supplied['mapping_record'], row['phases'], row['ad_mode'])
            bodies = ((packet, supplied['ramwork']) if row['entry'] == 'check' else
                (packet, supplied['proposal'], supplied['ramwork']))
            retained.update(zip(ids, bodies, strict=True))
        elif row['construction'] == 'actual-candidates':
            record_id, = row['dormant_root_ids']
            # These retained values are modeled outputs in this self-check.
            # A separate native observer must pass its actual observed bytes.
            retained[ids[0]] = continuation_input(retained[ids[0]], retained[record_id])
        else:
            assert row['construction'] == 'retain'
        dormant_before = {key: retained[key] for key in row['dormant_root_ids']}
        before = tuple(retained[key] for key in ids)
        assert (word(before[0], 24), word(before[0], 32)) == row['phases']
        status, after, detail = predict(row['entry'], before, row['lengths'])
        assert status == row['wanted_status'] == 0
        assert detail['model_current_word_comparisons'] == [TABLE_WORDS, TABLE_WORDS]
        assert detail['current_tables_admitted'] == [True, True]
        assert detail['model_only'] and detail['actual_native_entries'] == 0
        assert detail['readonly_roots_unchanged'] and detail['all_allocation_tails_unchanged']
        if row['entry'] == 'prepare':
            assert detail['model_record_prepared'] and after[1] != before[1]
            for task, candidate_at in enumerate(CANDIDATE_OFFSETS):
                current_at, mapped_at = CURRENT_OFFSETS[task], MAPPED_OFFSETS[task]
                candidate = after[1][candidate_at:candidate_at+TABLE_BYTES]
                for index in range(TABLE_WORDS):
                    base = mapped_at if WORKSPACE_FIRST <= index < WORKSPACE_AFTER else current_at
                    assert word(candidate, 8 * index) == word(before[0], base + 8 * index)
                assert all(word(candidate, 8 * index) == 0 for index in (*LOADER_WORDS, *GUARD_WORDS))
            assert after[1][SNAPSHOT_AT:SNAPSHOT_AT+INPUT_BYTES] == before[0]
        elif row['entry'] == 'validate':
            assert detail['model_record_validated'] and after[1] == before[1]
            assert detail['model_record_header_words_compared'] == 32
            assert detail['model_candidate_word_comparisons'] == [TABLE_WORDS, TABLE_WORDS]
        for key, body in zip(ids, after, strict=True):
            retained[key] = body
        assert all(retained[key] == body for key, body in dormant_before.items())
        counts[row['entry']] += 1
        for key in row['release_ids']:
            del retained[key]
    assert not retained and counts == {'check': 40, 'prepare': 4, 'validate': 4}
    return dict(schema=MODEL_SCHEMA, status='PASS', recovery_generation=RECOVERY_GENERATION,
        historical_source=dict(HISTORICAL_SOURCE), model_only=True,
        modeled_normal_transitions=len(rows), modeled_entry_counts=counts,
        phase_pairs=9, legal_ad_modes=4, retained_model_histories=4,
        actual_allocation_identity_observed=False,
        payload_pages=PAYLOAD_PAGES, payload_bytes=PAYLOAD_BYTES,
        logical_owner_bytes=LOGICAL_BYTES, tail_padding_bytes=TAIL_BYTES,
        workspace_word_interval=[WORKSPACE_FIRST, WORKSPACE_AFTER],
        preserved_nonworkspace_words_per_table=TABLE_WORDS-PAYLOAD_PAGES,
        complete_table_words=TABLE_WORDS, guard_words=list(GUARD_WORDS),
        loader_words=list(LOADER_WORDS), actual_compiler_invocations=0,
        actual_native_entries=0, actual_guest_executions=0, sources=source_binding())


if __name__ == '__main__':
    print(json.dumps(self_check(), sort_keys=True, indent=2))
