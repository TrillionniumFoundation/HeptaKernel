#!/usr/bin/env python3
"""Read-only source and saved fixture custody review, never loading the driver/model."""
import ast
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180/shared-vm-seed-model-work')
OUT = Path('/tmp/heptakernel-8180/independent-cross-reviews/shared-vm-seed-source-driver-static-review.json')


def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def main():
    driver = (ROOT / 'tools/check_disk_init_shared_vm_seed_source.py').read_bytes()
    assert ident(driver)['git_blob'] == 'f19825580a47f42a6aa53c5881751368df8e681f'
    tree = ast.parse(driver)
    assignments = {n.targets[0].id: n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)}
    node = assignments['SOURCE_PINS']
    assert isinstance(node, ast.Call) and isinstance(node.args[0], ast.Constant)
    pins = json.loads(node.args[0].value)
    assert len(pins) == 16
    for name, pin in pins.items():
        p = ROOT / 'source' / name
        assert p.is_file() and not p.is_symlink() and ident(p.read_bytes()) == pin
    review_pin = ast.literal_eval(assignments['SOURCE_REVIEW_PIN'])
    assert ident((ROOT / 'source-review.json').read_bytes()) == review_pin
    assert json.loads((ROOT / 'source-review.json').read_bytes())['status'] == 'PASS'
    core = (ROOT / 'source/tools/check_mm_policy_source_model.py').read_bytes()
    ast.parse(core)
    source = (ROOT / 'source/src/disk_init_shared_vm_seed.hepta').read_bytes()
    assert ident(source)['git_blob'] == '55575752a972bad512dfb0aec52dc80260ca6d60'
    prepdir = ROOT / 'results/prepare-01'
    prepraw = (prepdir / 'report.json').read_bytes()
    prep = json.loads(prepraw)
    assert prep['driver'] == ident(driver)
    assert prep['mode'] == 'prepare' and prep['status'] == 'FIXTURES_PREPARED_WITHOUT_HIA_EXECUTION'
    assert prep['interpreter_modules_loaded'] == prep['component_export_source_model_attempts'] == prep['component_export_source_model_returns'] == 0
    artifacts = prep['artifact_inventory']
    assert len(artifacts) == 2422
    assert {p.relative_to(prepdir).as_posix() for p in prepdir.rglob('*') if p.is_file()} == set(artifacts) | {'report.json'}
    for name, pin in artifacts.items():
        p = prepdir / name
        assert p.is_file() and not p.is_symlink() and ident(p.read_bytes()) == pin
    seen = {}
    def root_read(ref):
        name = 'roots/' + ref['raw']['sha256'] + '.bin.gz'
        assert ref['path'] == name
        if name not in seen:
            zipped = (prepdir / name).read_bytes()
            raw = gzip.decompress(zipped)
            seen[name] = (ident(zipped), ident(raw), raw)
        compressed_id, raw_id, raw = seen[name]
        assert compressed_id == ref['compressed'] and raw_id == ref['raw']
        return raw
    counts, phases = Counter(), Counter()
    rows = (prepdir / 'fixtures.jsonl').read_bytes().splitlines()
    assert len(rows) == 2479
    names = set()
    offsets = (184, 192, 200, 208, 216, 240, 224, 232, 1168, 1176, 1184, 1192, 1200, 8, 0)
    for number, line in enumerate(rows):
        row = json.loads(line)
        assert row['index'] == number and row['kind'] == 'ordinary' and row['name'] not in names
        names.add(row['name'])
        image, old, new = (root_read(row[k]) for k in ('image', 'owners', 'expected_owners'))
        status = row['expected_status']
        assert type(row['ceiling']) is int and 0 <= row['ceiling'] <= (1 << 64) - 1
        if row['manual_status'] is not None:
            assert status == row['manual_status']
        events = row['expected_ordered_byte_writes']
        if status:
            assert new == old and events == []
        else:
            assert len(events) == 120 and [x[0] for x in events] == [at + i for at in offsets for i in range(8)]
            predicted = bytearray(old)
            for at, value in events:
                predicted[at] = value
            assert bytes(predicted) == new
            assert events[-16:] == [[8+i, b] for i, b in enumerate((2).to_bytes(8, 'little'))] + [[i, b] for i, b in enumerate(b'HKVMC002')]
        counts[str(status)] += 1
        phases[row['phase']] += 1
    assert dict(sorted(counts.items())) == prep['expected_status_counts']
    assert dict(sorted(phases.items())) == prep['phase_counts']
    aliases = json.loads((prepdir / 'contract-fixtures.json').read_bytes())
    assert len(aliases) == 3
    for row in aliases:
        raw = root_read(row['allocation'])
        a, al = row['image_span']; b, bl = row['owners_span']
        assert 0 <= a and a + al <= len(raw) and 0 <= b and b + bl <= len(raw)
        assert a < b + bl and b < a + al
    persistent = json.loads((prepdir / 'persistent-plan.json').read_bytes())
    root_read(persistent['first_image']); root_read(persistent['first_owners'])
    assert persistent['owner_storage_reused_without_reset'] is True
    assert persistent['steps'] == [['first-seed', 0], ['repeat-v2-config', 129], ['shape-before-already-seeded', 128], ['repeat-with-invalid-ceiling', 129]]
    assert len(seen) == 2401 == prep['unique_raw_roots']
    result = {
        'schema': 'heptakernel.shared-vm-seed-source-driver-independent-static-review.v1',
        'status': 'PASS', 'driver': ident(driver), 'core': ident(core), 'HIA_source': ident(source),
        'source_review': review_pin,
        'source_and_saved_bytes_checks': {'Python_AST_only': True, 'fixed_source_inputs_read': 16,
            'original_preparation_receipt': ident(prepraw), 'prepared_artifacts_reread': 2422,
            'prepared_ordinary_fixture_rows': 2479, 'prepared_alias_fixtures': 3,
            'prepared_persistent_steps': 4, 'complete_compressed_roots_decompressed_and_bound': len(seen),
            'planned_attempts_not_actual_HIA_calls': 2486,
            'planned_source_entries_and_returns_excluding_alias_refusals': 2483},
        'manual_source_review': {
            'independent_struct_integer_oracle_matches_frozen_HIA_control_order': True,
            'status_order': ['128 root shape', '129 old config and complete contiguous geometry',
                '130 both required zero intervals', 'original ELF admission status',
                '64 fixed header', '65 fixed layout', '131 absolute address ceiling', '0 commit'],
            'original_ELF_bound_checks_and_page_overlap_admission_preserved': True,
            'ranges_derive_from_p_memsz_not_p_filesz_or_synthetic_limits': True,
            'fixed_geometry_makes_mathematical_oracle_additions_nonwrapping': True,
            'all_15_word_offsets_and_values_match_exact_original_commit_body': True,
            'full_root_allocations_and_guards_preserved_on_refusal': True,
            'version_word_precedes_final_magic_word': True,
            'profile_callback_reads_original_access_event_frame_locals_without_replacing_core_methods': True,
            'profile_checks_complete_event_hash_and_read_write_counts': True,
            'core_buffer_store_precedes_observed_access_event_and_same_byte_is_retained': True,
            'alias_contract_is_checked_before_function_entry': True,
            'persistent_owner_bytearray_kept_and_checked_by_object_identity': True,
            'saved_attempt_and_case_order_and_all_compressed_full_roots_replayed': True,
            'unverified_PASS_removed_before_secondary_IO_in_failure_handler': True,
            'final_source_driver_review_and_artifact_directory_reread': True},
        'review_execution': {'driver_imports': 0, 'driver_runs': 0, 'oracle_function_calls': 0,
            'interpreter_imports': 0, 'HIA_source_entries': 0, 'compiler_or_linker_calls': 0,
            'native_subject_or_provider_entries': 0, 'library_loads': 0, 'guest_runs': 0,
            'source_or_frozen_artifact_mutations': 0, 'refs_updated': 0},
        'qualification_boundary': {
            'existing_prepare_receipt_only_has_fixture_oracle_work': True,
            'no_completed_source_model_campaign_observed_in_this_review': True,
            'synthesized_numeric_roots_do_not_establish_owner_or_image_authority': True,
            'seed_return_zero_does_not_initialize_books_or_publish_hardware': True,
            'runtime_activation': False, 'full_linux_acceptance': 'HOLD'},
        'nonblocking_documentation_note': 'The module docstring mentions --prepare-only, while the actual CLI is --mode prepare. This does not affect the reviewed source, defaults, receipts, or execution boundary.',
        'blocking_findings': []}
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(raw)
    assert OUT.read_bytes() == raw
    print(json.dumps({'path': str(OUT), **ident(raw)}, sort_keys=True))


if __name__ == '__main__':
    main()
