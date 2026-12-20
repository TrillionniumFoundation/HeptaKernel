"""Retain a historical native-build/continuation checkpoint without changing qualification flags."""
from pathlib import Path
import gzip
import hashlib
import json
import shutil

base = Path(__file__).resolve().parent
root = Path('/tmp/heptakernel-8a1b-runtime102')
prior = Path('/workspace/scratch/8a1b0a69d7ca/runtime102-runner-r1')
cont1 = Path('/workspace/scratch/8a1b0a69d7ca/runtime102-runner-cont1')
observations = Path('/tmp/heptakernel-8a1b-runtime102-cont1-observations')
target = root / 'validation/native-disk-init-timer-activate-remote-20261220/native-r1-and-continuation-cont3'
target.mkdir(parents=True, exist_ok=False)
sha = lambda data: hashlib.sha256(data).hexdigest()


def copy(directory, names, destination):
    output = target / destination
    output.mkdir(parents=True, exist_ok=True)
    for name in names:
        source = directory / name
        assert source.is_file() and not source.is_symlink()
        shutil.copyfile(source, output / name)


copy(prior, ['native102-build.result.json', 'native102-build.stdout', 'native102-build.stderr',
    'failure.json', 'r1-preservation-identities.json'], 'r1')
copy(observations, ['r1_terminal.json', 'r1-process.stdout', 'r1-process.stderr'], 'r1')
copy(prior, ['probe_prefix_context.py', 'prefix-context-source-derived.json',
    'prefix-source-custody-observation.json'], 'source-context')
copy(base, ['source-context-proof.json', 'probe_prefix_context.py', 'prefix-context-source-derived.json', 'typed-context-preflight.json', 'typed-context-remote-probe.py', 'typed-context-launch.json'], 'source-context-typed')
copy(prior, ['fixture-tool-observation.json', 'mke2fs-configuration-observation.json'], 'fixture-environment')
copy(cont1, ['runtime102_continue.py', 'prepare.py', 'preflight.txt', 'source-manifest.json.gz',
    'launch-receipt.json', 'launch-ack.json', 'manifest-summary.json', 'driver-preservation.json'], 'cont1-unknown-fenced')
copy(observations, ['cont1_exact_reconciliation.json', 'cont1_service.json', 'cont1_first_status.json',
    'cont1_retirement.json', 'cont1_root_observation.json', 'first-launch-and-status.json'], 'cont1-unknown-fenced')
copy(base, ['runtime102_continue.py', 'prepare.py', 'preflight.txt', 'source-manifest.json.gz',
    'launch-receipt.json', 'launch-ack.json', 'manifest-summary.json', 'driver-preservation.json'], 'cont3')
for source, destination in [(cont1, 'cont1-unknown-fenced'), (base, 'cont3')]:
    raw = (source / 'launch-payload.json').read_bytes()
    (target / destination / 'launch-payload.json.gz').write_bytes(gzip.compress(raw, mtime=0))
failed_cont2 = Path('/tmp/heptakernel-8a1b-runtime102-runner-cont2')
copy(failed_cont2, ['runtime102_continue.py', 'prepare.py', 'preflight.txt', 'source-manifest.json.gz',
    'launch-receipt.json', 'launch-ack.json', 'manifest-summary.json', 'driver-preservation.json'], 'cont2-failed')
copy(failed_cont2 / 'observed', ['terminal-status.json', 'failure.json', 'failure-identity.json',
    'process.stdout', 'process.stderr', 'remote-original-AST-serialization.json'], 'cont2-failed/observed')
(target / 'cont2-failed/launch-payload.json.gz').write_bytes(gzip.compress((failed_cont2 / 'launch-payload.json').read_bytes(), mtime=0))
copy(base, ['checkpoint.py'], '.')
copy(base / 'observed', ['native102-saved-verify.result.json', 'native102-saved-verify.stdout',
    'native102-saved-verify.stderr', 'inherited101-context-source-preflight.stdout',
    'inherited101-context-source-preflight.result.json', 'fixture-custody-before.json',
    'active-command.json'], 'cont3-observed')
build = json.loads((target / 'r1/native102-build.result.json').read_bytes())
verify = json.loads((target / 'cont3-observed/native102-saved-verify.result.json').read_bytes())
assert build['exit_code'] == verify['exit_code'] == 0
assert build['elapsed_seconds'] == 205.86081168893725
active = json.loads((target / 'cont3-observed/active-command.json').read_bytes())
assert active['name'] == 'image102-build'
assert active['declared_total_budget_seconds'] == 14400
native = json.loads((target / 'r1/r1-preservation-identities.json').read_bytes())['native']
unknown = json.loads((target / 'cont1-unknown-fenced/cont1_retirement.json').read_bytes())
assert unknown['future_original_launch_fenced'] is unknown['retirement_publication_confirmed'] is True
assert unknown['historical_execution_outcome'] == 'unknown'
report = dict(schema='heptakernel.runtime102-native-and-continuation-checkpoint.v1',
    status='PASS_NATIVE_BUILD_AND_SAVED_REPLAY_IMAGE_PIPELINE_PENDING',
    source_commit='70ae388d2d870a337271f7674f3a8cfdb7d3166d',
    source_tree='97f0d673c895de049759b8b3e8ca6e21b710f19a', source_files=762,
    native102_sources=504, inherited_native101_sources=496, isolated_native101_sources=483,
    imported_native101_sources_before_legacy_path_constant_freeze=492,
    original_fresh_native_job_id='1a292828acb-774e-bcd0', original_driver_terminal_status='FAIL',
    original_fresh_native_build=dict(exit_code=0, elapsed_seconds=build['elapsed_seconds'],
        report_path=native['path'], report_bytes=native['size'], report_sha256=native['sha256']),
    native_objects=102, retained_objects=101, added_objects=1,
    original_fresh_native_build_repeated=False,
    original_failure_cause='Runner compared inherited native101 source context to separately isolated native101 group.',
    corrected_expectation_independently_source_derived=True, original_report_source_inputs_changed=False,
    original_source_manifest_files_changed=False,
    independently_saved_native_gate=dict(exit_code=0, elapsed_seconds=verify['elapsed_seconds']),
    first_continuation_job_id='1a292970a8b-774e-bde9', first_continuation_history='unknown',
    first_continuation_future_launch_fenced=True, first_continuation_zero_execution_claimed=False,
    second_continuation_job_id='1a2929ae56e-774e-be1b', second_continuation_status='FAIL',
    second_continuation_failure='Python 3.12/3.14 ast.dump display defaults differ; original AST and source bytes agree.',
    second_continuation_native_image_guest_stages_entered=False,
    typed_AST_complete_field_cross_interpreter_comparison='PASS',
    typed_AST_sha256='0f834f8a6d8febd6d6a56cadbf74b633b5f806adce8ada06f8be1b2b7d3caed9',
    current_continuation_job_id='1a292a27716-774e-be78', current_continuation_status='image102-build started; outcome pending',
    continuation_new_complete_native_builds=0, original_native_report_reused=True,
    producer_profiles_revalidated=14, original_twelve_plus_compact_plus_released_timercall=True,
    fixture_environment=dict(explicit_absolute_tool_paths=True, binary_and_version_checks=True,
        unchanged_original_mke2fs_config_frozen=True),
    original_total_pipeline_budget_seconds=14400, original_launch_unix_ms=1797754358475,
    budget_includes_original_run_preparation_and_interruption=True,
    original_native_image_guest_gate_body_preserved=True,
    image_four_stack_qualification='PENDING', normal_guest_campaign_qualified=False,
    runtime_qualified=False, full_runtime_matrix_qualified=False, full_linux_acceptance='HOLD',
    original_raw_native_report_and_objects_location='Retained unchanged in original remote r1 directory; not included in this source/receipt checkpoint.',
    historical_total_executions_not_inferred_from_unknown_launch=True)
(target / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
readme = '''# Runtime102 native build and explicit same-run continuation

This is a historical checkpoint, not a complete runtime qualification.

The fixed published source is `70ae388d2d870a337271f7674f3a8cfdb7d3166d`
(tree `97f0d673c895de049759b8b3e8ca6e21b710f19a`). The actual fresh native
build completed in 205.86081168893725 seconds with 102 objects and 504 source
inputs. The original driver then failed its own inherited-prefix source-count
assertion before starting the saved-native or image gates. Its complete logs,
original failure, terminal status, native stage receipt and report identity are
retained. The approximately 31 MB raw native report and original objects remain
unchanged in the original remote `r1` directory.

The separately imported runtime101 entry has 483 sources. Importing that prefix
through the runtime102 CLI gives 492 sources; the original unchanged VFS read
build freezer additionally retains four existing Path constants, producing the
actual 496-source prefix. The source-context directory preserves all 9 Python
and 4 non-Python additions, the original freezer AST/hash, a source-only probe,
and the independent source-derived expectation compared with the actual report.
The report was not used to derive this expectation. The complete runtime102
source set remains exactly 504 and the original native saved verifier is kept.

The first continuation had an ambiguous launch. An exact stable-key retry
reused the original identity without relaunching it. The supported retirement
operation then fenced future original execution, while explicitly retaining
unknown historical execution. An independent observation found no original
continuation business root or currently bound process. These observations are
not a claim that historical execution was zero.

The second continuation completed its source-only probe and then failed a
runner comparison of Python `ast.dump` display hashes. Local Python 3.12.16
includes empty fields while remote Python 3.14.4 omits some by default. The
immutable original loop bytes and same-interpreter complete literal AST
comparison passed. Its authoritative failed terminal, complete logs and raw
failure are retained; it entered no producer/native/image/guest stage. A
source-only cross-interpreter preflight then compared explicit node types,
every field, empty lists/None and scalar types, without removing any fields.
It confirmed complete equality of the typed AST and all 496 expected source
names. Both display hashes, versions and the stable structural hash are kept.

The clearly identified third continuation reuses only the original same-run
native report, with exact native/report/compiler/source bindings. It revalidates
all 14 producers and the unchanged restored timercall release. It explicitly
binds the three actual `/usr/sbin` ext2 tools, their binaries and versions, and
a read-only same-byte copy of the original 775-byte mke2fs configuration.
The original 14,400-second deadline is inherited, including the interruption
and preparation time. No new complete native build is performed.

At this checkpoint the original independent saved-native CLI has passed and
the full image stage has started. The original image/physical checks, all four
stack gates, saved-image gate, metadata/transport/timer prerequisites, 14-case
guest campaign and independent saved guest re-observation remain in the
driver. Their future completion is not claimed here. Runtime, complete matrix
and full Linux acceptance remain false/HOLD.

All three continuation launch requests are retained as gzip JSON, together with the
exact driver, preparation program, packed manifest and acknowledgements. The
generator verifies the original helper/embedded-program ASTs and reversibly
compares the complete native/image/guest gate body. The only gate-body changes
are the independently derived inherited source group and an additional pin of
the original native report identity.
'''
(target / 'README.md').write_text(readme)
members = {str(path.relative_to(target)): dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
    for path in sorted(target.rglob('*')) if path.is_file()}
(target / 'artifact-manifest.json').write_text(json.dumps(members, sort_keys=True, indent=2) + '\n')
print(json.dumps(dict(path=str(target), files=len(members) + 1,
    bytes=sum(row['bytes'] for row in members.values()), status=report['status']), sort_keys=True))
