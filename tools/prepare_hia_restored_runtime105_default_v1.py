#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare a local default from immutable, complete restored runtime105 evidence.

The original fresh entry remains unchanged. A real adopted entry binds the
current checkout. Bare-Make adoption remains a separate verified operation.
"""
from __future__ import annotations
import argparse
import difflib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Restored default preparation requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import prepare_hia_production_boot_v3_default as original_default
identity, checked, read = original_default.identity, original_default.checked, original_default.read
SCHEMA = 'heptakernel.restored-runtime105-default-preparation.v1'
EXECUTION_SCHEMA = 'heptakernel.disk-init-user-entry-restored-runtime-qualification.v1'
SUITES = ['runtime', 'anon', 'mprotect', 'usercopy']


def require(value, message):
    if not value:
        raise ValueError(message)


def validate_guest_metadata(execution, aggregate, selection, images,
                            execution_identity, receipt_fields, expected_cases):
    """Check result metadata; prepare() also uses the original byte readers."""
    require(len(expected_cases) == 24, 'The original complete schedule is required')
    require(set(receipt_fields) == {'restored_clock_admission', 'restoration_receipt',
                                  'execution_clock_domain', 'original_image_frozen_monotonic_ns'},
            'The complete clock and restoration binding is required')
    require(set(images) == {'linked', 'image'}, 'Both original ELF identities are required')
    for report, schema in ((execution, EXECUTION_SCHEMA),
                           (aggregate, EXECUTION_SCHEMA + '.aggregate')):
        require(report['schema'] == schema and report['status'] == 'PASS',
                'A completed restored qualification report is required')
        require(report['build_report'] == selection and report['runtime_image'] == images['image'],
                'Guest qualification selected another build or image')
        require(type(report['native_linked_object_count']) is int
                and report['native_linked_object_count'] == 105, 'Expected runtime105')
        for key in ('runtime_qualified', 'complete_production_matrix_qualified',
                    'all_captured_cases_semantically_replayed', 'original_functions_unchanged',
                    'new_provider_preflight_and_final_readback'):
            require(report[key] is True, 'Missing completed qualification field: ' + key)
        for key in ('original_main_functions_executed', 'original_validator_functions_replaced',
                    'original_module_globals_modified', 'default_runtime_installed'):
            require(report[key] is False, 'Unexpected execution or adoption field: ' + key)
        require(report['full_linux_acceptance'] == 'HOLD', 'Unexpected full-kernel qualification')
        counts = report['counts']
        require(type(counts['boots']) is int and counts['boots'] == 24
                and counts['complete_24_case_matrix'] is True, 'Incomplete guest matrix')
        require(counts['successful_configuration_observations'] == 16
                and counts['early_zero_header_refusals'] == 8, 'Wrong positive/refusal partition')
        require(counts['successful_user_entry_observations'] == 16
                and counts['early_user_entry_refusals'] == 8, 'Wrong user-entry partition')
        require({name: row['boots'] for name, row in counts['suites'].items()}
                == dict(runtime=12, anon=4, mprotect=4, usercopy=4), 'Wrong suite partition')
        require(counts['internal_user_entry_calls_directly_traced'] is False
                and counts['unexpected_return_guest_path_qualified'] is False,
                'Unexpected internal-call or return-path qualification')
        rows = report['results']
        keys = [(row['suite'], row['case']['name']) for row in rows]
        require(len(keys) == len(set(keys)) == 24 and set(keys) == set(expected_cases),
                'Missing, duplicate or foreign guest case')
        require(all(row['case'] == expected_cases[key] for row, key in zip(rows, keys, strict=True)),
                'Original case parameters changed')
        require(all(report[key] == value for key, value in receipt_fields.items()),
                'Clock or restoration admission changed')
    require(type(execution['new_guest_executions']) is int and execution['new_guest_executions'] == 24,
            'The saved execution did not run the complete matrix')
    require(execution['development_filtered'] is False and execution['selected_suites'] == SUITES,
            'Development-filtered execution is not eligible')
    require(type(aggregate['new_guest_executions']) is int and aggregate['new_guest_executions'] == 0,
            'Saved aggregation must not run new guests')
    require(type(aggregate['qualified_observed_guest_boots']) is int
            and aggregate['qualified_observed_guest_boots'] == 24, 'Wrong observed guest count')
    require(aggregate['execution_reports'] == [execution_identity], 'Aggregate binds another execution')
    require(execution['counts'] == aggregate['counts'] and execution['results'] == aggregate['results'],
            'Execution and aggregate observations differ')
    require(execution['tools'] == aggregate['tools'], 'Execution and aggregate tools differ')


def separate_output(output, protected):
    """Do not create review artifacts inside any admitted input tree."""
    output = Path(output).absolute()
    require(output == output.resolve(), 'The output path must be canonical')
    require(not os.path.lexists(output), 'The preparation output already exists')
    require(output.parent.is_dir(), 'The output parent must already exist')
    for path in protected:
        path = Path(path).resolve(strict=True)
        require(not output.is_relative_to(path) and not path.is_relative_to(output),
                'The preparation output overlaps an input tree: ' + str(path))
    return output


def reviewed_makefile(before):
    """Use the original inverse and its strict already-selected route check."""
    after, transformation = original_default.transform_makefile(before)
    repeated, selected = original_default.transform_makefile(after)
    require(repeated == after and selected['root_make_changes'] == 0
            and selected['already_selected_default'] is True,
            'The transformed Makefile is not a canonical selected runtime105 route')
    return after, transformation


def source_closures(selection, original_root, checkout):
    """Retain both each original source and its already-archived input copy."""
    current = checked(selection)
    forbidden = {'Makefile', 'README.md', 'docs/build.md'}
    closures = {}
    for count, stem in ((105, 'user-entry'), (104, 'memory-commit'),
                        (103, 'paging-config'), (102, 'anon-config')):
        require(current.is_relative_to(original_root), 'A baseline escaped the original entry')
        built = read(current)
        require(built['schema'] == 'heptakernel.disk-init-' + stem + '-runtime-build.v1'
                and built['status'] == 'BUILT' and built['native_linked_object_count'] == count,
                'The original runtime source chain changed')
        require(Path(built['output']) == current.parent, 'The build output path changed')
        sources = built['source_inputs']
        require(type(sources) is dict and bool(sources), 'Missing original build sources')
        copies, modes = {}, {}
        for name, row in sources.items():
            source = (checkout / name).resolve(strict=True)
            require(source.is_relative_to(checkout) and str(source.relative_to(checkout)) == name,
                    'Noncanonical original source path')
            require(name not in forbidden, 'A default-route file entered the original build closure')
            require(checked(row) == source, 'An original source identity changed')
            copied = current.parent / 'inputs' / name
            require(copied == copied.resolve(strict=True), 'An original input copy is aliased')
            actual = identity(copied)
            require((actual['bytes'], actual['sha256']) == (row['bytes'], row['sha256']),
                    'An original input copy differs from its source')
            source_mode = stat.S_IMODE(source.stat().st_mode)
            require(stat.S_IMODE(copied.stat().st_mode) == source_mode,
                    'An original input copy differs from its source mode')
            copies[name], modes[name] = actual, source_mode
        closures[str(count)] = dict(report=identity(current), source_inputs=sources,
                                   input_copies=copies, source_modes=modes)
        if count != 102:
            current = checked(built['baseline_report'])
    return closures


def check_saved_replay(report, runner):
    """Use the original totals function on the complete bound saved replay."""
    path = checked(report['semantic_replay'])
    require(path == Path(report['output']) / 'semantic-replay.json', 'Unexpected saved replay path')
    replay = read(path)
    require(replay['status'] == 'PASS', 'The saved semantic replay did not pass')
    for key in ('new_guest_executions', 'new_native_subject_calls', 'new_compiler_invocations'):
        require(type(replay[key]) is int and replay[key] == 0, 'Saved replay executed new subjects')
    observed = replay['results']
    require(len(observed) == len(report['results']) == 24, 'Incomplete saved semantic replay')
    fields = ('suite', 'case', 'case_report', 'configuration_observation',
              'paging_configuration_observation', 'memory_commit_observation', 'user_entry_observation')
    for recorded, entry in zip(observed, report['results'], strict=True):
        require(all(recorded[key] == entry[key] for key in fields),
                'Saved semantic replay binds another captured case')
        require(recorded['saved_semantic_observer_replayed'] is True
                and type(recorded['new_guest_executions']) is int
                and recorded['new_guest_executions'] == 0, 'Incomplete saved replay provenance')
        case = read(checked(entry['case_report']))
        require(case['status'] == 'PASS' and case['case'] == entry['case'],
                'The captured case report changed')
        require(runner.canonical_json(recorded['observations']) == runner.canonical_json(case['observations']),
                'Saved replay observations differ from the captured report')
    counts = runner.totals(observed, complete=True)
    require(replay['counts'] == report['counts'] == counts, 'Saved replay totals differ')
    return dict(report=identity(path), counts=counts, saved_observations_read_back=True,
                original_totals_function_used=True, new_semantic_observer_calls=0)


def check_aggregate(report, path, view, runner):
    require(Path(report['output']) == path.parent, 'The aggregate output path changed')
    require(report['provider_schema'] == runner.provider.SCHEMA, 'Unexpected aggregate provider')
    require(read(checked(report['provider_view'])) == view, 'The aggregate provider view changed')
    require((path.parent / 'source-runtime-report.json').read_bytes()
            == checked(view['source_report']).read_bytes(), 'The aggregate build copy changed')
    runner.check_snapshot(report)
    runner.verify_artifacts(report)
    for entry in report['results']:
        require(entry['qemu'] == report['tools']['qemu'], 'The aggregate case changed QEMU')
        require(entry['execution_clock_domain'] == report['execution_clock_domain'],
                'The aggregate case changed clock domains')
    return check_saved_replay(report, runner)


def replace_makefile(path, before, after, mode, receipt=None):
    if receipt is None:
        receipt = dict(make_replacement_attempted=False, local_makefile_changed=False,
                       make_replacement_readback_completed=False)
    for key in ('make_replacement_attempted', 'local_makefile_changed', 'make_replacement_readback_completed'):
        require(receipt[key] is False, 'Makefile replacement requires a fresh mutation receipt')
    require(stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink(), 'Makefile must be a regular file')
    require(path.read_bytes() == before, 'Makefile changed during preparation')
    if before == after:
        receipt['make_replacement_readback_completed'] = True
        return False
    fd, temporary = tempfile.mkstemp(prefix='.Makefile-restored105-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(after)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        require(path.read_bytes() == before, 'Makefile changed before replacement')
        receipt['make_replacement_attempted'] = True
        receipt['local_makefile_changed'] = None
        os.replace(temporary, path)
        # This must be recorded before any later readback can raise. A failed
        # replace call leaves an explicit unknown outcome, never a false no-op.
        receipt['local_makefile_changed'] = True
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)
    require(path.read_bytes() == after, 'Prepared Makefile readback differs')
    receipt['make_replacement_readback_completed'] = True
    return True


def prepare(entry_report, execution_path, aggregate_path, restoration_receipt, checkout, output):
    # These are the real readers in this checkout. No function or module global
    # is substituted, and no new clock admission or guest execution is issued.
    import ensure_hia_production_boot_v3 as production
    import disk_init_user_entry_runtime_provider_v1 as provider
    import disk_init_user_entry_restored_clock_v1 as clock
    import run_disk_init_user_entry_restored_runtime_v1 as runner

    checkout = Path(checkout).resolve(strict=True)
    require(checkout == ROOT == production.ROOT == provider.ROOT == clock.ROOT == runner.ROOT,
            'Preparation must run in the admitted source checkout')
    tools = dict(preparation=identity(__file__), original_default=identity(original_default.__file__),
                 production_entry=identity(production.__file__), provider=identity(provider.__file__),
                 clock=identity(clock.__file__), restored_runner=identity(runner.__file__))
    documentation = {name: identity(checkout / name) for name in ('README.md', 'docs/build.md')}
    workflow = identity(checkout / original_default.WORKFLOW)
    entry_report, execution_path, aggregate_path, restoration_receipt = (
        Path(path).resolve(strict=True) for path in
        (entry_report, execution_path, aggregate_path, restoration_receipt))
    initial_identities = {str(path): identity(path) for path in
                          (entry_report, execution_path, aggregate_path, restoration_receipt)}
    entry = production.check_report(entry_report)
    require(entry['mode'] == 'adopted' and entry['native_objects'] == 105,
            'A real current-source adopted runtime105 entry is required')
    selection, images = entry['composition_report'], entry['kernel']
    selected = checked(selection)
    original_root = selected.parent.parent
    original_entry_path = original_root / 'report.json'
    original_entry_identity = identity(original_entry_path)
    original_entry = read(original_entry_path)
    require(original_entry['schema'] == production.SCHEMA and original_entry['status'] == 'BUILT'
            and original_entry['mode'] == 'fresh' and original_entry['native_objects'] == 105,
            'The archived original entry must remain a fresh runtime105 build')
    require(original_entry['composition_report'] == selection and original_entry['kernel'] == images,
            'The adopted entry selected another original build or ELF pair')
    require(entry_report != original_entry_path, 'The original entry cannot be overwritten')
    makefile = checkout / 'Makefile'
    make_before = identity(makefile)
    require(entry['source_inputs']['Makefile'] == make_before, 'The adopted entry binds another Makefile')
    before, mode = makefile.read_bytes(), stat.S_IMODE(makefile.stat().st_mode)
    after, transformation = reviewed_makefile(before)
    restored = read(restoration_receipt)
    original_archive_root = Path(restored['original_root']).resolve(strict=True)
    require(original_root == original_archive_root / 'entry', 'The original entry escaped the restored archive')
    output = separate_output(output, (checkout, entry_report.parent, original_archive_root,
                                     execution_path.parent, aggregate_path.parent, restoration_receipt.parent))
    output.mkdir(mode=0o700)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), checkout=str(checkout),
                  current_entry=initial_identities[str(entry_report)], original_entry=original_entry_identity,
                  composition_report=selection, kernel=images, current_entry_mode='adopted',
                  execution=initial_identities[str(execution_path)], aggregate=initial_identities[str(aggregate_path)],
                  restoration_receipt=initial_identities[str(restoration_receipt)],
                  make_before=make_before, make_transformation=transformation,
                  root_make_changes=transformation['root_make_changes'], local_makefile_changed=False,
                  make_replacement_attempted=False, make_replacement_readback_completed=False,
                  main_default_changed=False, default_runtime_installed=False,
                  original_reports_rewritten=False, original_build_inputs_rewritten=False,
                  new_guest_executions=0, new_clock_admissions=0, new_hia_compiler_invocations=0,
                  new_native_subject_calls=0, full_linux_acceptance='HOLD')
    original_default.save(output / 'report.json', result)
    try:
        closures = source_closures(selection, original_root, checkout)
        custody = {str(path.relative_to(original_root)): identity(path)
                   for path in sorted(original_root.rglob('report.json')) if path.is_file()}
        original_view = provider.verify(selected)
        require(original_view['source_report'] == selection, 'The provider selected another build')
        require({key: original_view['executable'][key] for key in ('linked', 'image')} == images,
                'The provider selected another ELF pair')
        execution_header = read(execution_path)
        admission_path = checked(execution_header['restored_clock_admission'])
        admission = clock.verify_admission(admission_path, original_view, restoration_receipt, current_domain=False)
        view = clock.execution_view(original_view, admission, identity(admission_path))
        execution, execution_identity = runner.load_execution(execution_path, view)
        require(execution_identity == initial_identities[str(execution_path)], 'The execution changed while reading')
        aggregate = read(aggregate_path)
        expected = {(suite, case['name']): case for suite in runner.MODULES for case in runner.cases(suite)}
        fields = clock.receipt_fields(admission_path, admission)
        validate_guest_metadata(execution, aggregate, selection, images, execution_identity, fields, expected)
        execution_replay = check_saved_replay(execution, runner)
        aggregate_replay = check_aggregate(aggregate, aggregate_path, view, runner)
        (output / 'Makefile.before').write_bytes(before)
        (output / 'Makefile.after').write_bytes(after)
        patch = ''.join(difflib.unified_diff(before.decode().splitlines(True), after.decode().splitlines(True),
                                           fromfile='a/Makefile', tofile='b/Makefile'))
        (output / 'Makefile.patch').write_text(patch)
        result.update(status='PREPARED', source_closures=closures, original_reports=custody,
                      make_before_copy=identity(output / 'Makefile.before'),
                      make_after_copy=identity(output / 'Makefile.after'), make_patch=identity(output / 'Makefile.patch'),
                      unchanged_documentation_inputs=documentation, workflow=workflow, preparation_sources=tools,
                      restored_provider_view=execution['provider_view'], original_provider_view=admission['original_provider_view'],
                      execution_semantic_replay=execution_replay, aggregate_semantic_replay=aggregate_replay,
                      full_original_provider_verification_completed=True,
                      historical_clock_admission_reverified=True, current_clock_domain_required=False,
                      counts=aggregate['counts'], **{key: value for key, value in fields.items()
                                                    if key != 'restoration_receipt'})
        original_default.save(output / 'report.json', result)
        # Recheck all admitted material after writing only the review copies.
        # The final Make replacement is the sole mutation of the source tree.
        require(source_closures(selection, original_root, checkout) == closures, 'Original source custody changed')
        for row in custody.values():
            checked(row)
        require(identity(original_entry_path) == original_entry_identity, 'The original fresh entry changed')
        require(production.check_report(entry_report) == entry, 'The current adopted entry changed')
        require(clock.verify_admission(admission_path, original_view, restoration_receipt,
                                       current_domain=False) == admission, 'The historical clock admission changed')
        require(runner.load_execution(execution_path, view) == (execution, execution_identity),
                'The captured execution changed')
        require(check_aggregate(aggregate, aggregate_path, view, runner) == aggregate_replay,
                'The saved aggregate changed')
        require(check_saved_replay(execution, runner) == execution_replay, 'The saved execution replay changed')
        for row in (*initial_identities.values(), *images.values(), *documentation.values(), workflow, *tools.values()):
            checked(row)
        for key in ('make_before_copy', 'make_after_copy', 'make_patch'):
            checked(result[key])
        require(identity(makefile) == make_before and stat.S_IMODE(makefile.stat().st_mode) == mode,
                'The current Makefile changed before adoption preparation')
        replace_makefile(makefile, before, after, mode, result)
        result.update(status='READY_FOR_ADOPTION', make_after=identity(makefile))
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        original_default.save(output / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--entry-report', type=Path, required=True)
    parser.add_argument('--execution', type=Path, required=True)
    parser.add_argument('--aggregate', type=Path, required=True)
    parser.add_argument('--restoration-receipt', type=Path, required=True)
    parser.add_argument('--checkout', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.entry_report, args.execution, args.aggregate, args.restoration_receipt,
                     args.checkout, args.output)
    print(json.dumps({key: result[key] for key in ('schema', 'status', 'current_entry', 'composition_report',
          'execution', 'aggregate', 'make_before', 'make_after', 'make_transformation',
          'new_guest_executions', 'new_clock_admissions', 'default_runtime_installed')}, sort_keys=True))


if __name__ == '__main__':
    main()
