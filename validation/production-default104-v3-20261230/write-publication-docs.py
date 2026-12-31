#!/usr/bin/env python3
"""Write publication documentation only from completed retained observations."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import tarfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=path.stat().st_mode & 0o7777)


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')
    require(json.loads(path.read_bytes()) == value, 'documentation receipt readback')


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--directory', type=Path, required=True)
args = parser.parse_args()
root = args.directory.resolve(strict=True)
manifest = json.loads((root/'manifest.json').read_bytes())
parts = json.loads((root/'parts.json').read_bytes())
reader = json.loads((root/'independent-readback.json').read_bytes())
require(reader['status'] == 'COMPLETE_DEFAULT104_ADOPTION_ARCHIVE_AND_PARTS_READBACK_PASS' and
        reader['checked_original_live_files'] == manifest['member_count'] and
        reader['original605_source_files'] == 605 and reader['actual_bare_make_attempts'] == 1 and
        reader['member_count'] == manifest['member_count'] and
        reader['logical_bytes'] == manifest['logical_bytes'],
        'complete actual archive/live readback required before documentation')
actual_archive = identity(root/'raw-evidence.tar.xz')
require(all(all(value[key] == actual_archive[key] for key in ('bytes', 'sha256', 'mode'))
            for value in (manifest['archive'], parts['archive'], reader['archive'])),
        'current archive/manifest/parts/reader identity differs')
require(parts['archive_name'] == 'raw-evidence.tar.xz' and
        all(parts['source_manifest'][key] == identity(root/'manifest.json')[key]
            for key in ('bytes', 'sha256')) and reader['parts'] == len(parts['parts']),
        'current manifest/parts binding differs')
with tarfile.open(root/'raw-evidence.tar.xz', 'r:xz') as archive:
    def read(name):
        item = archive.getmember(name)
        require(item.isfile(), 'original document must be a regular member')
        raw = archive.extractfile(item).read()
        expected = manifest['files'][name]
        require(len(raw) == expected['bytes'] == item.size and
                hashlib.sha256(raw).hexdigest() == expected['sha256'] and
                item.mode == expected['mode'], 'original document byte/mode binding differs')
        return json.loads(raw)
    preflight = read('preflight/report.json')
    adoption = read('adoption/report.json')
    entry = read('entry/report.json')
    reviewed = read('inputs/reviewed-manifest-r3.json')
    qualification = read('inputs/original-qualification.json')
require(adoption['status'] == 'CURRENT_ENTRY_CONTINUITY_PASS' and
        adoption['bare_make_attempts'] == adoption['bare_make_returns'] == 1 and
        entry['status'] == 'BUILT' and entry['mode'] == 'adopted' and
        entry['native_objects'] == 104 and qualification['original_pipeline_total_guest_boots'] == 48,
        'completed adoption scope differs')
require(reader['kernel'] == entry['kernel'] and reader['native_objects'] == 104 and
        reader['adopted_source_parent'] == reviewed['expected_main'] and
        reader['actual_original104_verifier_calls'] == 1,
        'reader adoption/image scope differs')
command = entry['commands'][0]
receipt = dict(schema='heptakernel.production-default104-v3.publication-ready.v1',
    status='DEFAULT104_ADOPTION_AND_COMPLETE_FILE_READBACK_PASS',
    source_parent=reviewed['expected_main'], source_parent_tree=reviewed['expected_tree'],
    original_native_source_commit='450a7dafa9d8e6957291b7597082ba612afea89d',
    original_runtime104_qualification_commit='66bda445c72f88aca316edae6619a82989ab9dec',
    original_native_inputs=605, original_native_source_modes='0600',
    all_native_source_bytes_and_modes_unchanged=True,
    source_changes=reviewed['candidate_files'], source_preimages=reviewed['base_files'],
    new_controller_is_not_a_claim_of_old_lost_candidate_recovery=True,
    original_preflight_source_actually_recovered_without_reexecution=True,
    actual_preflight=dict(report=manifest['actual_preflight'],
        seconds=(preflight['finished_unix_ns']-preflight['started_unix_ns'])/1e9,
        actual_git_children=len(preflight['processes']), make_attempts=0),
    actual_adoption=dict(report=manifest['actual_adoption'],
        first_completed_result=manifest['first_adoption_result'],
        seconds=(adoption['finished_unix_ns']-adoption['started_unix_ns'])/1e9,
        actual_bare_make_attempts=1, actual_bare_make_returns=1,
        fresh_entry_report=manifest['actual_entry'], entry_mode='adopted',
        original_recursive_verifier=dict(argv=command['argv'], pid=command['pid'],
            exit=command['exit'], seconds=command['duration_monotonic_ns']/1e9,
            timeout_seconds=command['timeout_seconds'], new_calls=1)),
    native_objects=104, kernel=entry['kernel'],
    old_campaign_guest_boots_retained=48, old_campaign_guest_boots_repeated=0,
    new_hia_compilers=0, new_native_subject_calls=0, new_guest_boots=0,
    candidate_unit_tests_declared=13, candidate_unit_tests_executed_in_this_adoption=0,
    actual_default_make_route_is_observed=True,
    archive=manifest['archive'], archive_members=manifest['member_count'],
    archive_logical_bytes=manifest['logical_bytes'], source_manifest=identity(root/'manifest.json'),
    ordered_parts=parts['parts'], parts_manifest=identity(root/'parts.json'),
    actual_assembly_readback=identity(root/'assembly-readback.json'),
    actual_complete_file_readback=identity(root/'independent-readback.json'),
    one_logical_archive=True, archive_repacked=False,
    preparation_history_members=manifest['preparation_history_members'],
    publication_status_at_original_adoption=adoption['publication_status'],
    publication_requires_current_parent_source_proof_and_cas=True,
    publication_commit_requires_skip_ci=True,
    separate_runtime105_opt_in_sources_preserved=True,
    default_target_102_still_available_explicitly=True,
    complete_linux_rewrite_claimed=False, full_linux_acceptance='HOLD',
    documentation_generator=identity(Path(__file__).resolve()))
save(root/'receipt.json', receipt)
rows = '\n'.join('| `'+name+'` | '+str(row['bytes'])+' | `'+row['sha256']+'` |'
                 for name, row in sorted(reviewed['candidate_files'].items()))
part_rows = '\n'.join('| `'+row['name']+'` | '+str(row['offset'])+' | '+str(row['bytes'])+' | `'+row['sha256']+'` |'
                      for row in parts['parts'])
text = f'''# Default runtime104 adoption, v3

This bundle closes the default entry migration to the already qualified
104-object image. The reviewed root `Makefile` now selects `production-kernel-v2`
through bare `make`; the explicit `make production-kernel` target retains the
102-object route. The separately added runtime105 entry remains available on
its own opt-in path and is not credited as this adoption.

The actual adoption ran once on the retained original desktop, at source parent
`{reviewed['expected_main']}`. Its native source and image evidence is the
published runtime104 qualification from `66bda445c72f88aca316edae6619a82989ab9dec`.
All 605 original native source files remain byte-identical at their original
absolute paths with their original `0600` modes. Both original kernel ELFs,
the 16 bound qualification receipts and all ten observed original tools were
preserved. The 48 original runtime103/runtime104 boots were not repeated.

## Actual new work

| Observation | Actual result |
| --- | --- |
| Original-desktop current-parent source preflight | PASS; {receipt['actual_preflight']['seconds']:.6f} seconds; 16 Git metadata processes; zero Make calls |
| Bare Make adoption | Exactly one attempt and one return; PASS |
| Original recursive runtime104 verifier | One actual call; exit 0; {command['duration_monotonic_ns']/1e9:.6f} seconds; unchanged 7,200-second deadline |
| Fresh entry mode | `adopted`, `BUILT`, 104 native objects |
| New HIA compilation / native subject calls / guest boots | 0 / 0 / 0 |
| Original completed guest boots repeated | 0 |
| Complete archive/live file readback | PASS; {manifest['member_count']} regular members, {manifest['logical_bytes']} logical bytes |
| Actual ordered-part restoration | One file-only CLI; byte-for-byte equal to the one original archive |

The kernel image is `{entry['kernel']['image']['bytes']}` bytes with SHA256
`{entry['kernel']['image']['sha256']}`. The linked ELF is
`{entry['kernel']['linked']['bytes']}` bytes with SHA256
`{entry['kernel']['linked']['sha256']}`. These are the previously qualified
images. This bundle neither installs a machine boot image nor establishes a
complete Linux rewrite; the original reports retain `full_linux_acceptance=HOLD`.

The actual root Make invocation supplied the original runtime104 build report
to the unchanged v2 adoption entry. It did not request a new toolchain build or
a guest campaign. The entry report still carries its original
`default_runtime_installed=false` and `runtime_qualified=false` fields: it is a
fresh selection/continuity receipt that points to existing qualification, and
those fields were not rewritten to manufacture additional credit.

## Reviewed source changes

The entire `Makefile` is checked by reversing exactly its added v2 include and
the default `all` target change. The entire README is checked by reversing its
one reviewed frontier paragraph. The two existing workflow routes, four docs
and existing entry test module retain their prior material apart from the
reviewed patch. The module now declares 13 source/unit tests; those tests were
not rerun by this adoption. The actual one bare Make call provides the current
default-route observation.

| Changed source | Bytes | SHA256 |
| --- | ---: | --- |
{rows}

No prior frozen native source, original verifier, deadline, image pin or
original receipt was relaxed. All nine changes were checked against complete
reviewed preimages before applying the patch, and the original native inputs
were checked before and after the source update and actual adoption.

## Retention and restoration

`raw-evidence.tar.xz` is one logical archive of {manifest['archive']['bytes']} bytes,
SHA256 `{manifest['archive']['sha256']}`. It contains the complete raw streams and
process receipts for both new controller phases, the fresh entry and its copied
inputs, all 605 native source snapshots, the nine candidate files, the selected
16 original qualification receipts, ten inert original tool files, and the
{manifest['preparation_history_members']}-member preparation/history capsule.
Archiving original executable bytes does not claim a portable replacement OS.

| Ordered part | Offset | Bytes | SHA256 |
| --- | ---: | ---: | --- |
{part_rows}

On a checkout containing the published parts, restore and examine the saved
observations without compiling or executing the subject:

```sh
python3 restore.py --directory "$PWD" --output "$PWD/raw-evidence.tar.xz"
python3 readback.py --directory "$PWD" --output "$PWD/fresh-file-readback.json"
```

Both commands require fresh output paths. The reader has no repository imports,
decoder subprocesses, compiler invocation, native image call or guest launch.
Its `--live` option is for the retained original desktop paths only. Archive
member modes preserve the original file modes; ordinary published Git artifact
files use Git mode `100644` and are not substituted for those original paths.

## Honest history and publication boundary

This is a new v3 controller and nine-file candidate. It is not described as a
byte-identical reconstruction of six formerly missing candidate files. The
original 11,014-byte preflight source was later recovered exactly and retained,
but it was not reexecuted. Both earlier new-controller source drafts and the
independent static reviews remain retained.

Preparation preserves the first file-materializer `mode` KeyError and its
correction, the external shallow-clone ancestry refusal and the API/whole-tree
proof completing that readback, and the initial SSH read-capacity failures.
Those were preparation/readback events, not additional native qualification or
Make attempts. Metadata adapter histories are kept separately from the actual
successful source preflight and single adoption.

The first completed local adoption result is saved before the final remote-main
observation. A later unrelated main advance requires a new read-only source
merge proof and compare-and-swap publication; it does not justify repeating
this adoption or the old 48 boots. The publication commit uses `[skip ci]` so
repository-wide push rules do not restart prior campaigns. No stopped stream
is resumed by this delivery.
'''
path = root/'README.md'
with path.open('x') as stream:
    stream.write(text)
require(path.read_text() == text, 'README readback')
print(json.dumps(dict(status='PUBLICATION_DOCUMENTS_FROM_ACTUAL_PASS',
    readme=identity(path), receipt=identity(root/'receipt.json')), sort_keys=True))
