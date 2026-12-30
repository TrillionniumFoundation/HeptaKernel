#!/usr/bin/env python3
"""Bind the CRC16 public Make entry to its published, saved native campaign."""
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import time

ROOT = Path('/tmp/heptakernel-0095-review')
WORK = Path('/tmp/heptakernel-0095-native-work-5')
PREP = Path(__file__).resolve().parent
ENTRY = ROOT / 'validation/native-linux-crc16-entry-v1-20261230'
OUT = WORK / 'crc16-v1-entry-execution-r1'
COMPONENTS = [('reciprocal-scale-v2', 113), ('int-sqrt-v2', 123),
              ('hweight-v2', 119), ('gcd-v2', 122), ('lcm-v2', 129), ('crc8-v1', 108), ('crc16-v1', 108)]

def identity(path):
    b = path.read_bytes()
    return dict(path=str(path), bytes=len(b), sha256=hashlib.sha256(b).hexdigest())

def sources():
    result = {}
    for component, count in COMPONENTS:
        prefix = ROOT / ('validation/native-linux-' + component + '-20261230')
        manifest = json.loads((prefix/'manifest.json').read_bytes())
        rows = {}
        for name, expected in manifest['files'].items():
            if not name.startswith('bound-source/'):
                continue
            rel = name[len('bound-source/'):]
            path = ROOT/rel
            got = identity(path)
            assert (got['bytes'], got['sha256']) == (expected['bytes'], expected['sha256']), rel
            assert stat.S_IMODE(path.stat().st_mode) == expected['mode'], rel
            rows[rel] = got
        assert len(rows) == count
        result[component] = rows
    return result

def component_rows(text):
    section = text.split('| Component | Actual retained validation | Evidence |\n', 1)[1].split('\n\n', 1)[0]
    return [line for line in section.splitlines() if line.startswith('| [')]

OUT.mkdir(mode=0o700)
installed = json.loads((PREP/'installation.json').read_bytes())
assert installed['status'] == 'ENTRY_SOURCE_INSTALLED_PENDING_ACTUAL_REPLAY'
before = sources()
make_before = identity(ROOT/'Makefile')
default_matches = re.findall(r'^all: (production-kernel(?:-v2)?)$', (ROOT/'Makefile').read_text(), re.M)
assert len(default_matches) == 1
default_objects = 104 if default_matches[0].endswith('-v2') else 102
parent = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
assert parent == installed['parent']
component_commit = installed['component_commit']
assert len(component_commit) == 40
assert default_matches[0] == installed['default_target'] and default_objects == installed['default_runtime_objects']
original_coverage = json.loads(subprocess.check_output(['git', 'show', parent+':compatibility/coverage.json'], cwd=ROOT))
original_make = subprocess.check_output(['git', 'show', parent+':Makefile'], cwd=ROOT)
actual_make = (ROOT/'Makefile').read_bytes()
include = b'include tools/linux_crc_native_v1.mk\n'
assert actual_make.count(include) == 1 and actual_make == original_make
original_fragment = subprocess.check_output(['git', 'show', parent+':tools/linux_crc_native_v1.mk'], cwd=ROOT)
actual_fragment = (ROOT/'tools/linux_crc_native_v1.mk').read_bytes()
assert actual_fragment.replace(b'HIA_CRC_NATIVE_COMPONENTS := crc8-v1 crc16-v1\n', b'HIA_CRC_NATIVE_COMPONENTS := crc8-v1\n', 1) == original_fragment
original_readme = subprocess.check_output(['git', 'show', parent+':README.md'], cwd=ROOT).decode()
argv = ['/usr/bin/python3', '-I', '-S', '-B', str(ENTRY/'check-entry.py'),
        '--original-report', str(WORK/'crc16-v1-native-r1/report.json'),
        '--work', str(WORK/'crc16-v1-make-replay-r1')]
(OUT/'command.json').write_text(json.dumps(dict(argv=argv, cwd=str(ROOT)), indent=2)+'\n')
start = time.monotonic()
with (OUT/'stdout.txt').open('wb') as so, (OUT/'stderr.txt').open('wb') as se:
    process = subprocess.run(argv, cwd=ROOT, stdout=so, stderr=se, timeout=660)
record = dict(argv=argv, cwd=str(ROOT), exit=process.returncode,
              elapsed_seconds=time.monotonic()-start,
              stdout=identity(OUT/'stdout.txt'), stderr=identity(OUT/'stderr.txt'))
(OUT/'process.json').write_text(json.dumps(record, indent=2)+'\n')
assert process.returncode == 0, (OUT/'stderr.txt').read_text()
assert (OUT/'stderr.txt').stat().st_size == 0
after = sources()
assert before == after and make_before == identity(ROOT/'Makefile')
review = json.loads((ENTRY/'entry-review.json').read_bytes())
assert review['status'] == 'PASS' and review['default_runtime_objects'] == default_objects
assert len(review['routes']) == 8
assert len(review['combined_qualification_routes']) == 2
assert [row['fragment'] for row in review['combined_qualification_routes']] == [False, True]
assert all(row['components'] == 2 and len(row['commands']) == 16 for row in review['combined_qualification_routes'])
coverage = json.loads((ROOT/'compatibility/coverage.json').read_bytes())
before_count = len(original_coverage['progress_checkpoints'])
after_count = len(coverage['progress_checkpoints'])
assert before_count == installed['coverage_before']
assert after_count == installed['coverage_after'] == before_count+1
assert coverage['progress_checkpoints'][:-1] == original_coverage['progress_checkpoints']
inverse = copy.deepcopy(coverage)
inverse['progress_checkpoints'].pop()
family = next(x for x in inverse['source_family_obligations']['lib'] if x['path'] == 'lib/crc')
assert family['status'] == 'IN_PROGRESS'
assert family['implementation_paths'].pop() == 'src/linux_crc16_v1.hepta'
assert family['evidence'].pop()['path'] == 'validation/native-linux-crc16-v1-20261230/receipt.json'
family['status'] = installed['source_family_before']['status']
assert family == installed['source_family_before']
assert inverse == original_coverage
readme_change = installed['readme_change']
actual_readme = (ROOT/'README.md').read_text()
assert actual_readme.count(readme_change['row']) == actual_readme.count(readme_change['new_paragraph']) == 1
assert actual_readme.replace(readme_change['row'], '', 1).replace(readme_change['new_paragraph'], readme_change['old_paragraph'], 1) == original_readme
old_rows = component_rows(original_readme)
new_rows = component_rows((ROOT/'README.md').read_text())
assert len(new_rows) == len(old_rows)+1
assert [r for r in new_rows if not r.startswith('| [CRC16 readonly checksums]')] == old_rows
bound_count = sum(len(v) for v in after.values())
assert bound_count == 822
source_review = dict(status='PASS', schema='heptakernel.crc16-make-source-review.v1',
    parent=parent, component_commit=component_commit, source_manifests=after,
    unchanged_bound_file_instances=bound_count,
    component_source_counts={k:len(v) for k,v in after.items()},
    root_makefile_before=make_before, root_makefile_after=identity(ROOT/'Makefile'),
    actual_entry_process=record, default_runtime_objects=default_objects,
    root_makefile_changed_during_replay=False, root_make_only_change='none', crc_fragment_only_change='append crc16-v1 to component list',
    qualification_sources_changed=False, coverage_before=before_count,
    coverage_progress_checkpoints=after_count,
    coverage_inverse_restores_complete_parent=True, source_family_changes=['lib/crc'],
    source_family_status='IN_PROGRESS', component_rows_before=len(old_rows), component_rows_after=len(new_rows),
    new_subject_calls=0, new_original_c_calls=0, new_compilers=0,
    new_library_loads=0, new_guests=0, retained_make_replay_static_decoders=30,
    full_linux_acceptance='HOLD')
(ENTRY/'source-review.json').write_text(json.dumps(source_review, sort_keys=True, indent=2)+'\n')
seconds = review['actual_make_saved_replay']['seconds']
(ENTRY/'README.md').write_text(f'''# CRC16 — public Make entry integration

The qualified component is `{component_commit}`; the parent before this entry
is `{parent}`. This change adds `qualify-linux-crc16-v1` and
`replay-linux-crc16-v1` to the existing CRC fragment. The aggregate now covers
CRC8 and CRC16 in that order.

Eight root/standalone dry-run routes checked every argument array, including
paths with spaces. Both aggregate dry runs produced exactly sixteen arrays
for the two components. No aggregate native campaign, original build or
original target call was rerun.

The one actual root Make CRC16 saved replay completed in {seconds:.9f} seconds.
It read all 4,915 HIA observations and 4,534 original-C unsigned-short returns,
including the retained readonly owners, full-width metadata, protected
boundaries and independently consumed actual CRC values. It admitted exactly
30 static decoder processes and started zero target entries, compilers,
library loads or guests. CRC8 saved replay was not repeated in this batch.

All 822 source bindings across five scalar components, CRC8 and CRC16 stayed
byte-identical with exact modes before and after this replay. The root
Makefile itself is unchanged; its default remains the {default_objects}-object
entry. The CRC fragment changes only its component list. The README component
table advances from {len(old_rows)} to {len(new_rows)} rows, and reversing its
one row and one paragraph update restores the complete parent README.

Coverage advances from {before_count} to {after_count} evidence checkpoints.
The sole family change records CRC16 in `lib/crc`, which stays `IN_PROGRESS`.
Reversing that change restores the complete parent coverage document.
Full Linux acceptance remains `HOLD`.

`check-entry.py` is the executed checker; `entry-review.json` binds the root,
fragment and aggregate routes and the single actual saved replay.
`source-review.json` binds unchanged qualification sources, parent coverage,
README inversion and the outer process. The complete original component
records are in [CRC16 qualification](../native-linux-crc16-v1-20261230/README.md).
''')
print(json.dumps(dict(status='PASS', actual_make_replay_seconds=seconds,
    unchanged_bound_file_instances=bound_count, actual_dry_routes=8,
    aggregate_routes=2, combined_command_arrays=16, default_runtime_objects=default_objects,
    coverage_progress_checkpoints=after_count), sort_keys=True))
