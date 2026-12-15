python3 -I -S -B - <<'PYCODE'
import hashlib,json,os
from pathlib import Path
roots=[Path('build')/name for name in (
    'default-task-workspace-mapping-prepared','default-task-workspace-mapping-host',
    'default-task-workspace-mapping-behavior-commands','default-task-workspace-mapping-behavior-ci')]
output=Path('build/default-task-workspace-mapping-behavior-preserved')
output.mkdir(parents=True,exist_ok=True)
files={}
for root in roots:
    if not root.is_dir():continue
    for path in sorted(root.rglob('*')):
        if not path.is_file():continue
        digest=hashlib.sha256();size=0
        with path.open('rb') as stream:
            while True:
                part=stream.read(1024*1024)
                if not part:break
                digest.update(part);size+=len(part)
        files[str(path)]=dict(bytes=size,sha256=digest.hexdigest())
reports={}
for label,directory in (('prepared','default-task-workspace-mapping-prepared'),
                        ('host','default-task-workspace-mapping-host')):
    path=Path('build')/directory/'report.json'
    if path.is_file():
        value=json.loads(path.read_bytes())
        reports[label]=dict(status=value.get('status'),
            attempted_subject_calls=value.get('attempted_subject_calls'),
            completed_subject_calls=value.get('actual_subject_calls'),
            count_status=value.get('count_status'),
            error=value.get('error'))
value=dict(schema='heptakernel.default-task-workspace-mapping-behavior-preserved.v1',
    status='PRESERVED',github_sha=os.environ.get('GITHUB_SHA'),existing_files=files,
    supplied_reports=reports,absent_fields_are_unknown=True,
    no_counts_inferred_from_serial_or_partial_artifact_presence=True,
    same_HEAD_behavior_success_receipt_present=Path('build/default-task-workspace-mapping-behavior-ci/report.json').is_file())
(output/'manifest.json').write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PRESERVED',files=len(files),bytes=sum(r['bytes'] for r in files.values()),
    actual_counts_from_saved_reports_only=reports),sort_keys=True))
PYCODE
