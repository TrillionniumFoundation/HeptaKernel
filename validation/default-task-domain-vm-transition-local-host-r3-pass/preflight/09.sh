python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess
from pathlib import Path
roots=[Path('build')/name for name in ('core-compiler','kernel-compiler','link-views-compiler',
    'link-subviews-compiler','link-disjoint-compiler','default-task-domain-vm-transition-native',
    'default-task-domain-vm-transition-commands','default-task-domain-vm-transition-preflight',
    'default-task-domain-vm-transition-source-state','default-task-domain-vm-transition-environment','default-task-domain-vm-transition-ci',
    'default-task-domain-vm-transition-prepared','default-task-domain-vm-transition-host',
    'default-task-domain-vm-transition-behavior-commands','default-task-domain-vm-transition-behavior-ci')]
out=Path('build/default-task-domain-vm-transition-preserved');out.mkdir(parents=True,exist_ok=True)
files={}
for root in roots:
    if not root.is_dir():continue
    for path in sorted(root.rglob('*')):
        if path.is_file():
            digest=hashlib.sha256();size=0
            with path.open('rb') as stream:
                while True:
                    block=stream.read(1024*1024)
                    if not block:break
                    digest.update(block);size+=len(block)
            assert path.stat().st_size==size
            files[str(path)]=dict(bytes=size,sha256=digest.hexdigest())
def logged_boundary(path):
    if not path.is_file():return dict(present=False,complete_records=0,exact_subject_count_known=False)
    count=0;tail=None;parse_error=None
    with path.open('rb') as stream:
        while True:
            raw=stream.readline()
            if not raw:break
            if not raw.endswith(b'\n'):
                tail=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest());break
            try:
                row=json.loads(raw);assert row['index']==count
            except Exception as error:
                parse_error=repr(error);break
            count+=1
    return dict(present=True,complete_records=count,incomplete_line=tail,
        parse_error=parse_error,exact_subject_count_known=False,
        recorded_return_count_is_lower_bound_only=True)
host=Path('build/default-task-domain-vm-transition-host')
boundary={name:logged_boundary(host/(name+'.jsonl')) for name in ('attempts','returns')}
value=dict(schema='heptakernel.default-task-domain-vm-transition-preserved-output.v1',status='PRESERVED',
    github_sha=os.environ.get('GITHUB_SHA'),existing_files=files,
    same_HEAD_static_receipt_present=Path('build/default-task-domain-vm-transition-ci/report.json').is_file(),
    same_HEAD_behavior_receipt_present=Path('build/default-task-domain-vm-transition-behavior-ci/report.json').is_file(),
    persisted_host_journal_boundaries=boundary,
    counts_not_inferred_from_partial_outputs=True,
    missing_or_stale_report_is_not_zero_subject_execution=True)
(out/'manifest.json').write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
result=subprocess.run(['git','status','--porcelain','--untracked-files=all'],capture_output=True)
(out/'source-state.stdout').write_bytes(result.stdout);(out/'source-state.stderr').write_bytes(result.stderr)
(out/'source-state-returncode.txt').write_text(str(result.returncode)+'\n')
print(json.dumps(dict(status='PRESERVED',files=len(files),
    bytes=sum(row['bytes'] for row in files.values())),sort_keys=True))
PYCODE
