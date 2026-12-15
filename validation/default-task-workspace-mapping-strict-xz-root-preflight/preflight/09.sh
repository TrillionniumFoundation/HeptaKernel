python3 -I -S -B - <<'PYCODE'
import hashlib,json,os,subprocess
from pathlib import Path
roots=[Path('build')/name for name in ('core-compiler','kernel-compiler','link-views-compiler',
    'link-subviews-compiler','link-disjoint-compiler','default-task-workspace-mapping-native',
    'default-task-workspace-mapping-commands','default-task-workspace-mapping-preflight',
    'default-task-workspace-mapping-source-state','default-task-workspace-mapping-environment','default-task-workspace-mapping-ci')]
out=Path('build/default-task-workspace-mapping-preserved');out.mkdir(parents=True,exist_ok=True)
files={}
for root in roots:
    if not root.is_dir():continue
    for path in sorted(root.rglob('*')):
        if path.is_file():
            raw=path.read_bytes()
            files[str(path)]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
value=dict(schema='heptakernel.default-task-workspace-mapping-preserved-output.v1',status='PRESERVED',
    github_sha=os.environ.get('GITHUB_SHA'),existing_files=files,
    same_HEAD_success_receipt_present=Path('build/default-task-workspace-mapping-ci/report.json').is_file(),
    counts_not_inferred_from_partial_outputs=True)
(out/'manifest.json').write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
result=subprocess.run(['git','status','--porcelain','--untracked-files=all'],capture_output=True)
(out/'source-state.stdout').write_bytes(result.stdout);(out/'source-state.stderr').write_bytes(result.stderr)
(out/'source-state-returncode.txt').write_text(str(result.returncode)+'\n')
print(json.dumps(dict(status='PRESERVED',files=len(files),
    bytes=sum(row['bytes'] for row in files.values())),sort_keys=True))
PYCODE
