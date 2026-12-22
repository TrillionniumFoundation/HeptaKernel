#!/usr/bin/env python3
"""Independent complete count-budget archive and retained report readback."""
from pathlib import Path
from decimal import Decimal
import hashlib,json,stat,tarfile
ROOT=Path(__file__).resolve().parents[1]
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
manifest=ROOT/'manifest.json';archive=ROOT/'raw-evidence.tar.xz'
assert identity(manifest)['sha256']=='c6e39144fb0f9362a42c69af91474b602af6f9b08c60e1dcb542785d5b9cae85'
assert identity(archive)['sha256']=='76c925d376d3c0cde68828114c7711f262b51ffe7790237ebdf3830c6bde77b6'
m=json.loads(manifest.read_bytes());rows={r['member']:r for r in m['files']};assert len(rows)==len(m['files'])==1134
seen=set();total=0
with tarfile.open(archive,'r:xz') as tar:
 for member in tar:
  assert member.isfile() and member.name in rows and member.name not in seen
  row=rows[member.name];p=Path(row['original_path']);raw=tar.extractfile(member).read();s=p.stat()
  assert len(raw)==row['bytes']==member.size and raw==p.read_bytes()
  assert hashlib.sha256(raw).hexdigest()==row['sha256']
  assert member.mode==row['mode']==stat.S_IMODE(s.st_mode)
  assert int(Decimal(member.pax_headers['mtime'])*1000000000)==row['original_mtime_ns']==s.st_mtime_ns
  seen.add(member.name);total+=len(raw)
assert seen==set(rows) and total==m['original_bytes']==642979664
root_counts=[]
for root in m['roots']:
 path=Path(root['path']);prefix=root['name']+'/'
 expected={prefix+p.relative_to(path).as_posix() for p in path.rglob('*') if p.is_file()}
 actual={n for n in seen if n.startswith(prefix)};assert expected==actual,(root['name'],sorted(expected^actual))
 if root.get('expected_status'):
  assert json.loads((path/root.get('report','report.json')).read_bytes())['status']==root['expected_status']
 root_counts.append(dict(name=root['name'],files=len(actual)))
s=json.loads((ROOT/'summary.json').read_bytes());assert s['status']=='PASS' and s['frozen_source_files']==229
for row in [s['campaign_report'],*[item['report'] for item in s['saved_reports']]]:
 assert identity(row['path'])==row and json.loads(Path(row['path']).read_bytes())['status']=='PASS'
assert len(m['stack_proofs'])==8
for item in m['stack_proofs']:
 row=item['report'];assert identity(row['path'])==row
 proof=json.loads(Path(row['path']).read_bytes());assert proof['status']=='PASS' and proof['required_bytes']==99952
report=dict(schema='heptakernel.count-budget-guest-root-readback.v1',status='PASS',checker=identity(__file__),archive=identity(archive),manifest=identity(manifest),files=len(seen),original_bytes=total,all_complete_bytes_modes_ns_mtimes_compared=True,complete_roots=root_counts,original_and_both_saved_reports_unchanged=True,eight_original_stack_proofs_unchanged=True,compiler_invocations=0,native_calls=0,guest_executions=0)
(ROOT/'root-review/report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
