#!/usr/bin/env python3
"""Verify closed reference bytes and replay observations without Linux boots."""
import gzip,hashlib,json,struct,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
BASE=Path(__file__).resolve().parent
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def verify(base=BASE):
 summary=json.loads((base/'report.json').read_bytes())
 assert summary['schema']=='heptakernel.owned-fionread-linux-reference-capsule.v2'
 assert summary['status']=='PASS' and summary['previous_run']['status']=='UNAVAILABLE_RAW_NOT_COUNTED'
 archive=base/summary['archive']['path'];index_path=base/summary['index']['path']
 assert sha(archive.read_bytes())==summary['archive']['sha256']
 assert sha(index_path.read_bytes())==summary['index']['sha256']
 index=json.loads(gzip.decompress(index_path.read_bytes()));expected={r['member']:r for r in index['files']}
 assert len(expected)==len(index['files'])==summary['original_files']
 assert sum(r['bytes'] for r in expected.values())==summary['original_bytes']
 collected={};seen=set()
 with tarfile.open(archive,'r|xz') as tar:
  for item in tar:
   assert item.isfile() and item.name in expected and item.name not in seen,item.name
   raw=tar.extractfile(item).read();row=expected[item.name]
   assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],item.name
   collected[item.name]=raw;seen.add(item.name)
 assert seen==set(expected)
 def original(path):
  for label,root in index['source_roots'].items():
   p=Path(path)
   if p.is_relative_to(root):return collected[label+'/'+str(p.relative_to(root))]
  raise AssertionError(('original path absent',path))
 def check_id(row):
  raw=original(row['path']);assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw
 canonical=json.loads(collected[summary['members']['linux_report']])
 assert canonical['status']=='PASS' and canonical['selected_pinned_reference_controls_qualified']
 assert sha(collected[summary['members']['linux_report']])==summary['linux_report_sha256']
 driver=next(r for p,r in canonical['source_inputs'].items() if p.endswith('/linux_owned_fionread_reference.py'))
 source=check_id(driver['snapshot']);namespace={'__name__':'frozen_reference','__file__':driver['path']}
 exec(compile(source,driver['path'],'exec'),namespace)
 rows=list(namespace['cases']());encoded=bytearray(struct.pack('<8s4Q',b'FNRREQ01',1,len(rows),104,0))
 for row in rows:
  encoded+=struct.pack('<13Q',row['nr'],row['kind'],row['fd_high'],row['command'],row['pointer'],row['base'],
   *row['rights'],row['size'],row['cursor'],row['flags'],0)
 assert bytes(encoded)==check_id(canonical['inputs'])
 cpio=gzip.decompress(check_id(canonical['initramfs']));at=0;entries={}
 while True:
  assert cpio[at:at+6]==b'070701';fields=[int(cpio[at+6+i*8:at+14+i*8],16) for i in range(13)];at+=110
  name=cpio[at:at+fields[11]-1].decode();assert cpio[at+fields[11]-1]==0;at+=fields[11];at=(at+3)&~3
  raw=cpio[at:at+fields[6]];at+=fields[6];at=(at+3)&~3
  if name=='TRAILER!!!':break
  assert name not in entries;entries[name]=raw
 assert set(entries)=={'dev','proc','dev/console','init','cases.bin'}
 assert entries['cases.bin']==encoded and entries['init']==check_id(canonical['init'])
 assert not any('expected' in name or 'authored-controls' in name for name in entries)
 replay={}
 for label in ('host','pc','q35'):
  raw=collected['linux-reference/host.stdout'] if label=='host' else check_id(canonical['campaigns'][label]['records'])
  result=namespace['decode'](raw,rows)
  for key,value in result.items():assert canonical['campaigns'][label][key]==value,(label,key)
  assert result['status']=='PASS' and result['fault_calls']==137 and result['fault_calls_with_changed_bytes']==0
  replay[label]=dict(calls=result['calls'],kernel=result['kernel']['release'],faults=result['fault_calls'],fault_writes=0)
 for row in canonical['source_inputs'].values():
  raw=check_id(row['snapshot']);assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 for command in canonical['commands']:
  check_id(command['stdout']);check_id(command['stderr'])
 owner=json.loads(collected[summary['members']['native_owner_report']]);assert owner['status']=='PASS'
 assert sha(collected[summary['members']['native_owner_report']])==summary['retained_owner_report_sha256']
 for row in owner['inputs'].values():
  raw=check_id(row['snapshot']);assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 trace=[json.loads(line) for line in gzip.decompress(check_id(owner['trace'])).splitlines()]
 assert len(trace)==owner['native_calls']==33
 observations={r['label']:r for r in canonical['campaigns']['pc']['rows']}
 for row,reported in zip(trace,owner['rows'],strict=True):
  assert {k:row[k] for k in reported}==reported
  before=[bytes.fromhex(x) for x in row['before_hex']];after=[bytes.fromhex(x) for x in row['after_hex']]
  assert tuple(map(len,before))==(128,4096,8992) and after[0]==before[0] and after[2]==before[2]
  wanted=bytearray(before[1]);struct.pack_into('<i',wanted,128,observations[row['label']]['observed_signed32_value'])
  assert after[1]==wanted and row['value']==observations[row['label']]['expected_signed32_value']
 for command in owner['commands']:
  check_id(command['stdout']);check_id(command['stderr'])
 check_id(owner['library'])
 review_raw=collected[summary['members']['independent_review']]
 assert sha(review_raw)==summary['independent_review_sha256']
 review=json.loads(review_raw)
 assert review['status']=='PASS' and review['reference_report']['sha256']==summary['linux_report_sha256']
 assert review['new_linux_executions']==0 and not review['second_independent_result_oracle_claimed']
 check_id(review['reviewer'])
 assert len(review['raw_campaigns'])==3
 for row in review['raw_campaigns']:
  assert row['calls']==269 and row['faults']==137 and row['all_fault_bytes_unchanged']
  check_id(row['raw'])
 assert summary['pinned_linux_calls']==538 and summary['host_linux_calls']==269
 return dict(status='VERIFIED',original_files=len(seen),original_bytes=summary['original_bytes'],
  replayed_linux_observations=replay,retained_owner_trace_calls=len(trace),new_executions=0,full_linux_acceptance='HOLD')
if __name__=='__main__':print(json.dumps(verify(),sort_keys=True))
