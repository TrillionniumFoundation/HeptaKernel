#!/usr/bin/env python3
"""Independent readback of frozen source bindings and every metadata byte trace."""
from pathlib import Path
import argparse,hashlib,json
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
ROOT=args.root.resolve(strict=True)
OUTPUT=args.output.resolve()
assert not OUTPUT.exists() and OUTPUT.parent.is_dir()
sha=lambda b:hashlib.sha256(b).hexdigest()
git=json.loads((ROOT/'evidence/final-source-git-readback.json').read_bytes())
metadata=json.loads((ROOT/'metadata-attempt4/report.json').read_bytes())
static=json.loads((ROOT/'static-attempt2/report.json').read_bytes())
rows=[]
for origin,entries in [('Git final source',git['files']),
 ('final metadata source closure',[dict(path=p,**r) for p,r in metadata['source_inputs'].items()]),
 ('final static source closure',[dict(relative=p,**r) for p,r in static['source_inputs'].items()])]:
 for row in entries:
  path=row.get('relative',row['path']);raw=(ROOT/'source'/path).read_bytes()
  assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],(origin,path)
  rows.append(dict(origin=origin,path=path,bytes=len(raw),sha256=sha(raw)))
cases=[];observations=0
for ordinal,summary in enumerate(metadata['metadata_cases'],1):
 folder=ROOT/'metadata-attempt4'/('metadata-'+str(ordinal).zfill(3))
 report=json.loads((folder/'trace.json').read_bytes())
 assert {k:v for k,v in report.items() if k not in ('observations','calls')}==summary
 assert type(report['result']) is bool and report['result']==report['expected'] and report['writes']==0
 assert report['instructions']<20000000 and set(report['calls'])<=set(metadata['metadata_allowed_functions'])
 arrays={}
 for region in report['regions']:
  raw=(folder/(region['name']+'.bin')).read_bytes()
  assert len(raw)==region['bytes'] and sha(raw)==region['sha256']
  arrays[region['name']]=raw
 for read in report['observations']:
  raw=arrays[read['region']];offset=read['offset']
  assert read['bytes']==8 and 0<=offset<=len(raw)-8
  assert int.from_bytes(raw[offset:offset+8],'little')==read['value']
 assert len(report['observations'])<10000
 assert not any(read['region']=='stage' for read in report['observations'])
 observations+=len(report['observations'])
 cases.append(dict(name=report['name'],result=report['result'],observations=len(report['observations'])))
assert len(cases)==metadata['metadata_invocations']==126
for name,value in static['original_read_only_kernel_validator']['artifacts'].items():
 assert sha((ROOT/'original-kernel-compiler'/name).read_bytes())==value
for artifact in ('native','named','linked'):
 r=static[artifact];p=ROOT/'static-attempt2'/Path(r['path']).name;b=p.read_bytes()
 assert len(b)==r['bytes'] and sha(b)==r['sha256']
report=dict(schema='heptakernel.current-mm-transfer-independent-source-trace-readback.v1',
 status='PASS',source_bindings=rows,metadata_cases=cases,complete_metadata_observations=observations,
 all_observed_bytes_bound=True,no_stage_data_observations=True,
 kernel_validator_input_identities_bound=True,native_named_linked_bytes_bound=True,
 generated_subject_executions=0,guest_executions=0,physical_memory_accesses=0,
 runtime_qualified=False)
with OUTPUT.open('x') as stream:stream.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',source_bindings=len(rows),metadata_cases=len(cases),
 metadata_observations=observations,generated_subject_executions=0,guest_executions=0)))
