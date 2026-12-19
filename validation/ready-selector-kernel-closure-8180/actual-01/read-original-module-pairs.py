#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read completed original module pairs as data; invoke no producers."""
from pathlib import Path
import hashlib,json,stat
ROOT=Path("/tmp/heptakernel-8180-ready-selector-closure-01")
def identity(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def read(p):
 p=Path(p);a=p.lstat();assert stat.S_ISREG(a.st_mode) and not stat.S_ISLNK(a.st_mode) and a.st_size<=1048576
 b=p.read_bytes();z=p.lstat();assert len(b)==a.st_size
 assert all(getattr(a,k)==getattr(z,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns'))
 return b
original=json.loads(read(ROOT/'original-executions.json'))
expected_names=['compiler','input.hepta','observer.py','output-1','output-2','report.json','spec.json','stderr-1','stderr-2']
result=[]
for case in original['modules']:
 name=case['name'];out=ROOT/'module-pairs-01'/name
 assert case['terminal']['exit_code']==0 and sorted(p.name for p in out.iterdir())==expected_names
 files={n:read(out/n) for n in expected_names}
 report=json.loads(files['report.json']);spec=case['launch']['spec']
 assert report['status']=='PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW' and report['kind']=='kernel_object'
 assert report['actual_compiler_calls']==2 and report['first_failure'] is None
 assert report['spec']==spec and report['spec_identity']==case['launch']['whole_spec']
 assert identity(files['spec.json'])==report['spec_identity']
 for key,copy in (('compiler','compiler'),('source','input.hepta')):
  assert identity(files[copy])=={k:spec[key][k] for k in ('bytes','sha256','git_blob')}
  assert files[copy]==read(spec[key]['path'])
 assert identity(files['observer.py'])==original['observer']
 assert files['output-1']==files['output-2'] and identity(files['output-1'])==report['output']
 assert len(report['commands'])==2
 for n in (1,2):
  c=report['commands'][n-1]
  assert c['returncode']==0 and c['ordinal']==n and files['stderr-'+str(n)]==b''
  assert identity(files['output-'+str(n)])==c['stdout'] and identity(files['stderr-'+str(n)])==c['stderr']
 stdout=read(ROOT/('module-pairs-01-'+name+'.stdout'))
 stderr=read(ROOT/('module-pairs-01-'+name+'.stderr'));assert stderr==b''
 assert json.loads(stdout)['output']==report['output']
 for n,b in files.items():assert read(out/n)==b
 result.append({'name':name,'module_path':case['module_path'],
                'report_text':files['report.json'].decode('ascii'),
                'stdout_text':stdout.decode('ascii'),'stderr_text':stderr.decode('ascii'),
                'whole_files':[{'path':str(out/n),**identity(b)} for n,b in files.items()],
                'report_identity':identity(files['report.json']),
                'stdout_identity':identity(stdout),'stderr_identity':identity(stderr),
                'whole_outputs_equal':True,'complete_originals_postread':True,
                'new_compiler_calls_by_reader':0,'target_executions':0})
assert len(result)==11
print(json.dumps({'status':'ALL_ELEVEN_ORIGINAL_BUILD_PAIRS_COMPLETE_READBACK_PASS',
                  'modules':result,'module_count':11,'compiler_calls_by_reader':0,
                  'kernel_object_executions':0},sort_keys=True))
