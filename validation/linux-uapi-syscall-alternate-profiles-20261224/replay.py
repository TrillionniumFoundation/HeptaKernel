#!/usr/bin/env python3
"""Independent actual saved object/source-row verification; no target execution."""
import hashlib as H,io,json,sys,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT.parents[1]/'tools'))
import linux_uapi_syscall_inventory as original
from linux_uapi_syscall_alt_profiles import ALT,ACTIVE
def sha(b):return H.sha256(b).hexdigest()
m=json.loads((ROOT/'manifest.json').read_bytes());r=json.loads((ROOT/'report.json').read_bytes())
parts=[]
for p in m['parts']:
 b=(ROOT/p['path']).read_bytes();assert len(b)==p['bytes'] and sha(b)==p['sha256'];parts.append(b)
packed=b''.join(parts);assert sha(packed)==m['archive_sha256']==r['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as t:
 data={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:sha(v) for k,v in data.items()}==m['members']
total=matched=0
for n,s in ALT.items():
 a=json.loads(data[n+'/report.json']);v=json.loads(data[n+'/alternate-profile.json'])
 assert sha(data[n+'/report.json'])==v['original_profile_receipt_identity']
 for p in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.mk','dependencies.json'):assert data[n+'/initial/'+p]==data[n+'/cold/'+p]
 constants,functions=original.macro_roster(data[n+'/initial/macros.txt'])
 values=dict(zip(constants,original.section_values(data[n+'/initial/constants.o'],(*s[2:5],1),len(constants)),strict=True))
 assert values==a['values']==json.loads(data[n+'/initial/values.json'])['values']
 assert [x['installed_path'] for x in a['generated_syscall_headers']['original_generator_commands'] if x['active_in_real_target_dependency_list']]==[ACTIVE[n]]
 c=0
 for x in a['generated_syscall_headers']['original_generator_commands']:
  assert sha(data[n+'/source-tables/'+x['source_table_path']])==x['source_table_content_sha256']
  assert sha(data[n+'/generated/'+x['destination']])==x['raw_generated_header_sha256']
  if not x['active_in_real_target_dependency_list']:continue
  opts=x['options'];raw=data[n+'/source-tables/'+x['source_table_path']]
  rows=[z for z in original.parse_tbl(raw) if '--abis' not in opts or z['abi'] in opts['--abis'].split(',')]
  names={ '__NR_'+opts.get('--prefix','')+z['name']:x['offset_actual_value']+z['number'] for z in rows}
  assert all(values.get(k)==vv for k,vv in names.items()) and len(names)==x['actual_matched_active_rows'];c+=len(names)
 assert c==v['actual_matched_source_rows']==v['active_source_rows']
 total+=len(values);matched+=c
 assert not v['target_executed']
negative=json.loads(data['negative/report.json']);assert negative['values']['__NR_Linux']==4000 and 'asm/unistd_o32.h' in json.loads(data['negative/initial/dependencies.json'])
assert [total,matched]==[2510,2497] and r['total_numeric_rows']==11528 and r['total_active_matched_table_rows']==11494
print(json.dumps({'status':'PASS_OFFLINE_ACTUAL_SAVED_OBJECTS_AND_SOURCE_ROWS','new_profiles':6,'numeric_rows':total,'matched':matched,'negative_actual_o32_base':4000,'target_executed':False}))
