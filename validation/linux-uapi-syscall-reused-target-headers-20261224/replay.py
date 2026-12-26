#!/usr/bin/env python3
"""Independently recheck actual saved cross ABI numbers and prior exact namespace references."""
import hashlib as H,io,json,sys,tarfile
from pathlib import Path
D=Path(__file__).resolve().parent;sys.path.insert(0,str(D.parents[1]/'tools'))
import linux_uapi_syscall_inventory as base
from linux_uapi_syscall_reused_target_profiles import ALT,REF,ACTIVE
sha=lambda b:H.sha256(b).hexdigest()
def load(directory):
 m=json.loads((directory/'manifest.json').read_bytes())
 if 'parts' in m:
  parts=[]
  for p in m['parts']:
   b=(directory/p['path']).read_bytes();assert sha(b)==p['sha256'] and len(b)==p['bytes'];parts.append(b)
  packed=b''.join(parts)
 else:packed=(directory/'tables.tar.xz').read_bytes()
 assert sha(packed)==m['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as t:data={x.name:t.extractfile(x).read() for x in t.getmembers()}
 assert {k:sha(v) for k,v in data.items()}==m['members'];return data
data=load(D);old=load(D.parent/'linux-uapi-syscall-number-inventory-20261224');older=json.loads((D.parent/'linux-uapi-syscall-number-inventory-20261224/report.json').read_bytes())
oldrows=json.loads(old['numeric-rows.json']);assert sha(old['numeric-rows.json'])==older['numeric_rows_sha256']
alt=load(D.parent/'linux-uapi-syscall-alternate-profiles-20261224')
count=mat=0
for n,s in ALT.items():
 r=json.loads(data[n+'/report.json']);observed=json.loads(data[n+'/reused-profile.json']);refraw=data['reference/'+REF[n]+'.json'];ref=json.loads(refraw)
 assert observed['reference_values_identity']==sha(refraw) and observed['status']=='PASS_ACTUAL_REUSED_NAMESPACE_TARGET_HEADER_NOT_RUNTIME'
 if REF[n] in ('mips_o32','mips_n32','powerpc32_be'):
  oldraw=alt[REF[n]+'/report.json'];assert sha(oldraw)==ref['source_report_sha256'];canonical=json.loads(oldraw)['values']
 else:
  assert ref['source_numeric_rows_sha256']==older['numeric_rows_sha256'];canonical={x['visible_macro']:x['actual_number'] for x in oldrows if x['profile']==REF[n]}
 assert canonical==ref['values']
 for p in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.mk','dependencies.json'):assert data[n+'/initial/'+p]==data[n+'/cold/'+p]
 constants,_=base.macro_roster(data[n+'/initial/macros.txt'])
 actual=dict(zip(constants,base.section_values(data[n+'/initial/constants.o'],(*s[2:5],1),len(constants)),strict=True));assert actual==canonical==r['values']
 seen=0
 for g in r['generated_syscall_headers']['original_generator_commands']:
  assert sha(data[n+'/generated/'+g['destination']])==g['raw_generated_header_sha256'];src=data[n+'/source-tables/'+g['source_table_path']];assert sha(src)==g['source_table_content_sha256']
  if not g['active_in_real_target_dependency_list']:continue
  assert g['installed_path']==ACTIVE[n]
  opts=g['options'];rows=[q for q in base.parse_tbl(src) if '--abis' not in opts or q['abi'] in opts['--abis'].split(',')]
  assert all(actual['__NR_'+opts.get('--prefix','')+q['name']]==g['offset_actual_value']+q['number'] for q in rows)
  seen+=len(rows)
 assert seen==observed['matched_source_rows'] and observed['new_distinct_namespace_count']==0 and not observed['target_executed']
 count+=len(actual);mat+=seen
summary=json.loads((D/'report.json').read_bytes());assert count==summary['reused_observed_macro_rows'] and mat==summary['reused_observed_matched_source_rows']
negative=json.loads(data['negative/reused-profile.json']);assert negative['status']=='DIFFERENT_ACTUAL_NAMESPACE_REVIEW_REQUIRED' and len(negative['actual_numeric_differences'])==452
print(json.dumps({'status':'PASS_SAVED_ACTUAL_OBJECTS_EQUAL_PRIOR_NAMESPACES','profiles':9,'macro_observations':count,'matched_source_rows':mat,'new_distinct_namespace_count':0,'negative_differences':452,'target_executed':False}))
