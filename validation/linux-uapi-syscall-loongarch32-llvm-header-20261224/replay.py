#!/usr/bin/env python3
"""Read the actual saved LoongArch32 object constants and original active table rows."""
import hashlib as H,json,tarfile,io,sys
from pathlib import Path
D=Path(__file__).resolve().parent;sys.path.insert(0,str(D.parents[1]/'tools'))
import linux_uapi_syscall_inventory as base
m=json.loads((D/'manifest.json').read_bytes());summary=json.loads((D/'report.json').read_bytes());packed=(D/'evidence.tar.xz').read_bytes();sha=lambda b:H.sha256(b).hexdigest()
assert sha(packed)==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as t:data={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:sha(v) for k,v in data.items()}==m['members'] and sha(data['report.json'])==summary['original_report_sha256']
r=json.loads(data['report.json'])
for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.mk','dependencies.json'):assert data['initial/'+f]==data['cold/'+f]
constants,_=base.macro_roster(data['initial/macros.txt']);values=dict(zip(constants,base.section_values(data['initial/constants.o'],(258,1,1,1),len(constants)),strict=True));assert values==r['values'] and len(values)==317
matched=0
for g in r['generated_syscall_headers']['original_generator_commands']:
 assert sha(data['generated/'+g['destination']])==g['raw_generated_header_sha256']
 src=data['source-tables/'+g['source_table_path']];assert sha(src)==g['source_table_content_sha256']
 if not g['active_in_real_target_dependency_list']:continue
 assert g['installed_path']=='asm/unistd_32.h';opts=g['options']
 rows=[q for q in base.parse_tbl(src) if '--abis' not in opts or q['abi'] in opts['--abis'].split(',')]
 assert all(values['__NR_'+opts.get('--prefix','')+q['name']]==g['offset_actual_value']+q['number'] for q in rows)
 matched+=len(rows)
assert matched==317 and not r['target_executed']
print(json.dumps({'status':'PASS_ACTUAL_SAVED_LOONGARCH32_ELF_AND_SOURCE_ROWS','macros':len(values),'matched':matched,'target_executed':False}))
