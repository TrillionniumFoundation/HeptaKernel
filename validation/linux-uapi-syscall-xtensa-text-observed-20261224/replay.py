#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import io,json,sys,tarfile,tempfile,subprocess
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_inventory as inv
def require(ok,msg):
    if not ok:raise ValueError(msg)
m=json.loads((HERE/'manifest.json').read_bytes());raw=(HERE/m['parts'][0]['path']).read_bytes();require(fixed.digest(raw)==m['archive_sha256'],'identity')
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:d={x.name:t.extractfile(x).read() for x in t.getmembers()}
require(set(d)==set(m['members']) and all(fixed.digest(b)==m['members'][n] for n,b in d.items()),'members')
r=json.loads(d['report.json']);require(r['target_compiler_executed'] is False and r['target_preprocessor_executed'] is False and r['target_consumer_qualification'] is False and d['observation-exit.exit']==b'2\n','target HOLD preserved')
s,old=inv.archive_data(HERE.parent/'linux-uapi-export-observed-xtensa-20261224');require(r['original_uapi_observation_archive_sha256']==s['archive_sha256'],'prior original observation')
idx={x['path']:x['oid'] for x in json.loads(old['materialized-source.json'])['rows']}
c=r['actual_original_generator'];require(c==inv.generator_commands(old['xtensa/initial/headers_install.log.normalized'])[c['destination']],'observed original generator command')
require(fixed.blob(d['source-syscall.tbl'])==idx[c['source_table_path']]==r['source_table_git_blob'] and fixed.blob(d['syscallhdr.sh'])==idx['scripts/syscallhdr.sh']==r['source_script_git_blob'],'original table/script Git blobs')
with tempfile.TemporaryDirectory(prefix='xtensa-header-text-only-') as td:
    root=Path(td);script=root/'syscallhdr.sh';table=root/'source-syscall.tbl';out=root/Path(c['destination']).name
    script.write_bytes(d['syscallhdr.sh']);table.write_bytes(d['source-syscall.tbl'])
    p=subprocess.run(['sh',str(script),*c['args'],str(table),str(out)],capture_output=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=30)
    require(p.returncode==r['original_generator_exit']==0 and out.read_bytes()==d[out.name] and fixed.digest(d[out.name])==r['actual_generated_header_sha256'],'actual original generated text reproduction')
    require(d[out.name]==old['generated/'+r['actual_generated_header_sha256']+'.h'],'exact previously observed header input')
    rows=inv.parse_tbl(table.read_bytes());require(rows==r['complete_original_table_rows'] and len(rows)==r['selected_original_table_rows']==418 and all(r['generated_text_definitions']['__NR_'+x['name']]==x['number'] for x in rows),'original table and generated text matches')
print(json.dumps({'status':'PASS_OBSERVED_XTENSA_GENERATED_TEXT_CORE_HOLD','observed_rows':418,'target_preprocessor_executed':False}))
