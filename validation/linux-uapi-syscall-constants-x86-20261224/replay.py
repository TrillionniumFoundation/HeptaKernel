#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import io,json,sys,tarfile
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_inventory as inv

def require(ok,msg):
    if not ok:raise ValueError(msg)
m=json.loads((HERE/'manifest.json').read_bytes());s=json.loads((HERE/'summary.json').read_bytes())
parts=[]
for row in m['parts']:
    raw=(HERE/row['path']).read_bytes();require(len(raw)==row['bytes'] and fixed.digest(raw)==row['sha256'],'part identity');parts.append(raw)
raw=b''.join(parts);require(fixed.digest(raw)==m['archive_sha256']==s['archive_sha256'],'archive identity')
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:
    members=t.getmembers();require(len({x.name for x in members})==len(members) and all(x.isfile() for x in members),'archive members')
    data={x.name:t.extractfile(x).read() for x in members}
require(set(data)==set(m['members']) and all(fixed.digest(v)==m['members'][k] for k,v in data.items()),'member bytes')
original,old_data=inv.archive_data(HERE.parent/'linux-uapi-export-evaluated-20261224')
source=json.loads(old_data['materialized-source.json']);index={r['path']:r['oid'] for r in source['rows']}
reports={}
for arch in ('x86_64','i386','x32'):
    r=json.loads(data[arch+'/report.json']);reports[arch]=r
    require(r['source_export_archive_sha256']==original['archive_sha256'] and r['linux_commit']==fixed.COMMIT and r['linux_root_tree']==fixed.TREE,'original export/source pin')
    require(r['inventory_complete'] is False and r['full_rewrite_complete'] is False and r['target_executed'] is False,'scope limits')
    for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json'):
        require(data[f'{arch}/initial/{f}']==data[f'{arch}/cold/{f}'],'cold raw output equality '+f)
    d={f:data[f'{arch}/initial/{f}'] for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json')}
    for f,key in [('macros.txt','macro_sha256'),('expanded.txt','expanded_sha256'),('constants.c','compile_source_sha256'),('constants.o','object_sha256'),('values.json','values_sha256')]:
        require(fixed.digest(d[f])==r['initial'][key]==r['cold'][key],'recorded cold raw digest')
    defs,fn=inv.macro_roster(d['macros.txt']);x=json.loads(d['values.json']);require(defs==x['definitions'] and fn==x['function_like'],'actual macro roster equality')
    target=inv.profile(arch)[2:5]+(1,);got=dict(zip(defs,inv.section_values(d['constants.o'],target,len(defs)),strict=True))
    require(got==x['values']==r['values'],'real compiled constant ELF exact values')
    path,abis,base=inv.X86_TABLES[arch];tbl=data[arch+'/source-syscall.tbl'];rtable=r['source_table']
    require(fixed.blob(tbl)==rtable['git_blob']==index[path],'original source table git blob')
    allrows=inv.parse_tbl(tbl);require(allrows==rtable['all_rows'],'complete original source table row roster')
    selected=[row for row in allrows if row['abi'] in abis]
    require(len(selected)==rtable['selected_rows']==rtable['observed_matching_selected_rows'] and all(got.get('__NR_'+row['name'])==base+row['number'] for row in selected),'complete actually selected original ABI syscall rows')
    if arch=='x32':
        require(got['__X32_SYSCALL_BIT']==0x40000000 and len([row for row in selected if row['abi']=='x32'])==36 and len([row for row in selected if row['abi']=='common'])==339,'actual x32 special/common/tag')
        require(r['numeric_alias_groups']==[{'number':0x40000000,'macros':['__NR_read','__X32_SYSCALL_BIT'],'namespace_metadata_macros':['__X32_SYSCALL_BIT'],'call_number_named_macros':['__NR_read']}],'namespace bit is not an implementation alias')
neg=json.loads(data['negative/controls.json'])
for a in ('x86_64','i386'):
    raw=data[a+'/initial/constants.o']
    try:inv.section_values(raw,(62,1,1,1),376)
    except ValueError as e:require(str(e)=='actual consumer ELF target differs','wrong target rejection')
    else:raise ValueError('wrong ABI accepted')
raw=data['negative/missing-common.o'];vals=json.loads(data['negative/missing-common-values.json'])
require(dict(zip(vals,inv.section_values(raw,(62,1,1,1),len(vals)),strict=True))==vals and '__NR_read' not in vals,'real omitted-common compiled roster')
require(any(row['name']=='read' and row['abi']=='common' and '__NR_'+row['name'] not in vals for row in reports['x32']['source_table']['all_rows']),'actual omitted required common source row')
require(fixed.digest(raw)==neg[-1]['object_sha256'] and neg[-1]['compiler_exit']==0,'actual omission object identity')
print(json.dumps({'status':'PASS_OFFLINE_PRESERVED_X86_ALL_SYSCALL_CONSTANTS','actual_constants':sum(r['initial']['constant_count'] for r in reports.values()),'source_rows':sum(r['source_table']['selected_rows'] for r in reports.values()),'target_executed':False}))
