#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import io,json,sys,tarfile,tempfile,subprocess,os,posixpath
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_inventory as inv

def require(ok,msg):
    if not ok:raise ValueError(msg)
m=json.loads((HERE/'manifest.json').read_bytes());s=json.loads((HERE/'summary.json').read_bytes())
parts=[]
for row in m['parts']:
    b=(HERE/row['path']).read_bytes();require(len(b)==row['bytes'] and fixed.digest(b)==row['sha256'],'part');parts.append(b)
raw=b''.join(parts);require(fixed.digest(raw)==m['archive_sha256']==s['archive_sha256'],'archive identity')
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:data={x.name:t.extractfile(x).read() for x in t.getmembers()}
require(set(data)==set(m['members']) and all(fixed.digest(v)==m['members'][k] for k,v in data.items()),'member bytes')
exports={}
for name in ('linux-uapi-export-evaluated-cross3-20261224','linux-uapi-export-evaluated-cross4-20261224','linux-uapi-export-evaluated-hexagon-v60-20261224'):
    summary,scope=inv.archive_data(HERE.parent/name);exports[summary['archive_sha256']]=scope
with tempfile.TemporaryDirectory(prefix='original-syscallhdr-replay-') as td:
    root=Path(td);script=root/'syscallhdr.sh';script.write_bytes(data['source/scripts/syscallhdr.sh'])
    for p in s['profiles']:
        a=p['profile'];r=json.loads(data[a+'/report.json']);old=exports[r['source_export_archive_sha256']]
        exp=r['source_export_arch'];source=json.loads(old['materialized-source.json']);idx={x['path']:x['oid'] for x in source['rows']};modes={x['path']:x['mode'] for x in source['rows']}
        require(not r['inventory_complete'] and not r['full_rewrite_complete'] and r['target_executed'] is False and r['cold_raw_outputs_equal'],'partial no execution scope')
        require(r['linux_commit']==fixed.COMMIT and r['linux_root_tree']==fixed.TREE,'pinned source')
        for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.json','dependencies.mk'):
            require(data[f'{a}/initial/{f}']==data[f'{a}/cold/{f}'],'cold raw output '+f)
        d={f:data[f'{a}/initial/{f}'] for f in ('macros.txt','constants.o','values.json','dependencies.json')}
        defs,func=inv.macro_roster(d['macros.txt']);v=json.loads(d['values.json'])
        got=dict(zip(defs,inv.section_values(d['constants.o'],inv.profile(a)[2:5]+(1,),len(defs)),strict=True))
        require(got==v['values']==r['values'] and defs==v['definitions'] and func==v['function_like'],'actual target ELF values')
        active=set(json.loads(d['dependencies.json']));g=r['generated_syscall_headers'];oldrows=json.loads(old[f'{exp}/initial/rows.json']);generated={row['input_path']:row for row in oldrows if row['source_kind']=='kbuild_generated_uapi'}
        cmds=inv.generator_commands(old[f'{exp}/initial/headers_install.log.normalized'])
        require(cmds==inv.generator_commands(old[f'{exp}/cold/headers_install.log.normalized']) and len(cmds)==g['generated_headers_reproduced'],'actual original Kbuild generator roster')
        require(fixed.blob(script.read_bytes())==g['source_syscallhdr_git_blob']==idx['scripts/syscallhdr.sh'],'exact original generator source')
        matched=set();active_count=0;direct=0;actual_renames=[];header_map={row['installed_path']:old['headers/'+row['installed_sha256']+'.h'] for row in oldrows};row_map={row['installed_path']:row for row in oldrows}
        for row in g['original_generator_commands']:
            dest=row['destination'];cmd=cmds[dest];original=generated[dest]
            require(all(row[k]==cmd[k] for k in ('source_table_path','args','options')),'actual generator options')
            sp=row['source_table_path'];source_raw=data[f'{a}/source-tables/{sp}'];resolved=row['resolved_table_path']
            require(idx[sp]==row['source_table_git_blob'] and fixed.blob(source_raw)==idx[resolved]==row['resolved_table_git_blob'] and fixed.digest(source_raw)==row['source_table_content_sha256'] and modes[resolved] in ('100644','100755'),'original/resolved source Git identity')
            if row['source_table_symlink_target'] is not None:
                link=data[f'{a}/source-table-links/{sp}']
                require(fixed.blob(link)==idx[sp] and modes[sp]=='120000' and link.decode()==row['source_table_symlink_target'] and posixpath.normpath(posixpath.join(posixpath.dirname(sp),link.decode()))==resolved,'actual tracked syscall table symlink binding')
            else:require(sp==resolved and modes[sp] in ('100644','100755'),'normal regular syscall table')
            tbl=root/f'{a}-syscall.tbl';tbl.write_bytes(source_raw);target=root/Path(dest).name
            process=subprocess.run(['sh',str(script),*row['args'],str(tbl),str(target)],env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,timeout=30)
            regen=target.read_bytes();expected=data[f'{a}/generated/{dest}'];require(process.returncode==row['original_generator_exit']==0 and fixed.digest(process.stdout)==row['original_generator_stdout_sha256'] and fixed.digest(process.stderr)==row['original_generator_stderr_sha256'],'actual original generator replay')
            require(regen==expected==old['generated/'+original['input_sha256']+'.h'] and fixed.digest(regen)==row['raw_generated_header_sha256'],'original raw generated header byte equality')
            table=inv.parse_tbl(source_raw);opts=row['options'];abis=opts.get('--abis');selected=[x for x in table if abis is None or x['abi'] in abis.split(',')]
            require(len(table)==row['source_table_rows'] and len(selected)==row['selected_table_rows'],'complete original table selection')
            is_active=original['installed_path'] in active;require(is_active==row['active_in_real_target_dependency_list'],'actual target active dependency')
            if is_active:
                off=got[opts['--offset']] if '--offset' in opts else 0;prefix=opts.get('--prefix','')
                want={'__NR_'+prefix+x['name']:off+x['number'] for x in selected}
                require(len(want)==len(selected),'active source row names')
                for n,num in want.items():
                    if got.get(n)==num:matched.add(n);direct+=1
                    elif n in got:raise ValueError('present macro number differs')
                    else:
                        rename=inv.explicit_visible_rename(n,num,want,got,header_map,active,row_map,row['installed_path'])
                        path=rename['original_wrapper_path'];wrapper=data[f'{a}/original-rename-wrappers/{path}']
                        require(fixed.blob(wrapper)==idx[path]==rename['original_wrapper_git_blob'] and all(rename[k] in wrapper.decode().splitlines() for k in ('include_line','explicit_define_line','explicit_undef_line')),'exact original physical rename wrapper')
                        rename['original_wrapper_source_sha256']=fixed.digest(wrapper);actual_renames.append(rename);matched.add(rename['visible_macro'])
                active_count+=1
        require(len(matched)==g['actual_matched_active_rows'] and active_count==g['active_generated_headers'] and direct==g['direct_macro_name_matches'] and actual_renames==g['explicit_visible_source_renames'],'actual active source direct/explicit rename count')
        extra=g['additional_actual_header_macros'];require(set(extra)==set(got)-matched,'additional actual header macro roster')
        rows_by_path={row['installed_path']:row for row in oldrows}
        for name,rec in extra.items():
            require(rec['value']==got[name] and rec['metadata']==inv.metadata_name(name),'extra metadata value/category')
            for match in rec['definitions']:
                path=match['installed_path'];require(path in active and match['definition'] in old['headers/'+rows_by_path[path]['installed_sha256']+'.h'].decode().splitlines(),'actual included physical header definition')
        require(p['active_matched_source_rows']==len(matched) and p['actual_constants']==len(got),'summary count')
for neg in json.loads(data['negative/controls.json']):
    if 'actual_compiler_exit' in neg:
        err=data['negative/'+neg['profile']+'-old.stderr']
        require(fixed.digest(err)==neg['normalized_stderr_sha256'] and neg['actual_compiler_exit']==1 and neg['object_created'] is False and b'__NR_sync_file_range' in err,'actual original explicitly undefined macro compile rejection')
    else:require('missing explicit unique original visible rename' in neg['reason'],'implicit or wrong-number rename refused')
for a in ('csky','hexagon_v60'):
    require(b'__NR_sync_file_range' in data[f'negative/{a}-first-original-name-refusal.stdout'] and data[f'negative/{a}-first-original-name-refusal.exit']==b'1\n','original no-rename gate first refusal preserved')
print(json.dumps({'status':'PASS_OFFLINE_REGENERATED_AND_DECODED_THIRTEEN_ACTUAL_SYSCALL_TARGETS','counts':s['counts'],'target_executed':False}))
