#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact cross-target syscall number inventory, with independent held text scope."""
from __future__ import annotations
import argparse,io,json,tarfile
from pathlib import Path,PurePosixPath
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_inventory as inv

def read(directory:Path):
    m=json.loads((directory/'manifest.json').read_bytes());s=json.loads((directory/'summary.json').read_bytes());parts=[]
    for x in m['parts']:
        n=x['path'];p=PurePosixPath(n)
        if p.name!=n:raise ValueError('unsafe part path')
        raw=(directory/n).read_bytes()
        if len(raw)!=x['bytes'] or fixed.digest(raw)!=x['sha256']:raise ValueError('part identity differs')
        parts.append(raw)
    raw=b''.join(parts)
    if len(raw)>20*1024*1024 or fixed.digest(raw)!=m['archive_sha256'] or fixed.digest(raw)!=s['archive_sha256']:raise ValueError('archive identity')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:
        members=t.getmembers()
        if len(members)>20000 or len({x.name for x in members})!=len(members) or sum(x.size for x in members)>80*1024*1024 or not all(x.isfile() and not PurePosixPath(x.name).is_absolute() and '..' not in PurePosixPath(x.name).parts for x in members):
            raise ValueError('unsafe member roster')
        data={x.name:t.extractfile(x).read() for x in members}
    if set(data)!=set(m['members']) or any(fixed.digest(v)!=m['members'][n] for n,v in data.items()):raise ValueError('member bytes')
    return s,data

def scope_for(profile:str):
    return 'REAL_X32_ADDITIONAL_ABI' if profile=='x32' else ('REAL_EXPLICIT_HEXAGON_V60_ORIGINAL_V2_HOLD' if profile=='hexagon_v60' else 'REAL_ORIGINAL_TARGET_UAPI')

def aggregate(directories:list[Path],held:Path):
    scopes=[];profiles=[];rows=[];seen=set();source_blobs=set();generated_contents=set()
    for d in directories:
        s,data=read(d);scopes.append(s['archive_sha256'])
        for p in s['profiles']:
            name=p['profile']
            if name in seen:raise ValueError('duplicate numeric target profile')
            seen.add(name);scope=scope_for(name);r=json.loads(data[name+'/report.json'])
            if r['linux_commit']!=fixed.COMMIT or r['linux_root_tree']!=fixed.TREE or r['inventory_complete'] or r['full_rewrite_complete'] or r['target_executed'] or not r['cold_raw_outputs_equal']:
                raise ValueError('target scope/source mismatch')
            defs,fn=inv.macro_roster(data[name+'/initial/macros.txt'])
            real=dict(zip(defs,inv.section_values(data[name+'/initial/constants.o'],inv.profile(name)[2:5]+(1,),len(defs)),strict=True))
            if real!=r['values'] or data[name+'/initial/constants.o']!=data[name+'/cold/constants.o']:raise ValueError('actual/cold target value mismatch')
            g=r['generated_syscall_headers'];actual_renames={x['source_macro']:x for x in g.get('explicit_visible_source_renames',[])};bound={}
            for gen in g['original_generator_commands']:
                table=inv.parse_tbl(data[f'{name}/source-tables/{gen["source_table_path"]}'])
                if fixed.blob(data[f'{name}/source-tables/{gen["source_table_path"]}'])!=gen['resolved_table_git_blob'] or fixed.digest(data[f'{name}/generated/{gen["destination"]}'])!=gen['raw_generated_header_sha256']:
                    raise ValueError('original source/generated header binding mismatch')
                source_blobs.add(gen['resolved_table_git_blob']);generated_contents.add(gen['raw_generated_header_sha256'])
                if not gen['active_in_real_target_dependency_list']:continue
                abi=gen['options'].get('--abis');opts=gen['options'];prefix=opts.get('--prefix','');offset=gen['offset_actual_value']
                for row in table:
                    if abi is not None and row['abi'] not in abi.split(','):continue
                    original='__NR_'+prefix+row['name'];v=offset+row['number'];rename=actual_renames.get(original)
                    visible=rename['visible_macro'] if rename else original
                    if visible in bound or real.get(visible)!=v:raise ValueError('actual selected source binding differs')
                    record={'profile':name,'scope':scope,'visible_macro':visible,'actual_number':v,
                            'classification':'EXPLICIT_ORIGINAL_WRAPPER_RENAME' if rename else 'DIRECT_ORIGINAL_TABLE_MACRO',
                            'source_table_path':gen['source_table_path'],'resolved_table_path':gen['resolved_table_path'],
                            'resolved_table_git_blob':gen['resolved_table_git_blob'],'original_table_line':row['line'],
                            'original_table_abi':row['abi'],'original_table_name':row['name'],'original_table_number':row['number'],
                            'original_entry_fields_text_only':row['entry_fields'],'actual_abi_offset':offset}
                    if rename:
                        if rename['actual_number']!=v:raise ValueError('rename number mismatch')
                        record['exact_original_wrapper_git_blob']=rename['original_wrapper_git_blob']
                        record['source_macro_before_explicit_undef']=original
                    bound[visible]=record
            if len(bound)!=g['actual_matched_active_rows'] or set(real)-set(bound)!=set(g['additional_actual_header_macros']):raise ValueError('target number roster mismatch')
            for n,extra in g['additional_actual_header_macros'].items():
                if real[n]!=extra['value']:raise ValueError('additional actual macro value mismatch')
                bound[n]={'profile':name,'scope':scope,'visible_macro':n,'actual_number':real[n],
                          'classification':'NAMESPACE_METADATA' if extra['metadata'] else 'ADDITIONAL_ACTUAL_INCLUDED_HEADER_MACRO',
                          'actual_included_definition_paths':[x['installed_path'] for x in extra['definitions']]}
            rows.extend(bound[n] for n in sorted(bound))
            profiles.append({'profile':name,'scope':scope,'actual_numeric_macros':len(real),'source_export_arch':r['source_export_arch'],
                             'matched_active_source_rows':g['actual_matched_active_rows'],'direct_macro_matches':g['actual_matched_active_rows']-len(actual_renames),
                             'explicit_wrapper_renames':len(actual_renames),'extra_actual_macros':len(g['additional_actual_header_macros']),
                             'namespace_metadata_macros':len(r['namespace_metadata']),'arch_private_or_named_macros':len(r['private_or_arch_named_macros']),
                             'actual_numeric_alias_groups':len(r['numeric_alias_groups']),'generated_header_memberships':g['generated_headers_reproduced'],
                             'active_generated_headers':g['active_generated_headers'],'source_number_archive_sha256':s['archive_sha256']})
    hsummary,hdata=read(held);h=json.loads(hdata['report.json'])
    if h['status']!='OBSERVED_ORIGINAL_XTENSA_SYSCALL_HEADER_GENERATION_TARGET_CORE_HOLD' or h['target_preprocessor_executed'] or h['target_compiler_executed'] or h['target_consumer_qualification'] or h['linux_commit']!=fixed.COMMIT or h['linux_root_tree']!=fixed.TREE:
        raise ValueError('held Xtensa text scope relabelled')
    text_rows=[]
    for row in h['complete_original_table_rows']:
        n='__NR_'+row['name']
        if h['generated_text_definitions'].get(n)!=row['number']:raise ValueError('observed Xtensa generated text differs')
        text_rows.append({'profile':'xtensa','scope':'OBSERVED_ONLY_XTENSA_GENERATED_HEADER_TEXT_CORE_HOLD',
                          'original_table_line':row['line'],'original_table_abi':row['abi'],'original_table_name':row['name'],
                          'generated_text_macro':n,'generated_text_number':row['number'],'original_entry_fields_text_only':row['entry_fields']})
    if len(text_rows)!=h['generated_text_matching_selected_rows']:raise ValueError('held text observation count')
    counts={}
    for scope in sorted({p['scope'] for p in profiles}):
        selected=[p for p in profiles if p['scope']==scope]
        counts[scope]={'target_profiles':len(selected),**{k:sum(p[k] for p in selected) for k in ('actual_numeric_macros','matched_active_source_rows','direct_macro_matches','explicit_wrapper_renames','extra_actual_macros','namespace_metadata_macros','arch_private_or_named_macros','actual_numeric_alias_groups','generated_header_memberships','active_generated_headers')}}
    numeric_counts={k:sum(p[k] for p in profiles) for k in ('actual_numeric_macros','matched_active_source_rows','direct_macro_matches','explicit_wrapper_renames','extra_actual_macros','namespace_metadata_macros','arch_private_or_named_macros','actual_numeric_alias_groups','generated_header_memberships','active_generated_headers')}
    rows.sort(key=lambda x:(x['profile'],x['visible_macro']))
    profiles.sort(key=lambda x:x['profile'])
    vals={}
    for row in rows:vals.setdefault(row['visible_macro'],set()).add(row['actual_number'])
    report={'schema':'heptakernel.syscall-number-scope-inventory.v1','status':'PARTIAL_ACTUAL_NUMERIC_AND_HELD_TEXT_SEPARATE_NOT_RUNTIME',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'inventory_complete':False,'full_rewrite_complete':False,
            'numeric_profiles':len(profiles),'numeric_totals':numeric_counts,'numeric_scope_counts':counts,
            'distinct_numeric_macro_names':len(vals),'numeric_names_varying_between_profiles':sum(len(v)>1 for v in vals.values()),
            'distinct_resolved_source_table_blobs':len(source_blobs),'distinct_generated_header_contents':len(generated_contents),
            'held_xtensa_text_only':{'source_rows':len(text_rows),'actual_target_compiler_executed':False,'actual_target_preprocessor_executed':False,'archive_sha256':hsummary['archive_sha256']},
            'numeric_scope_archive_sha256':scopes,'profiles':profiles,'numeric_rows_sha256':fixed.digest(fixed.json_bytes(rows)),
            'held_text_rows_sha256':fixed.digest(fixed.json_bytes(text_rows)),
            'limits':['Actual target numbers and source entry fields are not implementation/dispatch proof','Aliases/compat/source names do not prove argument or behavior equivalence',
                      'Original Hexagon v2 and Xtensa FSF target HOLD preserved','Xtensa rows text only; no wrong-core target execution']}
    return report,rows,text_rows

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--numeric',type=Path,action='append',required=True);p.add_argument('--xtensa-text',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:
        report,rows,text=aggregate(a.numeric,a.xtensa_text);a.out.mkdir()
        for n,v in [('report.json',report),('numeric-rows.json',rows),('held-xtensa-text-rows.json',text)]:
            (a.out/n).write_bytes(fixed.json_bytes(v))
    except (ValueError,OSError,KeyError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps({'numeric_totals':report['numeric_totals'],'scope_counts':report['numeric_scope_counts'],'held_text':report['held_xtensa_text_only']}));return 0
if __name__=='__main__':raise SystemExit(main())
