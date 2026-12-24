#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original UAPI header observation union, with explicit v60 and held FSF separated."""
from __future__ import annotations
import argparse,io,json,tarfile
from pathlib import Path,PurePosixPath
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_uapi_export_inventory as inventory

ADDITIONAL={'hexagon':'PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT_HEXAGON_EXPLICIT_V60',
            'xtensa':'OBSERVED_ORIGINAL_XTENSA_UAPI_HEADERS_TARGET_CORE_HOLD'}

def additional(directory:Path,arch:str):
    if arch not in ADDITIONAL:raise ValueError('unknown distinct observation scope')
    manifest=json.loads((directory/'manifest.json').read_bytes());summary=json.loads((directory/'summary.json').read_bytes());parts=[]
    for item in manifest['parts']:
        if PurePosixPath(item['path']).name!=item['path']:raise ValueError('unsafe archive part')
        raw=(directory/item['path']).read_bytes()
        if len(raw)!=item['bytes'] or fixed.digest(raw)!=item['sha256']:raise ValueError('part mismatch')
        parts.append(raw)
    packed=b''.join(parts)
    if len(packed)>20*1024*1024 or fixed.digest(packed)!=manifest['archive_sha256'] or fixed.digest(packed)!=summary['archive_sha256']:
        raise ValueError('archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as f:
        members=f.getmembers()
        if len(members)>20000 or sum(m.size for m in members)>80*1024*1024 or len({m.name for m in members})!=len(members) or not all(m.isfile() and not PurePosixPath(m.name).is_absolute() and '..' not in PurePosixPath(m.name).parts for m in members):
            raise ValueError('unsafe archive')
        data={m.name:f.extractfile(m).read() for m in members}
    if set(data)!=set(manifest['members']) or any(fixed.digest(v)!=manifest['members'][n] for n,v in data.items()):
        raise ValueError('member mismatch')
    report=json.loads(data[arch+'/report.json'])
    if report['status']!=ADDITIONAL[arch] or report['linux_commit']!=fixed.COMMIT or report['linux_root_tree']!=fixed.TREE or report['inventory_complete'] or report['full_rewrite_complete'] or report['arch']!=arch or report['srcarch']!=arch:
        raise ValueError('distinct original/explicit/held scope identity differs')
    raw=data[arch+'/initial/rows.json']
    if raw!=data[arch+'/cold/rows.json'] or fixed.digest(raw)!=report['initial']['rows_sha256'] or fixed.digest(raw)!=report['cold']['rows_sha256'] or not report['cold_raw_headers_equal']:
        raise ValueError('cold raw header observation differs')
    rows=json.loads(raw);source=json.loads(data['materialized-source.json']);idx={r['path']:r['oid'] for r in source['rows']}
    if len(idx)!=source['materialized_leaves'] or fixed.digest(fixed.json_bytes(source['rows']))!=report['source_materialized_sha256']:
        raise ValueError('source inventory differs')
    installed={}
    for row in rows:
        h=row['installed_sha256'];path=row['installed_path']
        if path in installed or fixed.digest(data['headers/'+h+'.h'])!=h:raise ValueError('header identity')
        installed[path]=h
        if row['source_kind']=='kbuild_generated_uapi':
            g=row['input_sha256']
            if fixed.digest(data['generated/'+g+'.h'])!=g:raise ValueError('generated input identity')
        elif row['source_kind']!='tracked_uapi' or idx.get(row['input_path'])!=row['input_git_blob']:
            raise ValueError('physical upstream binding differs')
    if fixed.digest(fixed.json_bytes(installed))!=report['initial']['installed_tree_sha256'] or len(rows)!=report['initial']['count']:
        raise ValueError('header set identity')
    if arch=='xtensa':
        if report['target_consumer_executed'] is not False or report['target_consumer_qualification'] is not False or 'target_consumer' in report['initial'] or any(p.endswith('/uapi-probe.o') for p in data):
            raise ValueError('wrong-core consumer must not be executed')
        target='CORE_HOLD_NO_CONSUMER'
    else:
        for stage in ['initial','cold']:
            probe=report[stage]['target_consumer'];obj=data[f'{arch}/{stage}/uapi-probe.o'];macros=data[f'{arch}/{stage}/target-v60-macros.txt']
            if probe['explicit_target_isa_version']!=60 or cross.elf_identity(obj)!=(164,1,1,1) or fixed.digest(obj)!=probe['object_sha256'] or fixed.digest(macros)!=probe['actual_target_isa_macros_sha256'] or b'#define __HEXAGON_ARCH__ 60' not in macros.splitlines():
                raise ValueError('actual explicit v60 target evidence differs')
        if data[f'{arch}/initial/uapi-probe.o']!=data[f'{arch}/cold/uapi-probe.o']:raise ValueError('explicit v60 cold target differs')
        target='EXPLICIT_V60_ONLY_ORIGINAL_V2_HOLD'
    return {'arch':arch,'srcarch':arch,'rows':rows,'target_scope':target,'source_archive_sha256':summary['archive_sha256']}

def assemble(qualified:list[Path],hexagon:Path,xtensa:Path):
    original=inventory.assemble(qualified)
    profiles=[]
    for d in qualified:
        _,rows=inventory.read_scope(d)
        profiles.extend({'arch':r['arch'],'srcarch':r['srcarch'],'rows':r['rows'],'target_scope':'QUALIFIED_ORIGINAL_REQUEST'} for r in rows)
    extra=[additional(hexagon,'hexagon'),additional(xtensa,'xtensa')];profiles+=extra
    seen={};unique=set();generated=set();physical=set();names=set()
    for row in profiles:
        a=row['arch']
        if a in names:raise ValueError('duplicate observation request')
        names.add(a)
        for h in row['rows']:
            path,sha=h['installed_path'],h['installed_sha256']
            if a in seen.setdefault(path,{}):raise ValueError('duplicate observed path')
            seen[path][a]=sha;unique.add(sha)
            if h['source_kind']=='kbuild_generated_uapi':generated.add(h['input_sha256'])
            else:physical.add(h['input_path'])
    return {'schema':'heptakernel.uapi-observation-inventory.v1','status':'OBSERVATION_HEADER_UNION_DISTINCT_TARGET_SCOPES',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'inventory_complete':False,'full_rewrite_complete':False,
            'qualified_original_counts':original['counts'],'explicit_v60_header_and_target':{'arch':'hexagon','installed_headers':len(extra[0]['rows']),'scope':extra[0]['target_scope']},
            'held_xtensa_header_only':{'arch':'xtensa','installed_headers':len(extra[1]['rows']),'scope':extra[1]['target_scope']},
            'observed_header_counts':{'original_export_requests_observed':len(names),'physical_header_architecture_directories':len({r['srcarch'] for r in profiles}),
                'installed_header_memberships':sum(len(v) for v in seen.values()),'distinct_installed_paths':len(seen),'distinct_header_contents':len(unique),
                'distinct_generated_input_contents':len(generated),'distinct_physical_source_paths':len(physical),
                'paths_present_in_every_request':sum(len(v)==len(names) for v in seen.values()),
                'paths_with_multiple_actual_header_contents':sum(len(set(v.values()))>1 for v in seen.values())},
            'source_aliases':{'um':'x86','i386':'x86','x86_64':'x86','parisc64':'parisc','sparc64':'sparc'},
            'limits':['Observed installed headers are not runtime ABI or syscall behavior','Explicit v60 does not replace original Hexagon v2 HOLD','Xtensa exact core HOLD: no target consumer compiled','Original qualified aggregate remains independent']}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--qualified',type=Path,action='append',required=True)
    p.add_argument('--hexagon-explicit',type=Path,required=True);p.add_argument('--xtensa-observed',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:
        r=assemble(a.qualified,a.hexagon_explicit,a.xtensa_observed)
        with a.out.open('xb') as f:f.write(fixed.json_bytes(r))
    except (ValueError,OSError,KeyError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps(r['observed_header_counts']));return 0
if __name__=='__main__':raise SystemExit(main())
