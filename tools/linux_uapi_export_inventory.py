#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join actual saved original Linux UAPI exports without equating an export to runtime ABI."""
from __future__ import annotations
import argparse
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import linux_kconfig_evaluated as fixed
import linux_uapi_export_evaluated as uapi

def read_scope(directory: Path) -> tuple[dict,list[dict]]:
    manifest=json.loads((directory/'manifest.json').read_bytes())
    summary=json.loads((directory/'summary.json').read_bytes())
    parts=[]
    for row in manifest['parts']:
        name=row['path']
        if PurePosixPath(name).name!=name:
            raise ValueError('unsafe archive part')
        raw=(directory/name).read_bytes()
        if len(raw)!=row['bytes'] or fixed.digest(raw)!=row['sha256']:
            raise ValueError('archive part mismatch')
        parts.append(raw)
    packed=b''.join(parts)
    if len(packed)>20*1024*1024 or fixed.digest(packed)!=manifest['archive_sha256'] or fixed.digest(packed)!=summary['archive_sha256']:
        raise ValueError('archive identity mismatch')
    with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as f:
        members=f.getmembers()
        if len(members)>20000 or len({m.name for m in members})!=len(members) or sum(m.size for m in members)>80*1024*1024:
            raise ValueError('archive member bounds')
        if not all(m.isfile() and not PurePosixPath(m.name).is_absolute() and '..' not in PurePosixPath(m.name).parts for m in members):
            raise ValueError('unsafe archive members')
        data={m.name:f.extractfile(m).read() for m in members}
    if set(data)!=set(manifest['members']) or any(fixed.digest(b)!=manifest['members'][p] for p,b in data.items()):
        raise ValueError('exact member digest mismatch')
    if summary['linux_commit']!=fixed.COMMIT or summary['linux_root_tree']!=fixed.TREE or summary['inventory_complete'] or summary['full_rewrite_complete']:
        raise ValueError('source identity/scope differs')
    result=[]
    for arch in summary['arches']:
        rep=json.loads(data[f'{arch}/report.json']);raw=data[f'{arch}/initial/rows.json'];rows=json.loads(raw)
        if rep['status']!='PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT' or not rep['cold_raw_headers_equal'] or not rep['cold_target_object_equal']:
            raise ValueError('unqualified export')
        if raw!=data[f'{arch}/cold/rows.json'] or len(rows)!=rep['initial']['count'] or fixed.digest(raw)!=rep['initial']['rows_sha256']:
            raise ValueError('initial/cold row binding differs')
        if rep['arch']!=arch or rep['srcarch']!=uapi.PROFILE[arch][0] or rep['initial']['target_consumer']['nr_read']!=uapi.PROFILE[arch][5]:
            raise ValueError('target identity differs')
        for row in rows:
            h=row['installed_sha256']
            if fixed.digest(data['headers/'+h+'.h'])!=h:
                raise ValueError('header content unavailable')
            if row['source_kind']=='kbuild_generated_uapi':
                ih=row['input_sha256']
                if fixed.digest(data['generated/'+ih+'.h'])!=ih:
                    raise ValueError('generated input unavailable')
            elif row['source_kind']!='tracked_uapi':
                raise ValueError('unknown header source kind')
        result.append({'arch':arch,'srcarch':rep['srcarch'],'nr_read':rep['initial']['target_consumer']['nr_read'],
                       'rows':rows,'rows_sha256':rep['initial']['rows_sha256'],'count':len(rows),
                       'source_materialized_sha256':rep['source_materialized_sha256']})
    return {'archive_sha256':summary['archive_sha256'],'arch_requests':len(result)},result

def assemble(dirs: list[Path]) -> dict:
    scopes=[];profiles=[];names=set();paths={};unique=set();gen=set();physical=set()
    for d in dirs:
        scope,rows=read_scope(d);scopes.append(scope)
        for row in rows:
            arch=row['arch']
            if arch in names:
                raise ValueError('duplicate original export request')
            names.add(arch)
            for h in row['rows']:
                path,sha=h['installed_path'],h['installed_sha256']
                if arch in paths.setdefault(path,{}):
                    raise ValueError('duplicate destination')
                paths[path][arch]=sha;unique.add(sha)
                if h['source_kind']=='kbuild_generated_uapi':gen.add(h['input_sha256'])
                else:physical.add(h['input_path'])
            profiles.append({k:v for k,v in row.items() if k!='rows'})
    return {'schema':'heptakernel.uapi-evaluated-inventory.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
            'inventory_complete':False,'full_rewrite_complete':False,'scopes':scopes,
            'profiles':sorted(profiles,key=lambda x:x['arch']),
            'counts':{'original_export_requests':len(names),'physical_architecture_directories':len({x['srcarch'] for x in profiles}),
                      'installed_memberships':sum(len(v) for v in paths.values()),'distinct_installed_paths':len(paths),
                      'distinct_header_contents':len(unique),'distinct_generated_inputs':len(gen),
                      'distinct_physical_source_paths':len(physical),'paths_present_in_every_request':sum(len(v)==len(names) for v in paths.values()),
                      'paths_with_multiple_actual_header_contents':sum(len(set(v.values()))>1 for v in paths.values())},
            'limitations':['Exact original headers_install export and actual minimal consumer only','No syscall execution or runtime ABI equivalence','No HIA rewrite completeness']}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--evidence',type=Path,action='append',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:
        report=assemble(a.evidence)
        with a.out.open('xb') as f:f.write(fixed.json_bytes(report))
    except (ValueError,OSError,KeyError) as e:
        print('REJECT: '+str(e));return 1
    print(json.dumps(report['counts'],sort_keys=True));return 0
if __name__=='__main__':raise SystemExit(main())
