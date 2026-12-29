#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct the exact preserved UAPI export bytes from deduplicated members."""
from pathlib import Path
import hashlib,io,json,sys,tarfile
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tools'))
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_uapi_export_evaluated as uapi
HERE=Path(__file__).resolve().parent


def require(ok,why):
    if not ok:raise ValueError(why)


def replay():
    m=json.loads((HERE/'manifest.json').read_bytes());summary=json.loads((HERE/'summary.json').read_bytes())
    parts=[]
    for row in m['parts']:
        raw=(HERE/row['path']).read_bytes()
        require(len(raw)==row['bytes'] and fixed.digest(raw)==row['sha256'],'archive part mismatch');parts.append(raw)
    archive=b''.join(parts)
    require(fixed.digest(archive)==m['archive_sha256']==summary['archive_sha256'],'joined archive hash')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
        members=t.getmembers();require(len(members)==len({x.name for x in members}) and all(x.isfile() for x in members),'member roster')
        data={x.name:t.extractfile(x).read() for x in members}
    require(set(data)==set(m['members']),'member set')
    for name,raw in data.items():require(fixed.digest(raw)==m['members'][name],'member hash '+name)
    source=json.loads(data['materialized-source.json']);index={x['path']:x for x in source['rows']}
    require(len(index)==source['materialized_leaves']==summary['materialized_leaves'],'materialized source count')
    require(fixed.digest(fixed.json_bytes(source['rows']))==source['materialized_sha256'],'source identity')
    require(fixed.blob(data['upstream-COPYING'])==index['COPYING']['oid'],'upstream license bytes')
    seen_headers=set();seen_generated=set();total=0
    for arch in summary['arches']:
        report=json.loads(data[arch+'/report.json']);srcarch,_,machine,cls,endian,nr,_=uapi.PROFILE[arch]
        require(report['linux_commit']==fixed.COMMIT and report['linux_root_tree']==fixed.TREE,'pin')
        require(report['source_materialized_sha256']==source['materialized_sha256'],'source report binding')
        require(report['arch']==arch and report['srcarch']==srcarch,'arch profile')
        require(not report['inventory_complete'] and not report['full_rewrite_complete'],'scope')
        require(data[arch+'/initial/rows.json']==data[arch+'/cold/rows.json'],'cold row bytes')
        rows=json.loads(data[arch+'/initial/rows.json']);installed={};physical=set()
        for row in rows:
            p=row['installed_path'];require(p not in installed,'duplicate path');uapi.canonical(p)
            raw=data['headers/'+row['installed_sha256']+'.h'];require(fixed.digest(raw)==row['installed_sha256'],'installed header raw hash');seen_headers.add(row['installed_sha256']);installed[p]=row['installed_sha256']
            if row['source_kind']=='tracked_uapi':
                source_row=index[row['input_path']]
                require(source_row['oid']==row['input_git_blob'] and source_row['mode'] in ('100644','100755'),'tracked input binding');physical.add(row['input_path'])
            elif row['source_kind']=='kbuild_generated_uapi':
                raw=data['generated/'+row['input_sha256']+'.h'];require(fixed.digest(raw)==row['input_sha256'] and row['input_git_blob'] is None,'generated input hash');seen_generated.add(row['input_sha256'])
            else:raise ValueError('unknown source kind')
        lexical={p for p in index if p.endswith('.h') and (p.startswith('include/uapi/') or p.startswith(f'arch/{srcarch}/include/uapi/'))}
        require(len(lexical)==report['source_lexical_uapi_header_paths'],'candidate count')
        require(sorted(lexical-physical)==summary['omitted_original_physical_candidates'][arch],'omitted candidate roster')
        for b in report['read_syscall_original_source_bindings']:
            raw=data['read-source/'+b['path']]
            require(fixed.blob(raw)==b['git_blob']==index[b['path']]['oid'],'original read syscall source blob')
            require(b['source_line'] in raw.decode().splitlines(),'original read syscall source row')
        for phase in ('initial','cold'):
            r=report[phase]
            require(r['rows_sha256']==fixed.digest(data[arch+'/'+phase+'/rows.json']),'row hash')
            require(r['installed_tree_sha256']==fixed.digest(fixed.json_bytes(installed)),'export tree hash')
            require(r['count']==len(rows) and r['physical_inputs']==len(physical) and r['generated_inputs']==len(rows)-len(physical),'counts')
            probe=r['target_consumer'];obj=data[arch+'/'+phase+'/uapi-probe.o']
            require(cross.elf_identity(obj)==(machine,cls,endian,1) and probe['nr_read']==nr,'target object/constant identity')
            require(fixed.digest(obj)==probe['object_sha256'] and fixed.digest(uapi.PROBE)==probe['source_sha256'],'target object source/hash')
        require(data[arch+'/initial/uapi-probe.o']==data[arch+'/cold/uapi-probe.o'],'cold target object bytes')
        require(report['cold_raw_headers_equal'] and report['cold_target_object_equal'],'cold qualification')
        total+=len(rows)
    require(len(seen_headers)==summary['deduplicated_installed_header_contents'],'unique header bytes count')
    require(len(seen_generated)==summary['deduplicated_generated_input_contents'],'unique generated bytes count')
    require(total==summary['installed_header_memberships'],'membership count')
    neg=json.loads(data['actual-cli-negative-controls.json'])[0]
    obj=data['wrong-width.o']
    require(fixed.digest(obj)==neg['object_sha256'] and list(cross.elf_identity(obj))==neg['actual_elf_identity'] and neg['actual_elf_identity']!=neg['expected_elf_identity'],'actual PA-RISC wrong-width ABI ELF negative')
    comparisons=json.loads(data['alias-comparisons.json'])
    for a in comparisons:
        current=json.loads(data[a['arch']+'/report.json']);prior=json.loads(data['prior-alias/'+a['canonical_read_source_profile']+'/report.json'])
        require(current['initial']['installed_tree_sha256']==prior['initial']['installed_tree_sha256'] and a['actual_installed_tree_equal'],'actual original alias header byte equality')
        require((current['initial']['target_consumer']['object_sha256']==prior['initial']['target_consumer']['object_sha256'])==a['actual_consumer_object_equal'],'same/different actual target consumer bytes')
        if a['arch']=='um':
            require(a['actual_consumer_object_equal'] and b'HEADER_ARCH= SRCARCH=x86 headers' in data['um/initial/headers_install.log.normalized'],'observed original UML header routing and equal target')
        else:
            require(not a['actual_consumer_object_equal'],'64/32 PA-RISC distinct real ABI objects')
    print(json.dumps({'status':'PASS_OFFLINE_PRESERVED_CROSS4_UAPI_EXPORTS','archs':len(summary['arches']),'installed_header_memberships':total,'unique_header_contents':len(seen_headers),'full_rewrite_complete':False}))

if __name__=='__main__':replay()
