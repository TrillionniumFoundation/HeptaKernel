#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Combine observed pinned Kbuild Kconfig includes, not lexical candidates.

This offline projection verifies saved result artifacts; it does not execute
upstream Kconfig anew or certify all architectural configuration possibilities.
"""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross


def lexical_name(path: str) -> bool:
    name = PurePosixPath(path).name
    return name == 'Kconfig' or name.startswith('Kconfig.')


def read_evidence(directory: Path) -> dict[str, bytes]:
    manifest=json.loads((directory/'member-sha256.json').read_bytes())
    if 'parts' in manifest:
        parts=[]
        for row in manifest['parts']:
            name=row['path']
            if PurePosixPath(name).name != name:
                raise ValueError('invalid evidence part name')
            raw=(directory/name).read_bytes()
            if len(raw)!=row['bytes'] or fixed.digest(raw)!=row['sha256']:
                raise ValueError('evidence archive part mismatch')
            parts.append(raw)
        archive=b''.join(parts)
    else:
        archive=(directory/'evidence.tar.xz').read_bytes()
    if fixed.digest(archive) != manifest['archive_sha256']:
        raise ValueError('evidence archive digest mismatch')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
        members=t.getmembers()
        if len(members)>1000 or sum(m.size for m in members)>100*1024*1024:
            raise ValueError('evidence archive bounds')
        if any(not m.isfile() or PurePosixPath(m.name).is_absolute() or '..' in PurePosixPath(m.name).parts for m in members):
            raise ValueError('unsafe evidence member')
        if len(members)!=len({m.name for m in members}):
            raise ValueError('duplicate evidence member')
        data={m.name:t.extractfile(m).read() for m in members}
    if set(data)!=set(manifest['members']) or any(fixed.digest(raw)!=manifest['members'][name] for name,raw in data.items()):
        raise ValueError('evidence member manifest mismatch')
    return data


def read_profiles(data: dict[str,bytes]) -> tuple[list[dict],dict[str,str]]:
    profiles=[]
    lexical=None
    for name in sorted(data):
        if not name.endswith('/report.json') or name.count('/')!=1:
            continue
        arch=name.split('/')[0];report=json.loads(data[name]);src_name=arch+'/materialized-source.json'
        source=json.loads(data[src_name] if src_name in data else data['materialized-source.json'])
        if report.get('linux_commit')!=fixed.COMMIT or report.get('linux_root_tree')!=fixed.TREE:
            raise ValueError('source pin mismatch')
        if report.get('inventory_complete') or report.get('full_rewrite_complete'):
            raise ValueError('evaluated result cannot claim complete inventory')
        if fixed.digest(fixed.json_bytes(source['rows']))!=source['materialized_sha256'] or source['materialized_sha256']!=report['source_materialized_sha256']:
            raise ValueError('materialized source identity mismatch')
        index={x['path']:x['oid'] for x in source['rows']}
        if len(index)!=len(source['rows']) or len(index)!=source['materialized_leaves']:
            raise ValueError('source member roster mismatch')
        current={p:oid for p,oid in index.items() if lexical_name(p)}
        if len(current)!=1942 or source['kconfig_candidates']!=1942:
            raise ValueError('existing lexical candidate roster changed')
        if lexical is None:lexical=current
        if current!=lexical:
            raise ValueError('lexical candidate identity differs between profiles')
        if arch in fixed.ARCHES:
            require_status='PARTIAL_EVALUATED_BOUND_X86_KBUILD_PROFILES';srcarch='x86'
        elif arch in cross.ARCH:
            require_status='PARTIAL_EVALUATED_BOUND_CROSS_KBUILD_PROFILES';srcarch=cross.source_arch(arch)
        else:raise ValueError('unsupported saved profile architecture')
        if report.get('status')!=require_status:
            raise ValueError('unexpected evaluated report status')
        for row in report['results']:
            profile=row['profile'];base=f'{arch}/{profile}/'
            if row['arch']!=arch or row['srcarch']!=srcarch or profile not in fixed.PROFILES:
                raise ValueError('evaluated profile identity mismatch')
            if not row['cold_raw_outputs_equal'] or not row['cold_dependencies_equal']:
                raise ValueError('unqualified cold evaluation cannot enter inventory')
            raw=data[base+'evaluated-dependencies.json'];deps=json.loads(raw)
            if fixed.digest(raw)!=row['dependencies_sha256'] or len(deps)!=row['counts']['parsed_include_files']:
                raise ValueError('evaluated dependency digest/count mismatch')
            cmd=data[base+'initial/auto.conf.cmd.normalized']
            if cmd!=data[base+'cold/auto.conf.cmd.normalized'] or row['dependency_cmd_sha256']!=row['cold_dependency_cmd_sha256']:
                raise ValueError('cold evaluated dependency mismatch')
            paths=fixed.parsed_dependencies(cmd) if arch in fixed.ARCHES else cross.dependencies(cmd,arch)
            if deps!=[{'path':p,'oid':index[p]} for p in paths]:
                raise ValueError('evaluated include not bound to source identities')
            profiles.append({'arch':arch,'srcarch':srcarch,'profile':profile,
                             'dependencies_sha256':row['dependencies_sha256'],'dependencies':deps})
    if not profiles or lexical is None:
        raise ValueError('no evaluated profiles in evidence')
    return profiles,lexical


def assemble(profiles: list[dict], lexical: dict[str,str]) -> tuple[dict,list[dict],list[dict]]:
    if not profiles or not lexical:
        raise ValueError('empty evaluated inventory')
    observed={};membership=[];seen=set();summaries=[];dirs=set()
    for profile in sorted(profiles,key=lambda p:(p['arch'],p['profile'])):
        identity=(profile['arch'],profile['profile'])
        if identity in seen:raise ValueError('duplicate evaluated profile')
        seen.add(identity);dirs.add(profile['srcarch'])
        deps=profile['dependencies'];local=set()
        for depth,item in enumerate(deps):
            path,oid=item['path'],item['oid']
            if path in local:raise ValueError('duplicate evaluated include in one profile')
            local.add(path)
            if path in lexical and lexical[path]!=oid:raise ValueError('lexical/evaluated physical identity differs')
            value=observed.setdefault(path,{'path':path,'oid':oid,'lexical_candidate':path in lexical,'profiles':[]})
            if value['oid']!=oid:raise ValueError('physical identity differs between evaluated profiles')
            value['profiles'].append({'arch':identity[0],'profile':identity[1]})
            membership.append({'arch':identity[0],'srcarch':profile['srcarch'],'profile':identity[1],
                               'parse_order':depth,'path':path,'oid':oid})
        summaries.append({'arch':identity[0],'srcarch':profile['srcarch'],'profile':identity[1],
                          'parsed_files':len(deps),'dependencies_sha256':profile['dependencies_sha256']})
    union=[observed[p] for p in sorted(observed)]
    outside=[r for r in union if not r['lexical_candidate']]
    report={'schema':'heptakernel.linux-kconfig-evaluated-inventory.v1',
            'status':'PARTIAL_EVALUATED_INCLUDE_UNION_NOT_FULL_CONFIGURATION',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
            'inventory_complete':False,'full_rewrite_complete':False,
            'physical_architecture_directories':sorted(dirs),'original_physical_lexical_candidates':len(lexical),
            'counts':{'evaluated_profiles':len(seen),'kbuild_arch_requests':len({a for a,_ in seen}),
                      'physical_architecture_directories':len(dirs),'membership_rows':len(membership),
                      'union_parsed_files':len(union),'intersection_parsed_files':sum(len(x['profiles'])==len(seen) for x in union),
                      'parsed_outside_original_lexical_candidates':len(outside),
                      'lexical_candidates_not_observed_in_this_union':len(set(lexical)-set(observed))},
            'actual_nonlexical_includes':outside, 'profiles':summaries,
            'union_sha256':fixed.digest(fixed.json_bytes(union)),
            'memberships_sha256':fixed.digest(fixed.json_bytes(membership)),
            'limitations':['Observed Kbuild parsed-file dependency union, not all active Kconfig symbols',
                           'Each retained profile is a bounded real evaluation; no assertion for untested architecture/configurations',
                           'No Linux kernel build or HIA kernel behavior claim']}
    return report,union,membership


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--evidence',type=Path,action='append',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:
        profiles=[];lexical=None
        for directory in a.evidence:
            rows,scope=read_profiles(read_evidence(directory))
            if lexical is None:lexical=scope
            elif lexical!=scope:raise ValueError('lexical source identity differs across evidence')
            profiles.extend(rows)
        report,union,membership=assemble(profiles,lexical)
        a.out.mkdir(parents=True,exist_ok=False)
        (a.out/'report.json').write_bytes(fixed.json_bytes(report))
        (a.out/'union.json').write_bytes(fixed.json_bytes(union))
        (a.out/'memberships.json').write_bytes(fixed.json_bytes(membership))
    except (OSError,ValueError,KeyError,tarfile.TarError) as exc:
        print(f'REJECT: {exc}',file=sys.stderr);return 1
    print(json.dumps(report['counts'],sort_keys=True));return 0


if __name__=='__main__':sys.exit(main())
