#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate observation-only original Kconfig union, preserving target HOLDs."""
from __future__ import annotations
import argparse,json
from pathlib import Path
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_kconfig_evaluated_inventory as inventory

HOLD={'hexagon':'PARTIAL_EVALUATED_HEXAGON_FALLBACK_HOLD',
      'xtensa':'PARTIAL_EVALUATED_XTENSA_CORE_HOLD'}

def held_rows(data:dict[str,bytes], arch:str):
    if arch not in HOLD:
        raise ValueError('unknown original target HOLD')
    rep=json.loads(data[arch+'/report.json'])
    if rep['status']!=HOLD[arch] or rep['linux_commit']!=fixed.COMMIT or rep['linux_root_tree']!=fixed.TREE:
        raise ValueError('original held target identity does not match')
    if rep['inventory_complete'] or rep['full_rewrite_complete'] or rep['upstream_testconfig']['collected']!=21 or rep['upstream_testconfig']['passed']!=21:
        raise ValueError('original observation scope/denominator differs')
    source=json.loads(data['materialized-source.json']);index={r['path']:r['oid'] for r in source['rows']}
    if len(index)!=len(source['rows']) or len(index)!=source['materialized_leaves'] or fixed.digest(fixed.json_bytes(source['rows']))!=rep['source_materialized_sha256'] or source['materialized_sha256']!=rep['source_materialized_sha256']:
        raise ValueError('materialized upstream source identity mismatch')
    lexical={p:oid for p,oid in index.items() if inventory.lexical_name(p)}
    if len(lexical)!=1942 or source['kconfig_candidates']!=1942:
        raise ValueError('original lexical roster differs')
    out=[];statuses=[]
    if [r['profile'] for r in rep['results']]!=list(fixed.PROFILES):
        raise ValueError('original held profile roster mismatch')
    for r in rep['results']:
        profile=r['profile'];base=f'{arch}/{profile}/'
        if r['arch']!=arch or r['srcarch']!=cross.source_arch(arch) or not r['cold_raw_outputs_equal'] or not r['cold_dependencies_equal']:
            raise ValueError('actual original evaluation/cold observation unavailable')
        for lab,key in [('config','config_sha256'),('auto.conf','auto_conf_sha256')]:
            raw=data[base+'initial/'+lab]
            if raw!=data[base+'cold/'+lab] or fixed.digest(raw)!=r[key] or r[key]!=r['cold_'+key]:
                raise ValueError('original raw/cold config differed')
        cmd=data[base+'initial/auto.conf.cmd.normalized'];raw=data[base+'evaluated-dependencies.json'];rows=json.loads(raw)
        if cmd!=data[base+'cold/auto.conf.cmd.normalized'] or r['dependency_cmd_sha256']!=r['cold_dependency_cmd_sha256'] or fixed.digest(raw)!=r['dependencies_sha256']:
            raise ValueError('original held dependency evidence differs')
        if rows!=[{'path':p,'oid':index[p]} for p in cross.dependencies(cmd,arch)] or len(rows)!=r['counts']['parsed_include_files']:
            raise ValueError('original observed dependencies do not bind pinned source')
        probe=r['actual_target_elf_probe'];macros=data[base+'target-probe/compiler-macros.txt']
        if arch=='hexagon':
            q=probe['hexagon_isa_qualification']
            if q['requested_isa_version']!='2' or q['effective_isa_version']!='60' or q['exact_isa_match'] is not False or q['original_cc_option_exit']!=1 or fixed.digest(data[base+'target-probe/requested-option.stderr'])!=q['original_cc_option_stderr_sha256']:
                raise ValueError('original Hexagon ISA mismatch HOLD absent')
        else:
            q=probe['xtensa_core_qualification']
            header=data['source/'+q['core_header_path']]
            if q['resolved_variant']!='fsf' or q['exact_core_match'] is not False or not q['conflicts'] or fixed.blob(header)!=q['core_header_blob'] or index[q['core_header_path']]!=q['core_header_blob']:
                raise ValueError('original Xtensa core mismatch HOLD absent')
        if fixed.digest(macros)!=q['compiler_macros_sha256']:
            raise ValueError('actual compiler observation digest differs')
        out.append({'arch':arch,'srcarch':r['srcarch'],'profile':profile,'dependencies_sha256':r['dependencies_sha256'],'dependencies':rows})
        statuses.append({'arch':arch,'profile':profile,'target_status':HOLD[arch],'target_qualification':False,
                         'observed_original_config_and_cold':True})
    return out,lexical,statuses

def assemble(qualified_dirs:list[Path],hexagon:Path,xtensa:Path):
    qualified=[];lexical=None
    for d in qualified_dirs:
        rows,scope=inventory.read_profiles(inventory.read_evidence(d))
        if lexical is None:lexical=scope
        if lexical!=scope:raise ValueError('qualified lexical source differs')
        qualified.extend(rows)
    observed=list(qualified);held=[]
    for arch,d in [('hexagon',hexagon),('xtensa',xtensa)]:
        rows,scope,states=held_rows(inventory.read_evidence(d),arch)
        if lexical!=scope:raise ValueError('held lexical source differs')
        observed.extend(rows);held.extend(states)
    qualified_report,_,_=inventory.assemble(qualified,lexical)
    observed_report,union,memberships=inventory.assemble(observed,lexical)
    qualified_names=set(qualified_report['physical_architecture_directories'])
    observed_names=set(observed_report['physical_architecture_directories'])
    return {'schema':'heptakernel.linux-kconfig-observation-v1','status':'OBSERVATION_ONLY_ORIGINAL_KCONFIG_TARGET_HOLDS_PRESERVED',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'inventory_complete':False,'full_rewrite_complete':False,
            'qualified_target_counts':qualified_report['counts'],'observed_original_config_counts':observed_report['counts'],
            'qualified_physical_directories':sorted(qualified_names),'observed_physical_directories':sorted(observed_names),
            'observed_but_target_held_directories':sorted(observed_names-qualified_names),'held_original_profiles':held,
            'observed_union_sha256':fixed.digest(fixed.json_bytes(union)),
            'observed_memberships_sha256':fixed.digest(fixed.json_bytes(memberships)),
            'limitations':['Original Kconfig/cold observation is not target core or ISA qualification',
                           'Held profiles only enter this explicitly observation-only aggregate, never the qualified target aggregate',
                           'Unobserved lexical candidates not proved unreachable; no full Linux kernel or HIA implementation']}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qualified',action='append',type=Path,required=True);p.add_argument('--hexagon-hold',type=Path,required=True)
    p.add_argument('--xtensa-hold',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:
        r=assemble(a.qualified,a.hexagon_hold,a.xtensa_hold)
        with a.out.open('xb') as f:f.write(fixed.json_bytes(r))
    except (ValueError,OSError,KeyError) as e:
        print('REJECT: '+str(e));return 1
    print(json.dumps({'qualified':r['qualified_target_counts'],'observation_only':r['observed_original_config_counts']}))
    return 0
if __name__=='__main__':raise SystemExit(main())
