#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original Xtensa headers only; the unresolved FSF target core never qualifies."""
from __future__ import annotations
import argparse,json,os,shutil
from pathlib import Path
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_inventory as inventory
import linux_kconfig_observed_inventory as observation
import linux_uapi_export_evaluated as uapi

def run(source:Path,out:Path,held:Path,tool_path:str,lib_path:str|None,timeout:int):
    if not 1<=timeout<=300:
        raise ValueError('timeout outside bound')
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or out==source or source in out.parents or out in source.parents:
        raise ValueError('fresh output required')
    held_data=inventory.read_evidence(held)
    rows,_,states=observation.held_rows(held_data,'xtensa')
    if len(rows)!=3 or not all(s['target_qualification'] is False for s in states):
        raise ValueError('original exact FSF target HOLD must be retained')
    original=json.loads(held_data['xtensa/report.json'])
    tracked,materialized,scope=uapi.source_admission(source,'xtensa')
    out.mkdir(parents=True);(out/'home').mkdir()
    env,tools=uapi.environment(tool_path,out/'home',lib_path)
    checked={}
    for name in ('gcc','ld','as'):
        orig=original['target_toolchain']['tools'][name]
        p=shutil.which(orig['name'],path=tool_path)
        if not p or fixed.digest(Path(p).resolve().read_bytes())!=orig['sha256']:
            raise ValueError('different/unavailable held Xtensa target tool')
        checked[name]=orig
    (out/'materialized-source.json').write_bytes(fixed.json_bytes(materialized))
    exports=[]
    for phase in ('initial','cold'):
        root=out/phase;root.mkdir()
        for sub in ('home','build','install'):(root/sub).mkdir()
        build,inst=root/'build',root/'install'
        argv=['make','-j2','-C',str(source),f'O={build}','ARCH=xtensa','CROSS_COMPILE=xtensa-linux-',
              'CC=xtensa-linux-gcc','HOSTCC=gcc',f'INSTALL_HDR_PATH={inst}','V=1','headers_install']
        stdout,stderr=uapi.execute(argv,{**env,'HOME':str(root/'home')},None,root/'headers_install.log',timeout)
        traced=uapi.parse_trace(stdout,source,build,inst,'xtensa',tracked)
        raw=fixed.json_bytes(traced);(root/'rows.json').write_bytes(raw)
        exports.append({'count':len(traced),'physical_inputs':sum(x['source_kind']=='tracked_uapi' for x in traced),
                        'generated_inputs':sum(x['source_kind']=='kbuild_generated_uapi' for x in traced),
                        'rows_sha256':fixed.digest(raw),'installed_tree_sha256':fixed.digest(fixed.json_bytes(uapi.header_map(inst/'include',True))),
                        'command':[a.replace(str(source),'<LINUX>').replace(str(build),'<BUILD>').replace(str(inst),'<INSTALL>') for a in argv],
                        'stdout_sha256':fixed.digest(stdout),'stderr_sha256':fixed.digest(stderr)})
    if (out/'initial/rows.json').read_bytes()!=(out/'cold/rows.json').read_bytes():
        raise ValueError('original observed Xtensa header export differs cold')
    rows=json.loads((out/'initial/rows.json').read_bytes())
    for row in rows:
        p=row['installed_path']
        if uapi.regular(out/'initial/install/include',p)!=uapi.regular(out/'cold/install/include',p):
            raise ValueError('original observed Xtensa raw header bytes differ cold')
        if row['source_kind']=='kbuild_generated_uapi' and uapi.regular(out/'initial/build',row['input_path'])!=uapi.regular(out/'cold/build',row['input_path']):
            raise ValueError('original generated input bytes differ cold')
    _,after,_=uapi.source_admission(source,'xtensa')
    if after['materialized_sha256']!=materialized['materialized_sha256']:
        raise ValueError('pinned source changed')
    report={'schema':'heptakernel.xtensa-uapi-observation.v1','status':'OBSERVED_ORIGINAL_XTENSA_UAPI_HEADERS_TARGET_CORE_HOLD',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'arch':'xtensa','srcarch':'xtensa',
            'inventory_complete':False,'full_rewrite_complete':False,'target_consumer_qualification':False,'target_consumer_executed':False,
            'target_core_hold':original['status'],'actual_held_tool_identities':checked,'host_tools':tools,**scope,
            'materialized_leaves':materialized['materialized_leaves'],'source_materialized_sha256':materialized['materialized_sha256'],
            'initial':exports[0],'cold':exports[1],'cold_raw_headers_equal':True,
            'limitations':['Original Kbuild headers_install observation only','No wrong-core target consumer was compiled','Target core HOLD unchanged']}
    (out/'report.json').write_bytes(fixed.json_bytes(report));return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--held-evidence',type=Path,required=True);p.add_argument('--tool-path',required=True);p.add_argument('--host-library-path');p.add_argument('--timeout',type=int,default=240)
    a=p.parse_args()
    try:r=run(a.source,a.out,a.held_evidence,a.tool_path,a.host_library_path,a.timeout)
    except (ValueError,OSError,KeyError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps({'status':r['status'],'actual_installed_headers':r['initial']['count'],'core_qualification':False,'wrong_core_consumer_executed':False}))
    return 2
if __name__=='__main__':raise SystemExit(main())
