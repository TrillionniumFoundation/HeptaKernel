#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent original MIPS64 loongson3 defconfig witness; not the older MIPS32 default."""
import argparse
from pathlib import Path
import re
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross

TARGET='loongson3_defconfig'
SEED='arch/mips/configs/'+TARGET
def run(source, out, tool_path, bison, python_path, lib_path):
    source=source.resolve(strict=True)
    out=out.resolve()
    if out.exists() or out==source or source in out.parents or out in source.parents:
        raise ValueError('fresh separate output required')
    tracked, before=fixed.verify_source(source)
    fixed.verify_file(source,SEED,tracked[SEED])
    out.mkdir()
    (out/'home').mkdir()
    env, host=fixed.build_env(tool_path,out/'home',bison,python_path)
    lib=Path(lib_path).resolve(strict=True)
    env['LD_LIBRARY_PATH']=str(lib)
    host['cross_library_sha256']=fixed.digest(fixed.json_bytes([[p.relative_to(lib).as_posix(),fixed.digest(p.read_bytes())] for p in sorted(lib.rglob('*')) if p.is_file()]))
    (out/'tool-probe').mkdir()
    target=cross.cross_tools('mips', tool_path, env, out/'tool-probe')
    raw=[]
    passes=[]
    for name in ('initial','cold'):
        d=out/name
        logs=out/(name+'-logs')
        home=out/(name+'-home')
        for p in (d,logs,home): p.mkdir()
        e={**env,'HOME':str(home)}
        when=[cross.run_make(source,d,'mips',phase,e,logs,180) for phase in (TARGET,'syncconfig')]
        if b'--defconfig='+SEED.encode()+b' Kconfig' not in (logs/(TARGET+'.log')).read_bytes():
            raise ValueError('actual named defconfig provenance not observed')
        records=tuple((d/p).read_bytes() for p in ('.config','include/config/auto.conf','include/config/auto.conf.cmd'))
        s=cross.check_profile(*records,'mips',source,tracked)
        resolved=s.pop('resolved_map')
        if s['resolved_bits']!=64 or s['resolved_endian']!='little' or any(resolved.get(k)!='y' for k in ('CONFIG_64BIT','CONFIG_MIPS32_O32','CONFIG_MIPS32_N32')):
            raise ValueError('not named MIPS64 little-endian O32/N32 profile')
        deps=s.pop('dependencies')
        (out/(name+'-dependencies.json')).write_bytes(fixed.json_bytes(deps))
        oracle=cross.run_make(source,d,'mips','testconfig',e,logs,180)
        log=(logs/'testconfig.log').read_text()
        if not re.search(r'collected 21 items\b',log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+',log):
            raise ValueError('original testconfig roster mismatch')
        probe=cross.target_probe('mips',e,d,64,False,source=source)
        raw.append(records)
        passes.append({**s,'commands':when,'testconfig':oracle,'upstream_passed':21,'target_probe':probe,
                       'conf_sha256':fixed.digest((d/'scripts/kconfig/conf').read_bytes())})
    if raw[0]!=raw[1]:
        raise ValueError('independent raw config/autoconf/dependencies differ')
    controls={}
    for key, args in {
      'wrong_arch': (*raw[0],'arm',source,tracked),
      'wrong_auto_conf': (raw[0][0],raw[0][1].replace(b'CONFIG_MIPS32_O32=y',b'CONFIG_MIPS32_O32=n'),raw[0][2],'mips',source,tracked)
    }.items():
        try: cross.check_profile(*args)
        except ValueError as err: controls[key]=str(err)
        else: raise ValueError('negative control accepted: '+key)
    _, after=fixed.verify_source(source)
    if before['materialized_sha256']!=after['materialized_sha256']:
        raise ValueError('pinned materialization mutated')
    report={'schema':'heptakernel.linux-kconfig-explicit-mips64.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
       'source_config_blob':tracked[SEED][2],'source_materialized_sha256':before['materialized_sha256'],
       'source_materialized_leaves':before['materialized_leaves'],'original_target':TARGET,'host_tools':host,'target_toolchain':target,
       'independent_raw_equal':True,'passes':passes,'negative_controls':controls,
       'scope':'only named MIPS64 defconfig, no additional physical architecture or all-config/runtime claim','inventory_complete':False,'full_rewrite_complete':False}
    (out/'report.json').write_bytes(fixed.json_bytes(report))
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--tool-path',required=True)
    p.add_argument('--bison',required=True)
    p.add_argument('--python-path',required=True)
    p.add_argument('--lib-path',required=True)
    a=p.parse_args()
    run(a.source,a.out,a.tool_path,a.bison,a.python_path,a.lib_path)
