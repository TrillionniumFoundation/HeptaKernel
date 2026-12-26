#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent original named PowerPC big-endian defconfigs; no kernel build."""
import argparse
from pathlib import Path
import re
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross

PROFILES={
    'ppc64_defconfig':(64, ('CONFIG_64BIT','CONFIG_PPC64','CONFIG_CPU_BIG_ENDIAN')),
    'ppc44x_defconfig':(32, ('CONFIG_PPC32','CONFIG_44x','CONFIG_CPU_BIG_ENDIAN')),
}
def run(source, out, tool_path, bison, python_path, lib_path, target_name):
    TARGET=target_name
    SEED="arch/powerpc/configs/"+TARGET
    bits, required=PROFILES[TARGET]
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
    target=cross.cross_tools('powerpc', tool_path, env, out/'tool-probe')
    raw=[]
    passes=[]
    for name in ('initial','cold'):
        d=out/name
        logs=out/(name+'-logs')
        home=out/(name+'-home')
        for p in (d,logs,home): p.mkdir()
        e={**env,'HOME':str(home)}
        when=[cross.run_make(source,d,'powerpc',phase,e,logs,180) for phase in (TARGET,'syncconfig')]
        if b'--defconfig='+SEED.encode()+b' Kconfig' not in (logs/(TARGET+'.log')).read_bytes():
            raise ValueError('actual named defconfig provenance not observed')
        records=tuple((d/p).read_bytes() for p in ('.config','include/config/auto.conf','include/config/auto.conf.cmd'))
        s=cross.check_profile(*records,'powerpc',source,tracked)
        resolved=s.pop('resolved_map')
        if s['resolved_bits']!=bits or s['resolved_endian']!='big' or any(resolved.get(k)!='y' for k in required):
            raise ValueError('not named PowerPC big-endian profile')
        deps=s.pop('dependencies')
        (out/(name+'-dependencies.json')).write_bytes(fixed.json_bytes(deps))
        oracle=cross.run_make(source,d,'powerpc','testconfig',e,logs,180)
        log=(logs/'testconfig.log').read_text()
        if not re.search(r'collected 21 items\b',log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+',log):
            raise ValueError('original testconfig roster mismatch')
        probe=cross.target_probe('powerpc',e,d,bits,True,source=source)
        raw.append(records)
        passes.append({**s,'commands':when,'testconfig':oracle,'upstream_passed':21,'target_probe':probe,
                       'conf_sha256':fixed.digest((d/'scripts/kconfig/conf').read_bytes())})
    if raw[0]!=raw[1]:
        raise ValueError('independent raw config/autoconf/dependencies differ')
    controls={}
    for key, args in {
      'wrong_arch': (*raw[0],'arm',source,tracked),
      'wrong_auto_conf': (raw[0][0],raw[0][1].replace(b'CONFIG_CPU_BIG_ENDIAN=y',b'CONFIG_CPU_BIG_ENDIAN=n'),raw[0][2],'powerpc',source,tracked)
    }.items():
        try: cross.check_profile(*args)
        except ValueError as err: controls[key]=str(err)
        else: raise ValueError('negative control accepted: '+key)
    _, after=fixed.verify_source(source)
    if before['materialized_sha256']!=after['materialized_sha256']:
        raise ValueError('pinned materialization mutated')
    report={'schema':'heptakernel.linux-kconfig-explicit-ppc.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
       'source_config_blob':tracked[SEED][2],'source_materialized_sha256':before['materialized_sha256'],
       'source_materialized_leaves':before['materialized_leaves'],'original_target':TARGET,'host_tools':host,'target_toolchain':target,
       'independent_raw_equal':True,'passes':passes,'negative_controls':controls,
       'scope':'only named PowerPC defconfig, no additional physical architecture or all-config/runtime claim','inventory_complete':False,'full_rewrite_complete':False}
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
    p.add_argument('--target',choices=PROFILES,required=True)
    a=p.parse_args()
    run(a.source,a.out,a.tool_path,a.bison,a.python_path,a.lib_path,a.target)
