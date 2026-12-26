#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent original generated RISC-V RV32 defconfig witness; not the older RV64 default."""
import argparse
from pathlib import Path
import re
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross

TARGET='rv32_defconfig'
BASE='arch/riscv/configs/defconfig'
SEED='arch/riscv/configs/32-bit.config'
def run(source, out, tool_path, bison, python_path, lib_path):
    source=source.resolve(strict=True)
    out=out.resolve()
    if out.exists() or out==source or source in out.parents or out in source.parents:
        raise ValueError('fresh separate output required')
    tracked, before=fixed.verify_source(source)
    for p in (BASE,SEED,"arch/riscv/Makefile"):
        fixed.verify_file(source,p,tracked[p])
    out.mkdir()
    (out/'home').mkdir()
    env, host=fixed.build_env(tool_path,out/'home',bison,python_path)
    lib=Path(lib_path).resolve(strict=True)
    env['LD_LIBRARY_PATH']=str(lib)
    host['cross_library_sha256']=fixed.digest(fixed.json_bytes([[p.relative_to(lib).as_posix(),fixed.digest(p.read_bytes())] for p in sorted(lib.rglob('*')) if p.is_file()]))
    (out/'tool-probe').mkdir()
    target=cross.cross_tools('riscv', tool_path, env, out/'tool-probe')
    raw=[]
    passes=[]
    for name in ('initial','cold'):
        d=out/name
        logs=out/(name+'-logs')
        home=out/(name+'-home')
        for p in (d,logs,home): p.mkdir()
        e={**env,'HOME':str(home)}
        when=[cross.run_make(source,d,'riscv',phase,e,logs,180) for phase in (TARGET,'syncconfig')]
        logbytes=(logs/(TARGET+'.log')).read_bytes()
        if any(marker not in logbytes for marker in (b'--defconfig='+BASE.encode()+b' Kconfig',SEED.encode(),b'--olddefconfig Kconfig',b'merge_config.sh')):
            raise ValueError('actual named defconfig provenance not observed')
        records=tuple((d/p).read_bytes() for p in ('.config','include/config/auto.conf','include/config/auto.conf.cmd'))
        s=cross.check_profile(*records,'riscv',source,tracked)
        resolved=s.pop('resolved_map')
        if s['resolved_bits']!=32 or s['resolved_endian']!='little' or any(resolved.get(k)!='y' for k in ('CONFIG_32BIT','CONFIG_ARCH_RV32I','CONFIG_NONPORTABLE')):
            raise ValueError('not generated RV32 little-endian nonportable profile')
        deps=s.pop('dependencies')
        (out/(name+'-dependencies.json')).write_bytes(fixed.json_bytes(deps))
        oracle=cross.run_make(source,d,'riscv','testconfig',e,logs,180)
        log=(logs/'testconfig.log').read_text()
        if not re.search(r'collected 21 items\b',log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+',log):
            raise ValueError('original testconfig roster mismatch')
        probe=cross.target_probe('riscv',e,d,32,False,source=source)
        raw.append(records)
        passes.append({**s,'commands':when,'testconfig':oracle,'upstream_passed':21,'target_probe':probe,
                       'conf_sha256':fixed.digest((d/'scripts/kconfig/conf').read_bytes())})
    if raw[0]!=raw[1]:
        raise ValueError('independent raw config/autoconf/dependencies differ')
    controls={}
    for key, args in {
      'wrong_arch': (*raw[0],'arm',source,tracked),
      'wrong_auto_conf': (raw[0][0],raw[0][1].replace(b'CONFIG_ARCH_RV32I=y',b'CONFIG_ARCH_RV32I=n'),raw[0][2],'riscv',source,tracked)
    }.items():
        try: cross.check_profile(*args)
        except ValueError as err: controls[key]=str(err)
        else: raise ValueError('negative control accepted: '+key)
    _, after=fixed.verify_source(source)
    if before['materialized_sha256']!=after['materialized_sha256']:
        raise ValueError('pinned materialization mutated')
    report={'schema':'heptakernel.linux-kconfig-explicit-rv32.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
       'source_config_blobs':{p:tracked[p][2] for p in (BASE,SEED,'arch/riscv/Makefile')},'source_materialized_sha256':before['materialized_sha256'],
       'source_materialized_leaves':before['materialized_leaves'],'original_target':TARGET,'host_tools':host,'target_toolchain':target,
       'independent_raw_equal':True,'passes':passes,'negative_controls':controls,
       'scope':'only named generated RV32 defconfig, no additional physical architecture or all-config/runtime claim','inventory_complete':False,'full_rewrite_complete':False}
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
