#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe pinned original generated Xtensa syscall header text; no target compiler."""
from __future__ import annotations
import argparse,json,os,re,subprocess
from pathlib import Path
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_inventory as inv

def run(source:Path,evidence:Path,out:Path):
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or source==out or source in out.parents or out in source.parents:
        raise ValueError('fresh output required')
    summary,data=inv.archive_data(evidence);report=json.loads(data['xtensa/report.json'])
    if report['status']!='OBSERVED_ORIGINAL_XTENSA_UAPI_HEADERS_TARGET_CORE_HOLD' or report['target_consumer_executed'] is not False or report['target_consumer_qualification'] is not False or report['linux_commit']!=fixed.COMMIT or report['linux_root_tree']!=fixed.TREE or not report['cold_raw_headers_equal']:
        raise ValueError('original Xtensa header-only target HOLD must be preserved')
    commands=inv.generator_commands(data['xtensa/initial/headers_install.log.normalized'])
    if commands!=inv.generator_commands(data['xtensa/cold/headers_install.log.normalized']) or len(commands)!=1:
        raise ValueError('original observed generator roster differs')
    dest,command=next(iter(commands.items()));rows=json.loads(data['xtensa/initial/rows.json'])
    item=next(x for x in rows if x['source_kind']=='kbuild_generated_uapi' and x['input_path']==dest)
    tracked=fixed.tracked_tree(source)
    idx={r['path']:r for r in json.loads(data['materialized-source.json'])['rows']}
    rel=command['source_table_path'];script='scripts/syscallhdr.sh'
    for name in (rel,script):
        fixed.verify_file(source,name,tracked[name])
        if tracked[name][0] not in ('100644','100755') or idx[name]['oid']!=tracked[name][2]:raise ValueError('original regular source identity differs')
    raw=(source/rel).read_bytes();script_raw=(source/script).read_bytes()
    out.mkdir(parents=True);(out/'source-syscall.tbl').write_bytes(raw);(out/'syscallhdr.sh').write_bytes(script_raw)
    generated=out/Path(dest).name
    process=subprocess.run(['sh',str(source/script),*command['args'],str(source/rel),str(generated)],env={'PATH':os.defpath,'LC_ALL':'C'},capture_output=True,timeout=30)
    if process.returncode:raise ValueError('original observed generator failed')
    generated_raw=generated.read_bytes()
    if generated_raw!=data['generated/'+item['input_sha256']+'.h'] or fixed.digest(generated_raw)!=item['input_sha256']:
        raise ValueError('original observed generated header bytes differ')
    table=inv.parse_tbl(raw);opts=command['options'];abis=opts.get('--abis')
    if '--offset' in opts:raise ValueError('symbolic offset not qualified in header-only observation')
    selected=[row for row in table if abis is None or row['abi'] in abis.split(',')]
    prefix=opts.get('--prefix','');defs={n:int(v) for n,v in re.findall(r'^#define (__NR_[a-zA-Z0-9_]+) ([0-9]+)$',generated_raw.decode(),re.M)}
    expected={'__NR_'+prefix+row['name']:row['number'] for row in selected}
    if any(defs.get(n)!=v for n,v in expected.items()):raise ValueError('original generated text differs from selected source table')
    result={'schema':'heptakernel.xtensa-syscall-text-observation.v1','status':'OBSERVED_ORIGINAL_XTENSA_SYSCALL_HEADER_GENERATION_TARGET_CORE_HOLD',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'original_uapi_observation_archive_sha256':summary['archive_sha256'],
            'target_preprocessor_executed':False,'target_compiler_executed':False,'target_consumer_qualification':False,
            'target_core_hold':report['target_core_hold'],'inventory_complete':False,'full_rewrite_complete':False,
            'actual_original_generator':command,'original_generator_exit':process.returncode,
            'source_table_git_blob':tracked[rel][2],'source_script_git_blob':tracked[script][2],
            'actual_generated_header_sha256':fixed.digest(generated_raw),'complete_original_table_rows':table,'selected_original_table_rows':len(selected),
            'generated_text_definitions':defs,'generated_text_matching_selected_rows':len(expected),
            'limits':['Original generated header text observation only','No Xtensa target compiler/preprocessor or ELF syscall constant section was run','Core HOLD and no syscall behavior claim unchanged']}
    (out/'report.json').write_bytes(fixed.json_bytes(result));return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    try:r=run(a.source,a.evidence,a.out)
    except (ValueError,KeyError,OSError,subprocess.SubprocessError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps({'status':r['status'],'observed_source_rows':r['selected_original_table_rows'],'actual_matching_header_text':r['generated_text_matching_selected_rows'],'target_preprocessor_executed':False}))
    return 2
if __name__=='__main__':raise SystemExit(main())
