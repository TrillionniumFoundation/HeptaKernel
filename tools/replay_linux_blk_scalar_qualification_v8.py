#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the existing ordinary scalar HIA qualification gates and compare receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
GATES=[
 ('geometry','test_linux_blk_geometry_values_v1_native.py','native-linux-blk-geometry-v1-20261224','blkdev.h'),
 ('alignment','test_linux_blk_alignment_values_v1_native.py','native-linux-blk-alignment-v1-20261224','blk-settings.c'),
 ('request','test_linux_blk_request_values_v1_native.py','native-linux-blk-request-values-v1-20261224','.'),
 ('limits','test_linux_blk_limits_values_v1_native.py','native-linux-blk-limits-v1-20261224','.'),
 ('unit','test_linux_blk_unit_values_v1_native.py','native-linux-blk-unit-values-v1-20261224','.'),
 ('linked','test_linux_blk_linked_values_v1_native.py','native-linux-blk-linked-values-v1-20261224','.'),
 ('request-direct','test_linux_blk_request_direct_values_v1_native.py','native-linux-blk-direct-values-v1-20261224','.'),
 ('unit-direct','test_linux_blk_unit_direct_values_v1_native.py','native-linux-blk-unit-direct-values-v1-20261224','.'),
 ('zone','test_linux_blk_zone_values_v1_native.py','native-linux-blk-zone-values-v1-20261224','.'),
 ('zone-direct','test_linux_blk_zone_direct_values_v1_native.py','native-linux-blk-zone-direct-values-v1-20261224','.'),
 ('closure-v1','test_linux_blk_provider_closure_v1_native.py','native-linux-blk-provider-closure-v1-20261224',None),
 ('metadata','test_linux_blk_metadata_values_v1_native.py','native-linux-blk-metadata-values-v1-20261224','.'),
 ('metadata-direct','test_linux_blk_metadata_direct_values_v1_native.py','native-linux-blk-metadata-direct-values-v1-20261224','.'),
 ('closure-v2','test_linux_blk_provider_closure_v2_native.py','native-linux-blk-provider-closure-v2-20261224',None),
 ('capacity','test_linux_blk_capacity_values_v1_native.py','native-linux-blk-capacity-values-v1-20261224','.'),
 ('stack','test_linux_blk_stack_values_v1_native.py','native-linux-blk-stack-values-v1-20261224','.'),
 ('stack-direct','test_linux_blk_stack_direct_values_v1_native.py','native-linux-blk-stack-direct-values-v1-20261224','.'),
 ('zone-limits','test_linux_blk_zone_limits_v1_native.py','native-linux-blk-zone-limits-v1-20261224','.'),
 ('closure-v3','test_linux_blk_provider_closure_v3_native.py','native-linux-blk-provider-closure-v3-20261224',None),
 ('validate-unit','test_linux_blk_validate_unit_v1_native.py','native-linux-blk-validate-unit-v1-20261224','.'),
 ('request-fields','test_linux_blk_req_fields_v1_native.py','native-linux-blk-req-fields-v1-20261224','.'),
 ('bio-fields','test_linux_blk_bio_fields_v1_native.py','native-linux-blk-bio-fields-v1-20261224','.'),
 ('status-values','test_linux_blk_status_values_v1_native.py','native-linux-blk-status-values-v1-20261224','.'),
 ('status-names','test_linux_blk_status_names_v1_native.py','native-linux-blk-status-names-v1-20261224','.'),
 ('op-names','test_linux_blk_op_names_v1_native.py','native-linux-blk-op-names-v1-20261224','.'),
 ('closure-v4','test_linux_blk_provider_closure_v4_native.py','native-linux-blk-provider-closure-v4-20261224',None),
 ('op-flags','test_linux_blk_op_flags_v1_native.py','native-linux-blk-op-flags-v1-20261224','.'),
 ('mq-tags','test_linux_blk_mq_tags_v1_native.py','native-linux-blk-mq-tags-v1-20261224','.'),
 ('stat-values','test_linux_blk_stat_values_v1_native.py','native-linux-blk-stat-values-v1-20261224','.'),
 ('iocost','test_linux_blk_iocost_values_v1_native.py','native-linux-blk-iocost-values-v1-20261224','.'),
 ('stat-direct','test_linux_blk_stat_direct_values_v1_native.py','native-linux-blk-stat-direct-values-v1-20261224','.'),
 ('iocoefs','test_linux_blk_iocoefs_values_v1_native.py','native-linux-blk-iocoefs-values-v1-20261224','.'),
 ('cost-direct','test_linux_blk_cost_direct_values_v1_native.py','native-linux-blk-cost-direct-values-v1-20261224','.'),
 ('closure-v5','test_linux_blk_provider_closure_v5_native.py','native-linux-blk-provider-closure-v5-20261224',None),
 ('vtime','test_linux_blk_vtime_values_v1_native.py','native-linux-blk-vtime-values-v1-20261224','.'),
 ('throttle','test_linux_blk_throttle_values_v1_native.py','native-linux-blk-throttle-values-v1-20261224','.'),
 ('pmbr','test_linux_blk_pmbr_values_v1_native.py','native-linux-blk-pmbr-values-v1-20261224','.'),
 ('msdos','test_linux_blk_msdos_values_v1_native.py','native-linux-blk-msdos-values-v1-20261224','.'),
 ('byteallow','test_linux_blk_byte_allowance_v1_native.py','native-linux-blk-byte-allowance-v1-20261224','.'),
 ('closure-v6','test_linux_blk_provider_closure_v6_native.py','native-linux-blk-provider-closure-v6-20261224',None),
 ('atomic-geometry','test_linux_blk_atomic_geometry_v1_native.py','native-linux-blk-atomic-geometry-v1-20261224','.'),
 ('gpt-entry','test_linux_blk_gpt_entry_v1_native.py','native-linux-blk-gpt-entry-v1-20261224','.'),
 ('segment-geometry','test_linux_blk_segment_geometry_v1_native.py','native-linux-blk-segment-geometry-v1-20261224','.'),
 ('zone-offset','test_linux_blk_zone_offset_v1_native.py','native-linux-blk-zone-offset-v1-20261224','.'),
 ('ldm-number','test_linux_blk_ldm_number_v1_native.py','native-linux-blk-ldm-number-v1-20261224','.'),
 ('ldm-relative','test_linux_blk_ldm_relative_v1_native.py','native-linux-blk-ldm-relative-v1-20261224','.'),
 ('vtoc-geometry','test_linux_blk_vtoc_geometry_v1_native.py','native-linux-blk-vtoc-geometry-v1-20261224','.'),
 ('amiga-checksum','test_linux_blk_amiga_checksum_v1_native.py','native-linux-blk-amiga-checksum-v1-20261224','.'),
 ('request-mask','test_linux_blk_request_mask_v1_native.py','native-linux-blk-request-mask-v1-20261224','.'),
 ('ioperiod','test_linux_blk_ioperiod_v1_native.py','native-linux-blk-ioperiod-v1-20261224','.'),
 ('closure-v7','test_linux_blk_provider_closure_v7_native.py','native-linux-blk-provider-closure-v7-20261224',None),
 ('zone-observations','test_linux_blk_zone_observations_v1_native.py','native-linux-blk-zone-observations-v1-20261224','.'),
 ('depth-values','test_linux_blk_depth_values_v1_native.py','native-linux-blk-depth-values-v1-20261224','.'),
 ('wb-depth-chain','test_linux_blk_wb_depth_chain_v1_native.py','native-linux-blk-wb-depth-chain-v1-20261224','.'),
 ('closure-v8','test_linux_blk_provider_closure_v8_native.py','native-linux-blk-provider-closure-v8-20261224',None),
 ('wb-observations','test_linux_blk_wb_observations_v1_native.py','native-linux-blk-wb-observations-v1-20261224','.') ]
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path)
    p.add_argument('--original',required=True,type=Path)
    p.add_argument('--build',required=True,type=Path)
    p.add_argument('--div-u64-provider',required=True,type=Path)
    p.add_argument('--div64-u64-provider',required=True,type=Path)
    p.add_argument('--wide-provider',required=True,type=Path)
    args=p.parse_args()
    compiler=args.compiler.resolve();original=args.original.resolve();build=args.build.resolve()
    if sha(compiler.read_bytes())!=PIN:raise SystemExit('ordinary compiler identity differs')
    math_sources={'div_u64':(args.div_u64_provider.resolve(),'726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3'),
                  'div64_u64':(args.div64_u64_provider.resolve(),'7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103'),
                  'wide':(args.wide_provider.resolve(),'015486d425b656e2341d4b721d746796f57873050045c8915d842cd659e41602')}
    for name,(path,digest) in math_sources.items():
        if sha(path.read_bytes())!=digest:raise SystemExit('canonical math provider source identity differs: '+name)
    # All forty source locks must agree on upstream file identities.
    # Refuse drift before entering any native or reference compilation.
    upstream={};aliases={}
    for name in ('geometry-v1','alignment-v1','request-values-v1','limits-v1','unit-values-v1','zone-values-v1','metadata-values-v1','capacity-values-v1','stack-values-v1','zone-limits-v1','validate-unit-v1','req-fields-v1','bio-fields-v1','status-values-v1','status-names-v1','op-names-v1','op-flags-v1','mq-tags-v1','stat-values-v1','iocost-values-v1','iocoefs-values-v1','vtime-values-v1','throttle-values-v1','pmbr-values-v1','msdos-values-v1','byte-allowance-v1','atomic-geometry-v1','gpt-entry-v1','segment-geometry-v1','zone-offset-v1','ldm-number-v1','ldm-relative-v1','vtoc-geometry-v1','amiga-checksum-v1','request-mask-v1','ioperiod-v1','zone-observations-v1','depth-values-v1','wb-depth-chain-v1','wb-observations-v1'):
        lock_path=ROOT/'compatibility'/('native-linux-blk-'+name+'-source-lock.json')
        lock=json.loads(lock_path.read_text())
        for key,alias in lock.get('source_basenames',{}).items():
            if key in aliases and aliases[key]!=alias:raise SystemExit('inconsistent source filename alias')
            aliases[key]=alias
        for name,want in lock['upstream'].items():
            if name in upstream and upstream[name]!=want:raise SystemExit('inconsistent upstream source lock')
            upstream[name]=want
    if set(upstream)!={'block/blk-merge.c','block/blk-settings.c','include/linux/bio.h','include/linux/blk-integrity.h','include/linux/blk_types.h','include/linux/blkdev.h','include/linux/log2.h','include/linux/math.h','include/vdso/page.h','include/linux/fs/super_types.h','include/linux/sizes.h','include/linux/overflow.h','include/vdso/align.h','include/linux/minmax.h','include/linux/blk-mq.h','block/blk-core.c','include/uapi/asm-generic/errno-base.h','include/uapi/asm-generic/errno.h','block/blk-mq-tag.c','block/blk-stat.c','block/blk-iocost.c','include/asm-generic/div64.h','include/linux/math64.h','block/blk-throttle.c','block/blk-throttle.h','kernel/Kconfig.hz','block/partitions/efi.c','block/partitions/efi.h','block/partitions/msdos.c','include/linux/msdos_partition.h','include/linux/unaligned.h','include/vdso/unaligned.h','arch/x86/include/asm/div64.h','include/linux/efi.h','include/linux/uuid.h','block/blk.h','block/partitions/ldm.c','block/partitions/ibm.c','arch/s390/include/uapi/asm/vtoc.h','include/uapi/linux/hdreg.h','block/partitions/amiga.c','include/vdso/time64.h','block/blk-zoned.c','include/uapi/linux/blkzoned.h','block/blk-rq-qos.c','block/blk-rq-qos.h','block/blk-wbt.c','include/linux/types.h'}:raise SystemExit('unexpected upstream source roster')
    for name,want in upstream.items():
        raw=(original/aliases.get(name,Path(name).name)).read_bytes()
        if len(raw)!=want['bytes'] or sha(raw)!=want['sha256']:raise SystemExit('pinned upstream source identity differs: '+name)
    for _,script,receipt_dir,_ in GATES:
        if not (ROOT/'tests'/script).is_file() or not (ROOT/'validation'/receipt_dir/'receipt.json').is_file():
            raise SystemExit('missing gate or retained receipt: '+script)
    if build.exists() and any(build.iterdir()):raise SystemExit('build must be fresh or empty')
    build.mkdir(parents=True,exist_ok=True)
    results=[]
    for label,script,receipt_dir,orig_arg in GATES:
        out=build/label
        expected=ROOT/'validation'/receipt_dir/'receipt.json'
        script_path=ROOT/'tests'/script
        argv=[sys.executable,'-B',str(script_path),'--compiler',str(compiler),'--build',str(out)]
        if orig_arg is not None:argv+=['--original',str(original/orig_arg)]
        if label in ('stat-direct','throttle','pmbr'):argv+=['--provider',str(math_sources['div_u64'][0])]
        if label in ('cost-direct','ioperiod'):argv+=['--provider',str(math_sources['div64_u64'][0])]
        if label in ('closure-v5','closure-v6','closure-v7','closure-v8'):argv+=['--div-u64-provider',str(math_sources['div_u64'][0]),'--div64-u64-provider',str(math_sources['div64_u64'][0])]
        if label=='byteallow':argv+=['--provider',str(math_sources['wide'][0])]
        if label in ('closure-v6','closure-v7','closure-v8'):argv+=['--wide-provider',str(math_sources['wide'][0])]
        result=subprocess.run(argv,capture_output=True,timeout=180)
        observed=out/'receipt.json'
        expected_bytes=expected.read_bytes()
        actual_bytes=observed.read_bytes() if observed.is_file() else b''
        data={'gate':label,'expected_receipt_sha256':sha(expected_bytes),'actual_receipt_sha256':sha(actual_bytes),
              'exit_code':result.returncode,'exact_receipt_match':actual_bytes==expected_bytes,
              'script_sha256':sha(script_path.read_bytes())}
        if result.returncode or actual_bytes!=expected_bytes:
            out.mkdir(parents=True,exist_ok=True)
            (out/'stdout.txt').write_bytes(result.stdout);(out/'stderr.txt').write_bytes(result.stderr)
            data['status']='HOLD'
        else:data['status']='PASS'
        results.append(data)
        print(label,data['status'],flush=True)
    complete=all(x['status']=='PASS' for x in results)
    report={'status':'PASS' if complete else 'HOLD','scope':'all existing ordinary block scalar gates, exact receipt replay',
      'compiler_sha256':PIN,'completed_gates':sum(x['status']=='PASS' for x in results),
      'required_gates':len(GATES),'upstream_source_count':len(upstream),'canonical_math_provider_sources':{name:digest for name,(path,digest) in math_sources.items()},'gates':results,'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    if not complete:raise SystemExit(1)
if __name__=='__main__':main()
