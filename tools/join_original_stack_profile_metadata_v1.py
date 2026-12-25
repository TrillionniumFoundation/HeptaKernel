#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join five exact already verified source-derived original stack crosswalk receipts."""
import argparse,hashlib,json,collections
from pathlib import Path
PINS={'x86cross':'aace7cd45400cd692d831dd01c6f6b0ded41876491f727175b326c090e75cdd2','cross4':'2ec276ca1cb662cfd10ffc317abee6cdacb65a370ded8c91447136560977668d','special':'4abcb03ffc100bc3c9038203cc4e6b58135fd0299e9c304ee531e3d25d988dcb','cross2':'57331dc78709da4c946ecf583a62fc406858b321c9f49cc2fdd005083bccfdaf','armcross3':'21d48647483d87ef67be0680107544420c211cc5f103b1c84afc6fff575d974c'}
TARGETS={'x86_64','i386','arm64','riscv','arm','alpha','sparc64','m68k','parisc','sh','arc','powerpc','s390','mips','loongarch','parisc64','openrisc','nios2','microblaze','csky','um','hexagon_v60'}
PROFILES={'defconfig','allnoconfig','allmodconfig'}
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--output',type=Path,required=True)
    for k in PINS:ap.add_argument('--'+k,type=Path,required=True)
    a=ap.parse_args();summary={};profiles=[]
    for source,expected in PINS.items():
        raw=getattr(a,source).read_bytes();assert sha(raw)==expected;d=json.loads(raw)
        if source in ('x86cross','cross4','special'):
            assert d['inventory_complete']==d['full_rewrite_complete']==False
            q=[]
            for r in d['rows']:
                assert r['actual_target_execution']==False and r['accepted_target_stack']==False and r['initial_and_cold_identity_verified']==True
                k=r.get('group',r['arch']);q.append(dict(target=k,profile=r['profile'],declared_task_bytes=r['source_derived_task_bytes'],page_bytes=r['page_bytes'] if 'page_bytes' in r else r['source_derived_task_bytes'],declared_irq_bytes=r.get('source_derived_irq_bytes'),declared_exception_bytes=r.get('source_derived_exception_bytes'),declared_overflow_bytes=r.get('source_derived_overflow_bytes'),config_sha256=r['config_sha256'],auto_conf_sha256=r['auto_conf_sha256'],source_derived_only=True))
            n=d['individual_config_auto_conf_reads']
        elif source=='cross2':
            assert d['compiler_or_boot_invocations']==0 and d['physical_target_executions']==0
            q=[]
            for r in d['profile_rows']:
                assert r['actual_stack_qualification'] is None
                hashes=r['hashes'];assert hashes['initial']==hashes['cold'];fields=r['selected_fields']['active_auto_conf'];shift=fields.get('PAGE_SHIFT');page=(1<<int(shift)) if shift is not None else None
                q.append(dict(target=r['arch'],profile=r['profile'],declared_task_bytes=r['declared_thread_size_bytes'],page_bytes=page,declared_irq_bytes=None,declared_exception_bytes=None,declared_overflow_bytes=None,config_sha256=hashes['initial']['config_sha256'],auto_conf_sha256=hashes['initial']['auto_conf_sha256'],source_derived_only=True))
            n=d['config_initial_and_cold_files_verified']
        else:
            assert d['boot_executions']==d['compile_executions']==0 and not d['actual_kernel_or_usable_stack_known'];q=[]
            for r in d['profiles']:
                assert not r['actual_boot_or_kernel_execution'] and r['actual_stack_allocation_bytes'] is None and r['actual_usable_kernel_stack_bytes'] is None and r['cold_raw_files_byte_equal']
                q.append(dict(target=r['arch'],profile=r['profile'],declared_task_bytes=r['nominal_thread_size_bytes'],page_bytes=r['nominal_page_size_bytes'],declared_irq_bytes=None,declared_exception_bytes=None,declared_overflow_bytes=None,config_sha256=r['original_config_sha256'],auto_conf_sha256=r['original_auto_conf_sha256'],source_derived_only=True,nominal_size_below_page=r['nominal_size_below_page']))
            n=d['verified_profile_files']
        assert n==4*len(q);summary[source]=dict(report_sha256=expected,profiles=len(q),configuration_hash_reads=n);profiles.extend(dict(row,receipt_family=source) for row in q)
    assert len(profiles)==66 and {(x['target'],x['profile']) for x in profiles}=={(t,p) for t in TARGETS for p in PROFILES}
    for r in profiles:
        r.update(actual_usable_kernel_stack_bytes=None,actual_target_stack_qualified=False,stock_target_profile=(r['target']!='hexagon_v60'))
        r['nominal_size_below_page']=r['declared_task_bytes']<r['page_bytes'] if r['page_bytes'] is not None else None
    bins=collections.Counter(x['declared_task_bytes'] for x in profiles);out=dict(status='SOURCE_DECLARED_STACK_METADATA_JOIN_ONLY',receipts=summary,profiles=sorted(profiles,key=lambda r:(r['target'],r['profile'])),distinct_target_requests=len(TARGETS),stock_target_requests=len(TARGETS)-1,explicit_version_target_requests=1,stock_profiles=63,explicit_version_profiles=3,configuration_hash_reads=sum(r['configuration_hash_reads'] for r in summary.values()),declared_task_bytes_histogram=dict(sorted(bins.items())),declared_smaller_than_ordinary_16KiB=sum(v for k,v in bins.items() if k<16384),declared_equal_to_ordinary_16KiB=bins[16384],declared_larger_than_ordinary_16KiB=sum(v for k,v in bins.items() if k>16384),nominal_below_page_profiles=[dict(target=r['target'],profile=r['profile'],task_bytes=r['declared_task_bytes'],page_bytes=r['page_bytes']) for r in profiles if r['nominal_size_below_page']],actual_target_stack_qualified_profiles=0,ordinary_host_guard_bytes=16384,ordinary_host_reserve_bytes=4096,scope='Five exact reports joined without compiling, running, probing hardware, or changing guard. Target requests are not unique source architectures (x86_32/x86_64 and parisc/parisc64 distinct requests); Hexagon v60 explicit, not stock qualified. Null values may refer to fields not normalized in the joined report; refer to original receipts for exact original identities. No actual stack allocation, exception/IRQ reserve, kernel-call ordering or failure conclusions; ordinary 16KiB cannot be transferred to these target domains. Inventory and full rewrite remain incomplete.')
    a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:out[k] for k in ('distinct_target_requests','stock_profiles','explicit_version_profiles','configuration_hash_reads','declared_task_bytes_histogram','declared_smaller_than_ordinary_16KiB','declared_equal_to_ordinary_16KiB','declared_larger_than_ordinary_16KiB')}))
if __name__=='__main__':main()
