#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only task-stack formula crosswalk for four already evaluated original target configs."""
import argparse,hashlib,json,re
from pathlib import Path
LINUX='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';PR='3615829ba05c6e4ee717e147766ed9ff97ec1c88';SUMMARY='69a3667f3a632c0daa32bc1b4045ad125810d47a'
HEADERS={'arch/parisc/include/asm/thread_info.h':'249370706242c585027bf15764e0f15f605b5d58','arch/parisc/include/asm/page.h':'3630b36d07da77dade59ea0827ff2ab7184656cb','arch/openrisc/include/asm/thread_info.h':'e338fff7efb0efcd6bdc426f63ebc479f1ed9c96','arch/openrisc/include/asm/page.h':'d2cdbf3579bb182b04b57a2d3b95a7880386bb13','arch/nios2/include/asm/thread_info.h':'83df79286d62eed49dee0e89d6e2c7bebf75120c','arch/nios2/include/asm/page.h':'71eb7c1b67d495487f7ccf554fd1e067d6ca1287','arch/microblaze/include/asm/thread_info.h':'0153f7c2717c9882b4b1fa03f749e990ba5c6014','arch/microblaze/include/asm/page.h':'e1e396367ba7e9bf39689e81f50b5da7e4dee39f','include/vdso/page.h':'bc47186c07fc9c97c6a8286256dd7e4b3b923c8f'}
KEYS=['CONFIG_64BIT','CONFIG_PAGE_SHIFT','CONFIG_IRQSTACKS','CONFIG_PARISC','CONFIG_OPENRISC','CONFIG_NIOS2','CONFIG_MICROBLAZE']
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def parse(b):
    out={}
    for line in b.decode().splitlines():
        m=re.fullmatch(r'(CONFIG_[A-Z0-9_]+)=(.*)',line)
        if m and m[1] in KEYS:assert m[1] not in out;out[m[1]]=m[2];continue
        m=re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set',line)
        if m and m[1] in KEYS:assert m[1] not in out;out[m[1]]='n'
    return {k:out.get(k) for k in KEYS}
def main():
    p=argparse.ArgumentParser();p.add_argument('--summary',required=True,type=Path);p.add_argument('--config-root',required=True,type=Path);p.add_argument('--headers',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args()
    r=a.summary.read_bytes();assert git(r)==SUMMARY;j=json.loads(r);assert j['linux_commit']==LINUX and not j['inventory_complete'] and not j['full_rewrite_complete'];headers={};text={}
    for path,bid in HEADERS.items():
        b=(a.headers/path).read_bytes();assert git(b)==bid;headers[path]=dict(git_blob=bid,sha256=sha(b),bytes=len(b));text[path]=b.decode()
    def require(path,*needles):
        s=re.sub(r'\s+',' ',text[path]);assert all(re.sub(r'\s+',' ',n) in s for n in needles)
    require('include/vdso/page.h','#define PAGE_SHIFT CONFIG_PAGE_SHIFT','#define PAGE_SIZE (_AC(1,UL) << CONFIG_PAGE_SHIFT)')
    for arch in ('parisc','openrisc','nios2','microblaze'):require(f'arch/{arch}/include/asm/page.h','#include <vdso/page.h>')
    require('arch/parisc/include/asm/thread_info.h','#if defined(CONFIG_IRQSTACKS) && !defined(CONFIG_64BIT)','#define THREAD_SIZE_ORDER 2','#else #define THREAD_SIZE_ORDER 3','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')
    require('arch/openrisc/include/asm/thread_info.h','#define THREAD_SIZE_ORDER 0','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')
    require('arch/nios2/include/asm/thread_info.h','#define THREAD_SIZE_ORDER 1','#define THREAD_SIZE 8192')
    require('arch/microblaze/include/asm/thread_info.h','#define THREAD_SHIFT 13','#define THREAD_SIZE (1 << THREAD_SHIFT)','#define THREAD_SIZE_ORDER 1')
    rows=[];choices={'parisc64':'CONFIG_PARISC','openrisc':'CONFIG_OPENRISC','nios2':'CONFIG_NIOS2','microblaze':'CONFIG_MICROBLAZE'}
    for x in j['profiles']:
        arch=x['arch'];profile=x['profile'];assert arch in choices and x['cold_raw_outputs_equal'];base=a.config_root/('cross4_r1_'+arch)/arch/profile;reads=[]
        for phase in ('initial','cold'):
            b=base/phase;c=(b/'.config').read_bytes();ac=(b/'include/config/auto.conf').read_bytes();assert sha(c)==x['config_sha256'] and sha(ac)==x['auto_conf_sha256'];co=parse(c);au=parse(ac)
            for k in KEYS:assert au[k]==co[k] if co[k] not in ('n',None) else au[k] is None
            reads.append((co,au))
        assert reads[0]==reads[1];v=reads[0][1];assert v[choices[arch]]=='y';shift=int(v['CONFIG_PAGE_SHIFT']);page=1<<shift
        if arch=='parisc64':assert v['CONFIG_64BIT']=='y';order=3;task=page<<order;formula='PAGE_SIZE << 3 (64-bit configuration)'
        elif arch=='openrisc':order=0;task=page;formula='PAGE_SIZE << 0'
        elif arch=='nios2':order=1;task=8192;assert task==page<<order;formula='fixed 8192, also matches PAGE_SIZE << 1'
        else:order=1;task=1<<13;assert task==page<<order;formula='1 << 13, also matches PAGE_SIZE << 1'
        rows.append(dict(arch=arch,srcarch=x['srcarch'],profile=profile,config_sha256=x['config_sha256'],auto_conf_sha256=x['auto_conf_sha256'],initial_and_cold_identity_verified=True,selected_auto_conf_values=v,page_shift=shift,page_bytes=page,source_derived_task_order=order,source_derived_task_bytes=task,source_derived_irq_bytes=None,source_derived_exception_bytes=None,source_derived_overflow_bytes=None,source_derived_thread_alignment_bytes=None,task_formula=formula,ordinary_host_guard_bytes=16384,ordinary_host_reserved_bytes=4096,accepted_target_stack=False,actual_target_execution=False))
    assert len(rows)==12 and len({(v['arch'],v['profile']) for v in rows})==12
    out=dict(status='ORIGINAL_CROSS4_CONFIG_TASK_SIZE_METADATA_ONLY',pinned_draft_receipt=PR,original_linux_commit=LINUX,summary=dict(git_blob=git(r),sha256=sha(r)),exact_original_headers=headers,configuration_pairs_verified=12,individual_config_auto_conf_reads=48,rows=rows,scope='Exact pinned evaluated original config pairs and original public thread/page headers only. Task stack size derived, other domains not established here and deliberately null. No target compile/boot/run, actual stack or ABI acceptance, actual register/address/system action, or changes to ordinary guard. Neither lower nor larger source sizes authorize changes to prior gates. No full rewrite claim.',inventory_complete=False,full_rewrite_complete=False)
    a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps([{k:v[k] for k in ('arch','profile','source_derived_task_bytes')} for v in rows]))
if __name__=='__main__':main()
