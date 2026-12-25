#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only original Linux stack size metadata for fixed evaluated configurations.
No target compile, execution, stack admission, or ordinary gate change.
"""
import argparse,hashlib,json,re
from pathlib import Path
LINUX='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
PH='3615829ba05c6e4ee717e147766ed9ff97ec1c88'
SUMMARIES={'x86':'5938da9552ccca5d43edb28b02d34df1d49797b0','cross':'5c3e751e3036b2550e4499e48d91fc3be719746a'}
HEADERS={
'arch/x86/include/asm/page_32_types.h':'623f1e9f493edeec9fb2b402ac0552ed2565de9c',
'arch/x86/include/asm/page_64_types.h':'7400dab373fe73a81b13c0c3dfc9c5dd457b0588',
'arch/x86/include/asm/page_types.h':'3e0801a0f7823b971a535efe56663d4bfef99f20',
'include/vdso/page.h':'bc47186c07fc9c97c6a8286256dd7e4b3b923c8f',
'arch/arm64/include/asm/memory.h':'a2b7a33966ff1dfae2ff8f30d821b7e3142d0341',
'arch/arm64/include/asm/page-def.h':'d402e08442ee24685582b49a01bdbc61d2b6da5e',
'arch/riscv/include/asm/thread_info.h':'55019fdfa9ecaab5d6d872df49a70e1c674dc2df',
'arch/riscv/include/asm/page.h':'709a36fb432343605dffc638c71f91f6ba3ee581',
'include/linux/sizes.h':'f1f1a055b0471fff4e33927069907b5df68e2a6c'}
KEYS=['CONFIG_64BIT','CONFIG_X86_32','CONFIG_X86_64','CONFIG_ARM64','CONFIG_RISCV','CONFIG_PAGE_SHIFT','CONFIG_KASAN','CONFIG_KASAN_GENERIC','CONFIG_KASAN_SW_TAGS','CONFIG_KASAN_HW_TAGS','CONFIG_VMAP_STACK','CONFIG_THREAD_SIZE_ORDER']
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
    ap=argparse.ArgumentParser();ap.add_argument('--x86-summary',type=Path,required=True);ap.add_argument('--cross-summary',type=Path,required=True);ap.add_argument('--config-root',type=Path,required=True);ap.add_argument('--headers',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();header_records={};values={}
    for path,bid in HEADERS.items():
        b=(a.headers/path).read_bytes();assert git(b)==bid;header_records[path]=dict(git_blob=bid,sha256=sha(b),bytes=len(b));values[path]=b.decode()
    # Validate exact original source formula strings, not a compiler or runtime.
    def require(path,*needles):
        text=re.sub(r'\s+',' ',values[path]);assert all(re.sub(r'\s+',' ',s) in text for s in needles)
    require('include/vdso/page.h','#define PAGE_SHIFT CONFIG_PAGE_SHIFT','#define PAGE_SIZE (_AC(1,UL) << CONFIG_PAGE_SHIFT)')
    require('arch/x86/include/asm/page_types.h','#include <vdso/page.h>')
    require('arch/x86/include/asm/page_32_types.h','#define THREAD_SIZE_ORDER 1','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)','#define IRQ_STACK_SIZE THREAD_SIZE')
    require('arch/x86/include/asm/page_64_types.h','#ifdef CONFIG_KASAN #define KASAN_STACK_ORDER 1 #else #define KASAN_STACK_ORDER 0 #endif','#define THREAD_SIZE_ORDER (2 + KASAN_STACK_ORDER)','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)','#define EXCEPTION_STACK_ORDER (1 + KASAN_STACK_ORDER)','#define EXCEPTION_STKSZ (PAGE_SIZE << EXCEPTION_STACK_ORDER)','#define IRQ_STACK_ORDER (2 + KASAN_STACK_ORDER)','#define IRQ_STACK_SIZE (PAGE_SIZE << IRQ_STACK_ORDER)')
    require('arch/arm64/include/asm/page-def.h','#include <vdso/page.h>');require('arch/arm64/include/asm/memory.h','#include <asm/page-def.h>','#if defined(CONFIG_KASAN_GENERIC) || defined(CONFIG_KASAN_SW_TAGS)','#define KASAN_THREAD_SHIFT 1 #else #define KASAN_THREAD_SHIFT 0','#define MIN_THREAD_SHIFT (14 + KASAN_THREAD_SHIFT)','#if (MIN_THREAD_SHIFT < PAGE_SHIFT) #define THREAD_SHIFT PAGE_SHIFT #else #define THREAD_SHIFT MIN_THREAD_SHIFT','#define THREAD_SIZE (UL(1) << THREAD_SHIFT)','#define THREAD_ALIGN (2 * THREAD_SIZE)','#define IRQ_STACK_SIZE THREAD_SIZE','#define OVERFLOW_STACK_SIZE SZ_4K')
    require('arch/riscv/include/asm/page.h','#include <vdso/page.h>');require('arch/riscv/include/asm/thread_info.h','#ifdef CONFIG_KASAN #define KASAN_STACK_ORDER 1 #else #define KASAN_STACK_ORDER 0 #endif','#define THREAD_SIZE_ORDER (CONFIG_THREAD_SIZE_ORDER + KASAN_STACK_ORDER)','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)','#ifdef CONFIG_VMAP_STACK #define THREAD_ALIGN (2 * THREAD_SIZE) #else #define THREAD_ALIGN THREAD_SIZE','#define OVERFLOW_STACK_SIZE SZ_4K','#define IRQ_STACK_SIZE THREAD_SIZE')
    require('include/linux/sizes.h','#define SZ_4K 0x00001000')
    receipts={};rows=[]
    for kind,path in [('x86',a.x86_summary),('cross',a.cross_summary)]:
        b=path.read_bytes();assert git(b)==SUMMARIES[kind];j=json.loads(b);assert j['linux_commit']==LINUX and not j['inventory_complete'] and not j['full_rewrite_complete'];receipts[kind]=dict(git_blob=git(b),sha256=sha(b));profiles=j['evaluated_profiles'] if kind=='x86' else j['profiles']
        for row in profiles:
            arch=row['arch'];profile=row['profile'];assert row['cold_raw_outputs_equal'];assert arch in ('x86_64','i386','arm64','riscv');base=a.config_root/(('gate_r2_' if kind=='x86' else 'cross_r1_')+arch)/arch/profile;reads=[]
            for stage in ('initial','cold'):
                d=base/stage;config=(d/'.config').read_bytes();auto=(d/'include/config/auto.conf').read_bytes();assert sha(config)==row['config_sha256'] and sha(auto)==row['auto_conf_sha256'];f=parse(config);g=parse(auto)
                for k in KEYS:assert g[k]==f[k] if f[k] not in ('n',None) else g[k] is None,(arch,profile,k,f[k],g[k])
                reads.append(dict(stage=stage,config_sha256=sha(config),auto_conf_sha256=sha(auto)))
            assert len(reads)==2 and reads[0]['config_sha256']==reads[1]['config_sha256'] and reads[0]['auto_conf_sha256']==reads[1]['auto_conf_sha256']
            v=g;page_shift=int(v['CONFIG_PAGE_SHIFT']);page=1<<page_shift;mode=int(v['CONFIG_64BIT']=='y');assert page_shift==12
            if arch=='i386':assert v['CONFIG_X86_32']=='y' and not mode;order=1;task=page<<order;irq=task;exception=None;overflow=None;align=None;kasan=None
            elif arch=='x86_64':assert v['CONFIG_X86_64']=='y' and mode;kasan=int(v['CONFIG_KASAN']=='y');order=2+kasan;task=page<<order;irq=task;exception=page<<(1+kasan);overflow=None;align=None
            elif arch=='arm64':assert v['CONFIG_ARM64']=='y' and mode;kasan=int(v['CONFIG_KASAN_GENERIC']=='y' or v['CONFIG_KASAN_SW_TAGS']=='y');thread_shift=max(14+kasan,page_shift);order=thread_shift-page_shift;task=1<<thread_shift;irq=task;exception=None;overflow=4096;align=2*task
            else:assert v['CONFIG_RISCV']=='y' and mode;kasan=int(v['CONFIG_KASAN']=='y');order=int(v['CONFIG_THREAD_SIZE_ORDER'])+kasan;task=page<<order;irq=task;exception=None;overflow=4096;align=2*task if v['CONFIG_VMAP_STACK']=='y' else task
            rows.append(dict(arch=arch,profile=profile,config_sha256=row['config_sha256'],auto_conf_sha256=row['auto_conf_sha256'],initial_and_cold_identity_verified=True,selected_auto_conf_values=v,page_shift=page_shift,page_bytes=page,thread_order=order,kasan_extra_order_or_shift=kasan,source_derived_task_bytes=task,source_derived_irq_bytes=irq,source_derived_exception_bytes=exception,source_derived_overflow_bytes=overflow,source_derived_thread_alignment_bytes=align,ordinary_host_guard_bytes=16384,ordinary_host_reserved_bytes=4096,actual_target_execution=False,accepted_target_stack=False))
    assert len(rows)==12 and len({(v['arch'],v['profile']) for v in rows})==12
    out=dict(status='ORIGINAL_CONFIG_STATIC_STACK_SIZE_CROSSWALK_ONLY',original_linux_commit=LINUX,pinned_draft_receipt_head=PH,summary_receipts=receipts,exact_original_headers=header_records,configuration_pairs_verified=len(rows),individual_config_auto_conf_reads=4*len(rows),rows=rows,scope='Read-only metadata from exact stock evaluated .config and auto.conf (initial and cold), and nine exact original Linux public headers. Only stack size/alignment formula values are derived; no target compile, boot, execution, admission, stack failure inference, or ordinary guard relaxation. Null means not established by the selected formula, not zero. Actual kernel callers, reserve, exception nesting and architecture completeness remain separate gates. Original x86-32 user-mode C ABI evidence does not prove native kernel stack behavior.',inventory_complete=False,full_rewrite_complete=False)
    a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps([{k:v[k] for k in ('arch','profile','source_derived_task_bytes','source_derived_irq_bytes','source_derived_exception_bytes','source_derived_overflow_bytes')} for v in rows]))
if __name__=='__main__':main()
