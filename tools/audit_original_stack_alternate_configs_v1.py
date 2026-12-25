#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only public stack-size macros for six locked original alternate configs."""
import argparse, hashlib, json, pathlib, re
P=pathlib.Path
PIN='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
HEAD='3615829ba05c6e4ee717e147766ed9ff97ec1c88'
KEYS=['CONFIG_64BIT','CONFIG_32BIT','CONFIG_RISCV','CONFIG_MIPS','CONFIG_SPARC32','CONFIG_PPC32','CONFIG_PPC64','CONFIG_UML','CONFIG_X86_32','CONFIG_CPU_BIG_ENDIAN','CONFIG_CPU_LITTLE_ENDIAN','CONFIG_PAGE_SHIFT','CONFIG_PAGE_SIZE_4KB','CONFIG_PAGE_SIZE_8KB','CONFIG_PAGE_SIZE_16KB','CONFIG_PAGE_SIZE_32KB','CONFIG_PAGE_SIZE_64KB','CONFIG_KASAN','CONFIG_VMAP_STACK','CONFIG_THREAD_SIZE_ORDER','CONFIG_THREAD_SHIFT','CONFIG_KERNEL_STACK_ORDER']
ROWS=[('rv32','rv32',None,'rv32-explicit-replay',32,'little','rv32_defconfig'),
      ('mips64le','mips64',None,'mips64-explicit-replay-r2',64,'little','loongson3_defconfig'),
      ('sparc32','sparc32',None,'sparc32-explicit-replay',32,'big','sparc32 v8 explicit'),
      ('ppc32be','ppc','32','ppc32be-explicit-replay',32,'big','ppc44x_defconfig'),
      ('ppc64be','ppc','64','ppc64be-explicit-replay',64,'big','ppc64_defconfig'),
      ('um_i386','um-i386',None,'um-i386-explicit-replay-r2',32,'little','UML SUBARCH=i386')]
# These labels have no independently joined exact alternate kernel config in
# this audit. An ABI/header-only claim is not a kernel-config identity.
UNJOINED=['loongarch32','mips_n32','mips_o32','mips_n32_be','mips_n64_be','mips_o32_be','arm_oabi_header','arm_thumb_eabi_header','powerpc32_le','s39031_header','um_x32_header']
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def checked(raw,lock):assert (sha(raw),blob(raw))==(lock['sha256'],lock['blob']);return raw
def parse_config(raw):
    out={}
    for line in raw.decode().splitlines():
        ma=re.fullmatch(r'(CONFIG_[^=]+)=(.*)',line)
        mn=re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set',line)
        if ma:k,v=ma.groups()
        elif mn:k,v=mn[1],'n'
        else:continue
        assert k not in out;out[k]=v
    return out
def need(s,*clauses):
    normalized=' '.join(s.split())
    for x in clauses:assert ' '.join(x.split()) in normalized,x
def sizes(profile,m):
    y=lambda k:m.get(k)=='y'
    page_shift=int(m['CONFIG_PAGE_SHIFT']);assert 0<page_shift<31
    page=1<<page_shift;align=irq=overflow=None;order=None
    if profile=='rv32':
        assert y('CONFIG_RISCV') and y('CONFIG_32BIT') and not y('CONFIG_64BIT')
        order=int(m['CONFIG_THREAD_SIZE_ORDER'])+int(y('CONFIG_KASAN'));task=page<<order;align=2*task if y('CONFIG_VMAP_STACK') else task;irq=task;overflow=4096
        formula='PAGE_SIZE << (CONFIG_THREAD_SIZE_ORDER + KASAN_STACK_ORDER); KASAN_STACK_ORDER=1 iff CONFIG_KASAN defined; THREAD_ALIGN=2*THREAD_SIZE iff VMAP_STACK; IRQ_STACK_SIZE=THREAD_SIZE, OVERFLOW_STACK_SIZE=SZ_4K'
    elif profile=='mips64le':
        assert y('CONFIG_MIPS') and y('CONFIG_64BIT') and y('CONFIG_CPU_LITTLE_ENDIAN')
        options=[k for k in (4,8,16,32,64) if y('CONFIG_PAGE_SIZE_%dKB'%k)];assert len(options)==1 and page==options[0]*1024
        order={4:2,8:1,16:0,32:0,64:0}[options[0]];task=page<<order;formula='CONFIG_64BIT and explicit CONFIG_PAGE_SIZE_NKB branch: THREAD_SIZE=PAGE_SIZE << THREAD_SIZE_ORDER'
    elif profile=='sparc32':
        assert y('CONFIG_SPARC32') and not y('CONFIG_64BIT') and y('CONFIG_CPU_BIG_ENDIAN');order=1;task=2*page;formula='SPARC v8 32-bit original thread_info_32.h: THREAD_SIZE=2*PAGE_SIZE'
    elif profile.startswith('ppc'):
        assert y('CONFIG_PPC64' if profile=='ppc64be' else 'CONFIG_PPC32') and y('CONFIG_CPU_BIG_ENDIAN')
        assert y('CONFIG_64BIT')==(profile=='ppc64be')
        sh=int(m['CONFIG_THREAD_SHIFT']);mn=sh+int(y('CONFIG_KASAN') and sh<15);shift=max(mn,page_shift) if y('CONFIG_VMAP_STACK') else mn
        task=1<<shift;align=2*task if y('CONFIG_VMAP_STACK') else task
        # Do not derive allocation order, actual backing or usable stack.
        formula='MIN_THREAD_SHIFT=CONFIG_THREAD_SHIFT+(KASAN && CONFIG_THREAD_SHIFT<15); THREAD_SHIFT=PAGE_SHIFT only if VMAP_STACK and MIN_THREAD_SHIFT<PAGE_SHIFT; THREAD_SIZE=1<<THREAD_SHIFT; THREAD_ALIGN=2*THREAD_SIZE iff VMAP_STACK'
    else:
        assert profile=='um_i386' and y('CONFIG_UML') and y('CONFIG_X86_32') and not y('CONFIG_64BIT')
        order=int(m['CONFIG_KERNEL_STACK_ORDER']);task=page<<order;formula='THREAD_SIZE=(1<<CONFIG_KERNEL_STACK_ORDER)*PAGE_SIZE'
    return dict(source_derived_page_bytes=page,source_derived_thread_formula_order=order,source_derived_task_bytes=task,source_derived_thread_alignment_bytes=align,source_derived_irq_bytes=irq,source_derived_overflow_bytes=overflow,source_derived_exception_bytes=None,formula=formula,actual_usable_stack_bytes=None)
def main():
    ap=argparse.ArgumentParser()
    for n in ['lock','receipt-root','headers','config-root','report']:ap.add_argument('--'+n,required=True,type=P)
    a=ap.parse_args();lock=json.loads(a.lock.read_bytes());assert lock['pinned_draft_receipt_head']==HEAD and lock['original_linux_commit']==PIN
    hh={x['path']:checked((a.headers/x['path']).read_bytes(),x).decode() for x in lock['original_headers']}
    def h(arch,name='thread_info.h'):return hh['arch/'+arch+'/include/asm/'+name]
    need(hh['include/vdso/page.h'],'#define PAGE_SHIFT CONFIG_PAGE_SHIFT','#define PAGE_SIZE (_AC(1,UL) << CONFIG_PAGE_SHIFT)')
    need(hh['include/linux/sizes.h'],'#define SZ_4K 0x00001000')
    for key in ('riscv','mips','powerpc','um'):need(h(key,'page.h'),'#include <vdso/page.h>')
    need(h('riscv'),'#ifdef CONFIG_KASAN #define KASAN_STACK_ORDER 1 #else #define KASAN_STACK_ORDER 0 #endif','#define THREAD_SIZE_ORDER (CONFIG_THREAD_SIZE_ORDER + KASAN_STACK_ORDER)','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)','#ifdef CONFIG_VMAP_STACK #define THREAD_ALIGN (2 * THREAD_SIZE) #else #define THREAD_ALIGN THREAD_SIZE #endif','#define OVERFLOW_STACK_SIZE SZ_4K','#define IRQ_STACK_SIZE THREAD_SIZE')
    need(h('mips'),'#if defined(CONFIG_PAGE_SIZE_4KB) && defined(CONFIG_64BIT) #define THREAD_SIZE_ORDER (2) #endif','#ifdef CONFIG_PAGE_SIZE_8KB #define THREAD_SIZE_ORDER (1) #endif','#ifdef CONFIG_PAGE_SIZE_16KB #define THREAD_SIZE_ORDER (0) #endif','#ifdef CONFIG_PAGE_SIZE_32KB #define THREAD_SIZE_ORDER (0) #endif','#ifdef CONFIG_PAGE_SIZE_64KB #define THREAD_SIZE_ORDER (0) #endif','#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')
    need(h('sparc'),'#if defined(__sparc__) && defined(__arch64__) #include <asm/thread_info_64.h> #else #include <asm/thread_info_32.h> #endif')
    need(h('sparc','page.h'),'#if defined(__sparc__) && defined(__arch64__) #include <asm/page_64.h> #else #include <asm/page_32.h> #endif')
    need(h('sparc','page_32.h'),'#include <vdso/page.h>');need(h('sparc','thread_info_32.h'),'#define THREAD_SIZE_ORDER 1','#define THREAD_SIZE (2 * PAGE_SIZE)')
    need(h('powerpc'),'#if defined(CONFIG_KASAN) && CONFIG_THREAD_SHIFT < 15 #define MIN_THREAD_SHIFT (CONFIG_THREAD_SHIFT + 1) #else #define MIN_THREAD_SHIFT CONFIG_THREAD_SHIFT #endif','#if defined(CONFIG_VMAP_STACK) && MIN_THREAD_SHIFT < PAGE_SHIFT #define THREAD_SHIFT PAGE_SHIFT #else #define THREAD_SHIFT MIN_THREAD_SHIFT #endif','#define THREAD_SIZE (1 << THREAD_SHIFT)','#ifdef CONFIG_VMAP_STACK #define THREAD_ALIGN_SHIFT (THREAD_SHIFT + 1) #else #define THREAD_ALIGN_SHIFT THREAD_SHIFT #endif','#define THREAD_ALIGN (1 << THREAD_ALIGN_SHIFT)')
    need(h('um'),'#define THREAD_SIZE_ORDER CONFIG_KERNEL_STACK_ORDER','#define THREAD_SIZE ((1 << CONFIG_KERNEL_STACK_ORDER) * PAGE_SIZE)')
    receipts={x['x']:json.loads(checked((a.receipt_root/x['path']).read_bytes(),x)) for x in lock['explicit_reports']}
    out=[]
    for profile,label,sub,dirname,bits,endian,target in ROWS:
        r=receipts[label] if sub is None else receipts[label][sub]
        base=dict(profile=profile,report_label=label,report_subkey=sub,original_target=target,bits=bits,endian=endian,config_directory=dirname)
        try:
            assert r['linux_commit']==PIN and r['independent_raw_equal'] is True and not r['inventory_complete'] and not r['full_rewrite_complete'];assert len(r['passes'])==2
            raw=[];maps=[];seen=[]
            for name,p in zip(('initial','cold'),r['passes']):
                assert all(c['exit_code']==0 for c in p['commands'])
                b=a.config_root/dirname/name;x=(b/'.config').read_bytes();z=(b/'include/config/auto.conf').read_bytes()
                assert sha(x)==p['config_sha256'] and sha(z)==p['auto_conf_sha256']
                m=parse_config(x);auto=parse_config(z)
                for k in KEYS:assert (m[k] if m.get(k) not in (None,'n') else None)==auto.get(k),k
                raw.append((x,z));maps.append(m);seen.append(dict(pass_label=name,config_sha256=sha(x),auto_conf_sha256=sha(z)))
            assert raw[0]==raw[1]
            assert maps[0]==maps[1]
            # resolved target metadata for sparse SPARC/UML reports is a named
            # profile + original prior explicit target probe, not host mode.
            for p in r['passes']:
                if 'resolved_bits' in p:assert p['resolved_bits']==bits and p['resolved_endian']==endian
                elif profile=='um_i386':assert p['target_probe']['bits']==bits and p['target_probe']['endian']==endian
                elif profile=='sparc32':assert '-m32' in p['target_probe']['compile_argv'] and '-mcpu=v8' in p['target_probe']['compile_argv'] and 'elf32_sparc' in p['target_probe']['link_argv']
                else:raise AssertionError('unbound target')
            out.append(dict(**base,status='LOCKED_STATIC_MACRO_VALUES_ONLY',config_pairs=seen,defined_config_values={k:maps[0].get(k) for k in KEYS},**sizes(profile,maps[0])))
        except (AssertionError,FileNotFoundError,KeyError) as e:
            out.append(dict(**base,status='HOLD_UNVERIFIED_CONFIG_OR_METADATA',reason=str(e),source_derived_task_bytes=None,source_derived_page_bytes=None,actual_usable_stack_bytes=None))
    result=dict(status='ORIGINAL_ALTERNATE_CONFIG_STATIC_STACK_METADATA_ONLY',pinned_draft_receipt_head=HEAD,original_linux_commit=PIN,explicit_profiles_checked=len(out),locked_profiles=sum(x['status']=='LOCKED_STATIC_MACRO_VALUES_ONLY' for x in out),individual_config_auto_conf_reads=4*sum(x['status']=='LOCKED_STATIC_MACRO_VALUES_ONLY' for x in out),exact_original_headers=lock['original_headers'],exact_remote_reports=lock['explicit_reports'],rows=out,unjoined_abi_labels=[dict(profile=p,status='NOT_JOINED_TO_EXACT_ALTERNATE_KERNEL_CONFIG_IN_THIS_AUDIT',source_derived_task_bytes=None) for p in UNJOINED],scope='Read-only static public metadata, six named alternate config pairs only; not stock profiles, ABI-header-only evidence does not establish alternative kernel stack geometry. Null not established. No build, boot, actual stack validation, kernel runtime, gate relaxation or full rewrite.',target_compiles=0,live_kernel_calls=0,ordinary_gate_changed=False,inventory_complete=False,full_rewrite_complete=False)
    a.report.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps([(x['profile'],x['status'],x['source_derived_task_bytes']) for x in out]))
if __name__=='__main__':main()
