#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual public statfs header layout only; no filesystem queries or syscalls."""
import argparse,json,os,re,shlex,shutil,subprocess,tempfile
from pathlib import Path,PurePosixPath
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_uapi_syscall_inventory as numeric
import linux_uapi_public_layout_profiles as public
import linux_internal_time_layout_target_profiles as previous
TYPES=('statfs','statfs64','compat_statfs64')
SCALARS=('f_type','f_bsize','f_frsize','f_blocks','f_bfree','f_bavail','f_files','f_ffree','f_namelen','f_flags')
def present(pre):
    t=pre.decode('utf-8','strict')
    return [n for n in TYPES if re.search(r'\bstruct\s+'+n+r'\s*\{',t)]
def source(types):
    fields={}
    for t in types:
        def add(name,expr):fields[t+'_'+name]=expr
        add('size',f'sizeof(struct {t})');add('alignment',f'__alignof__(struct {t})')
        for f in (*SCALARS,'f_fsid','f_spare'):
            ty=f'__typeof__(((struct {t}*)0)->{f})'
            add(f+'_width',f'sizeof(((struct {t}*)0)->{f})');add(f+'_offset',f'__builtin_offsetof(struct {t},{f})')
            if f in SCALARS:add(f+'_signed',f'(({ty})-1 < ({ty})0)')
        add('f_spare_count',f'sizeof(((struct {t}*)0)->f_spare)/sizeof(((struct {t}*)0)->f_spare[0])')
        ty=f'__typeof__(((struct {t}*)0)->f_spare[0])'
        add('f_spare_element_signed',f'(({ty})-1 < ({ty})0)')
    return fields,('#include <asm/statfs.h>\n__attribute__((used,section(".hepta_statfs"))) const unsigned char layout[] = {\n'+''.join(' '+v+',\n' for v in fields.values())+'};\n').encode()
def decode(raw,obj,ident,fields):
    if cross.elf_identity(raw)!=ident:raise ValueError('actual ELF target mismatch')
    out=subprocess.check_output(['readelf','-Wx','.hepta_statfs',str(obj)]).decode();chunks=[]
    for line in out.splitlines():
        s=line.split()
        if s and re.fullmatch(r'0x[0-9a-f]+',s[0]):
            for word in s[1:5]:
                if re.fullmatch(r'[0-9a-f]{2,8}',word) and len(word)%2==0:chunks.append(word)
                else:break
    b=bytes.fromhex(''.join(chunks));syms=subprocess.check_output(['readelf','-Ws',str(obj)]).decode()
    match=re.findall(r'^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+OBJECT\s+GLOBAL\s+DEFAULT\s+(\d+)\s+layout$',syms,re.M)
    sec=subprocess.check_output(['readelf','-SW',str(obj)]).decode()
    section=re.findall(r'^\s*\[\s*(\d+)\]\s+\.hepta_statfs\s+PROGBITS\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)\s',sec,re.M)
    if len(match)!=1 or len(section)!=1 or int(match[0][0],16)!=0 or int(match[0][1])!=len(fields) or match[0][2]!=section[0][0] or int(section[0][1],16)!=len(b) or len(b)<len(fields) or any(b[len(fields):]):raise ValueError('actual object symbol extent/padding mismatch')
    return dict(zip(fields,b[:len(fields)],strict=True))
def physical_closure(headers):
    seen=set();todo=['asm/statfs.h']
    while todo:
        name=todo.pop()
        if name in seen:continue
        if name not in headers:raise ValueError('missing original exported root statfs header')
        seen.add(name)
        for raw in re.findall(rb'^\s*#\s*include\s*[<"]([^>"]+)[>"]',headers[name],re.M):
            p=raw.decode();rel=str(PurePosixPath(name).parent/p)
            if p in headers:todo.append(p)
            elif rel in headers:todo.append(rel)
    return sorted(seen)
def run(validation,out,name,tool_path,lib_path):
    public.guard(out.parent);out.mkdir()
    exp,compiler,machine,cls,endian,flags=public.physical_profile(name)
    summary,_,prior=previous.prior_profile(validation,name)
    suffix='' if exp in ('x86_64','i386','arm64','arm','riscv') else '-cross2' if exp in ('powerpc','mips','s390','loongarch') else '-cross3' if exp in ('alpha','sparc64','m68k','parisc','sh','arc') else '-hexagon-v60' if exp=='hexagon' else '-cross4'
    _,rep,rows,headers=numeric.load_export(validation/f'linux-uapi-export-evaluated{suffix}-20261224','hexagon_v60' if exp=='hexagon' else exp)
    index={x['installed_path']:x for x in rows};selected=physical_closure(headers)
    env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    exe=Path(shutil.which(compiler,path=tool_path)).resolve(strict=True)
    if fixed.digest(exe.read_bytes())!=summary['compiler_sha256']:raise ValueError('compiler differs from exact prior actual public layout witness')
    results=[]
    for run in ('initial','cold'):
        a=out/run;a.mkdir()
        with tempfile.TemporaryDirectory(dir=a) as tmp:
            hdr=Path(tmp)
            for rel in selected:
                p=hdr/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(headers[rel])
                if fixed.digest(p.read_bytes())!=index[rel]['installed_sha256']:raise ValueError('restored archived header differs')
            common=[compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(hdr)]
            pre=numeric.execute([*common,'-E','-P','-x','c','-'],env,b'#include <asm/statfs.h>\n',a/'pre.stderr',60)
            types=present(pre)
            if 'statfs' not in types:raise ValueError('public statfs definition absent')
            (a/'preprocessed.c').write_bytes(pre)
            fields,code=source(types);(a/'layout.c').write_bytes(code)
            dep=numeric.execute([*common,'-M','-MT','hepta-statfs','-x','c','-'],env,code,a/'dep.stderr',60).replace(str(hdr).encode(),b'<HEADERS>')
            (a/'dependencies.mk').write_bytes(dep);actual=[]
            for p in shlex.split(dep.decode().replace('\\\n',' ').split(':',1)[1]):
                if not p.startswith('<HEADERS>/') or p.removeprefix('<HEADERS>/') not in selected:raise ValueError('actual dependency outside restored archive closure')
                actual.append(index[p.removeprefix('<HEADERS>/')])
            (a/'dependencies.json').write_bytes(fixed.json_bytes(actual))
            obj=a/'layout.o';numeric.execute([*common,'-Werror','-x','c','-c','-','-o',str(obj)],env,code,a/'compile.stderr',60)
            raw=obj.read_bytes();v=decode(raw,obj,(machine,cls,endian,1),fields)
            (a/'values.json').write_bytes(fixed.json_bytes(v))
            results.append({'active_types':types,'not_defined_types':[x for x in TYPES if x not in types],'field_count':len(v),'values':v,'object_sha256':fixed.digest(raw),'preprocessed_sha256':fixed.digest(pre),'source_sha256':fixed.digest(code),'dependencies_sha256':fixed.digest((a/'dependencies.json').read_bytes())})
    if results[0]!=results[1] or any((out/'initial'/p).read_bytes()!=(out/'cold'/p).read_bytes() for p in ('layout.o','preprocessed.c','layout.c','dependencies.mk','dependencies.json','values.json')):raise ValueError('physical cold raw target layout results differ')
    report={'profile':name,'actual_target_elf_identity':[machine,cls,endian,1],'compiler_sha256':summary['compiler_sha256'],'actual_target_flags':list(flags),'prior_public_target_layout_receipt_sha256':prior,'prior_export_installed_tree_sha256':rep['initial']['installed_tree_sha256'],'passes':results,'cold_equal':True,
            'scope':'public target header type/layout definition and scalar signedness only; no FS query, actual device, syscall/dispatch or target execution'}
    (out/'report.json').write_bytes(fixed.json_bytes(report));public.guard(out.parent);print(name,results[0]['active_types'],results[0]['field_count'])
def check_absent(validation,prior_path,out,name,tool_path,lib_path):
    public.guard(out.parent);out.mkdir()
    old=json.loads(prior_path.read_bytes())
    if old['profile']!=name or old['passes'][0]['not_defined_types']!=['compat_statfs64']:raise ValueError('no actual absent type in prior report')
    exp,compiler,machine,cls,endian,flags=public.physical_profile(name)
    suffix='-cross2'
    _,rep,rows,headers=numeric.load_export(validation/f'linux-uapi-export-evaluated{suffix}-20261224',exp)
    index={r['installed_path']:r for r in rows}
    env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    exe=Path(shutil.which(compiler,path=tool_path)).resolve(strict=True)
    if fixed.digest(exe.read_bytes())!=old['compiler_sha256']:raise ValueError('wrong actual compiler')
    with tempfile.TemporaryDirectory(dir=out) as td:
        hdr=Path(td)
        for rel in physical_closure(headers):
            p=hdr/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(headers[rel])
            if fixed.digest(p.read_bytes())!=index[rel]['installed_sha256']:raise ValueError('actual archive header mismatch')
        inp=b'#include <asm/statfs.h>\nconst unsigned long absent = sizeof(struct compat_statfs64);\n'
        (out/'absent.c').write_bytes(inp)
        obj=out/'absent.o'
        p=subprocess.run([compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(hdr),'-Werror','-x','c','-c','-','-o',str(obj)],env=env,input=inp,capture_output=True,timeout=30)
        if p.returncode==0 or obj.exists() or b'compat_statfs64' not in p.stderr:raise ValueError('actual absent public type not rejected')
        stderr=p.stderr.replace(str(hdr).encode(),b'<HEADERS>').replace(str(out).encode(),b'<OUT>')
        (out/'stderr.txt').write_bytes(stderr)
        r={'profile':name,'attempted_type':'struct compat_statfs64','actual_exit':p.returncode,'stderr_sha256':fixed.digest(stderr),'source_sha256':fixed.digest(inp),'actual_compiler_sha256':old['compiler_sha256'],'no_object':True,'scope':'active public exported header type absent in tested compiler flags, no kernel internal compat claim'}
        (out/'report.json').write_bytes(fixed.json_bytes(r))
        print(name,p.returncode)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--validation',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',required=True);p.add_argument('--tool-path',required=True);p.add_argument('--lib-path');p.add_argument('--check-absent',type=Path);a=p.parse_args()
    if a.check_absent:check_absent(a.validation,a.check_absent,a.out,a.profile,a.tool_path,a.lib_path)
    else:run(a.validation,a.out,a.profile,a.tool_path,a.lib_path)
