#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual compiler C layout of pinned internal time records, not kernel runtime or syscall ABI."""
import argparse,hashlib,io,json,os,re,shlex,shutil,subprocess,tarfile,tempfile
from pathlib import Path
import linux_uapi_public_layout_profiles as public
import linux_uapi_syscall_inventory as numeric
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
HEADER_BLOB='9934331c7b86b7fb981c7aec0494ac2f5e72977e'
HEADER_SHA='4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1'
FIELDS={'long_width':'sizeof(long)','pointer_width':'sizeof(void*)','target_BE':'__BYTE_ORDER__==__ORDER_BIG_ENDIAN__',
'timespec64_width':'sizeof(struct timespec64)','timespec64_alignment':'__alignof__(struct timespec64)','tv_sec_width':'sizeof(((struct timespec64*)0)->tv_sec)','tv_nsec_width':'sizeof(((struct timespec64*)0)->tv_nsec)','tv_nsec_offset':'__builtin_offsetof(struct timespec64,tv_nsec)','itimerspec64_width':'sizeof(struct itimerspec64)','itimerspec64_alignment':'__alignof__(struct itimerspec64)','it_value_offset':'__builtin_offsetof(struct itimerspec64,it_value)'}
def program(header):
    b=header.read_bytes()
    if fixed.digest(b)!=HEADER_SHA or fixed.blob(b)!=HEADER_BLOB:raise ValueError('wrong pinned internal time64 header')
    t=b.decode()
    def decl(name):
        a=t.index('struct '+name+' {');z=t.index('\n};',a)+3;return t[a:z]
    typedef=re.search(r'^typedef __s64 time64_t;$',t,re.M)
    if not typedef:raise ValueError('original typedef absent')
    return ('#include <linux/types.h>\n'+typedef.group()+'\n'+decl('timespec64')+'\n'+decl('itimerspec64')+'\n'
            '__attribute__((used,section(".hepta_time"))) const unsigned char layout[] = {\n'+''.join(' '+x+',\n' for x in FIELDS.values())+'};\n').encode()
def prior_profile(root,name):
    base=root/'linux-uapi-public-layout-profiles-20261224';more=root/'linux-uapi-public-layout-reused-targets-20261224'
    d=base
    r=json.loads((base/'report.json').read_bytes())
    if name not in r['profiles']:d=more;r=json.loads((more/'report.json').read_bytes())
    summary=r['profiles'][name];m=json.loads((d/'manifest.json').read_bytes())
    archive=(d/'evidence.tar.xz').read_bytes() if (d/'evidence.tar.xz').exists() else b''.join(p.read_bytes() for p in sorted(d.glob('evidence.tar.xz.part-*')))
    if fixed.digest(archive)!=m['archive_sha256']:raise ValueError('prior actual public layout archive differs')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
        path=name+'/initial/dependencies.json';raw=t.extractfile(path).read()
        if fixed.digest(raw)!=m['members'][path]['sha256']:raise ValueError('prior dependency identity differs')
    return summary,json.loads(raw),fixed.digest((d/'report.json').read_bytes())
def decode(raw,obj,ident):
    if cross.elf_identity(raw)!=ident:raise ValueError('wrong actual target ELF profile')
    out=subprocess.check_output(['readelf','-Wx','.hepta_time',str(obj)]).decode()
    chunks=[]
    for line in out.splitlines():
        s=line.split()
        if s and re.fullmatch(r'0x[0-9a-f]+',s[0]):
            for word in s[1:5]:
                if re.fullmatch(r'[0-9a-f]{2,8}',word) and len(word)%2==0:chunks.append(word)
                else:break
    b=bytes.fromhex(''.join(chunks))
    # s390 ELF may align the containing section to two bytes. Use the actual
    # object symbol extent, never interpret trailing section padding as a field.
    syms=subprocess.check_output(['readelf','-Ws',str(obj)]).decode()
    match=re.findall(r'^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+OBJECT\s+GLOBAL\s+DEFAULT\s+(\d+)\s+layout$',syms,re.M)
    sections=subprocess.check_output(['readelf','-SW',str(obj)]).decode()
    section=re.findall(r'^\s*\[\s*(\d+)\]\s+\.hepta_time\s+PROGBITS\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)\s',sections,re.M)
    if len(match)!=1 or len(section)!=1 or int(match[0][0],16)!=0 or int(match[0][1])!=len(FIELDS) or match[0][2]!=section[0][0] or int(section[0][1],16)!=len(b) or len(b)<len(FIELDS) or any(b[len(FIELDS):]):raise ValueError('invalid actual symbol extent or section padding')
    return dict(zip(FIELDS,b[:len(FIELDS)],strict=True))
def run(validation,header,out,name,tool_path,lib_path):
    public.guard(out.parent);out.mkdir()
    spec=public.physical_profile(name);exp,compiler,machine,cls,endian,flags=spec
    source=program(header);summary,dep,prior=prior_profile(validation,name)
    suffix='' if exp in ('x86_64','i386','arm64','arm','riscv') else '-cross2' if exp in ('powerpc','mips','s390','loongarch') else '-cross3' if exp in ('alpha','sparc64','m68k','parisc','sh','arc') else '-hexagon-v60' if exp=='hexagon' else '-cross4'
    _,rep,rows,headers=numeric.load_export(validation/f'linux-uapi-export-evaluated{suffix}-20261224','hexagon_v60' if exp=='hexagon' else exp)
    index={x['installed_path']:x for x in rows}
    if any(x!=index[x['installed_path']] for x in dep):raise ValueError('original export dependency row mismatch')
    env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    executable=Path(shutil.which(compiler,path=tool_path)).resolve(strict=True)
    if fixed.digest(executable.read_bytes())!=summary['compiler_sha256']:raise ValueError('compiler differs from exact actual public header witness')
    passes=[]
    for name2 in ('initial','cold'):
        a=out/name2;a.mkdir()
        with tempfile.TemporaryDirectory(dir=a) as tmp:
            hdr=Path(tmp)
            for row in dep:
                rel=row['installed_path'];p=hdr/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(headers[rel])
                if fixed.digest(p.read_bytes())!=row['installed_sha256']:raise ValueError('actual restored dependency header mismatch')
            common=[compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(hdr)]
            dm=numeric.execute([*common,'-M','-MT','hepta-time','-x','c','-'],env,source,a/'dep.stderr',60).replace(str(hdr).encode(),b'<HEADERS>')
            (a/'dependencies.mk').write_bytes(dm)
            if any(not x.startswith('<HEADERS>/') or x.removeprefix('<HEADERS>/') not in index for x in shlex.split(dm.decode().replace('\\\n',' ').split(':',1)[1])):raise ValueError('actual internal layout dependency escapes prior header tree')
            obj=a/'layout.o';numeric.execute([*common,'-Werror','-x','c','-c','-','-o',str(obj)],env,source,a/'compile.stderr',60)
            raw=obj.read_bytes();v=decode(raw,obj,(machine,cls,endian,1))
            (a/'values.json').write_bytes(fixed.json_bytes(v))
            passes.append({'elf_sha256':fixed.digest(raw),'values':v,'dependency_sha256':fixed.digest(dm)})
    if passes[0]!=passes[1] or (out/'initial/layout.o').read_bytes()!=(out/'cold/layout.o').read_bytes() or (out/'initial/dependencies.mk').read_bytes()!=(out/'cold/dependencies.mk').read_bytes():raise ValueError('physical cold compiler outputs differ')
    v=passes[0]['values']
    if v['tv_sec_width']!=8 or v['tv_nsec_width']!=v['long_width'] or v['tv_nsec_offset']!=8 or v['itimerspec64_width']!=2*v['timespec64_width'] or v['it_value_offset']!=v['timespec64_width']:raise ValueError('unexpected internal layout relation')
    (out/'source.c').write_bytes(source)
    report={'profile':name,'compiler_sha256':summary['compiler_sha256'],'actual_target_flags':list(flags),'actual_target_elf_identity':[machine,cls,endian,1],
            'pinned_original_header_blob':HEADER_BLOB,'pinned_original_header_sha256':HEADER_SHA,'source_sha256':fixed.digest(source),'prior_public_layout_receipt_sha256':prior,
            'prior_export_tree_sha256':rep['initial']['installed_tree_sha256'],'passes':passes,'cold_equal':True,
            'scope':'compiler layout only; header consumers may not be native kernel configurations; no target execution or runtime'}
    (out/'report.json').write_bytes(fixed.json_bytes(report));public.guard(out.parent)
    print(name,v['timespec64_width'],v['timespec64_alignment'],v['target_BE'])
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--validation',type=Path,required=True);p.add_argument('--header',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',required=True);p.add_argument('--tool-path',required=True);p.add_argument('--lib-path')
    a=p.parse_args();run(a.validation,a.header,a.out,a.profile,a.tool_path,a.lib_path)
