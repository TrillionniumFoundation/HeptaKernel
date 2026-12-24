#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual compiled public UAPI scalar/time/statx layouts, no runtime or device operations."""
import argparse,json,os,re,shlex,shutil,struct,subprocess,tempfile
from pathlib import Path
import linux_uapi_syscall_inventory as numeric
import linux_uapi_syscall_alt_profiles as alt
import linux_uapi_syscall_reused_target_profiles as reused
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
FIELDS={}
def add(name,expr):FIELDS[name]=expr
for name,kind in (('long','long'),('pointer','void *'),('kernel_long','__kernel_long_t'),('kernel_ulong','__kernel_ulong_t'),('daddr','__kernel_daddr_t'),('ino','__kernel_ino_t'),('off','__kernel_off_t'),('loff','__kernel_loff_t'),('size','__kernel_size_t'),('ssize','__kernel_ssize_t'),('old_time','__kernel_old_time_t'),('time64','__kernel_time64_t'),('clock','__kernel_clock_t'),('suseconds','__kernel_suseconds_t')):
    add(name+'_width',f'sizeof({kind})')
    if name not in ('pointer',):add(name+'_signed',f'(({kind})-1 < ({kind})0)')
    add(name+'_alignment',f'__alignof__({kind})')
add('target_BE','__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__')
add('arch_old_timeval_override','ACTUAL_ARCH_OVERRIDE')
for name,kind,fields in (
    ('old_timeval','__kernel_old_timeval',('tv_sec','tv_usec')),
    ('old_timespec','__kernel_old_timespec',('tv_sec','tv_nsec')),
    ('timespec','__kernel_timespec',('tv_sec','tv_nsec')),
    ('sock_timeval','__kernel_sock_timeval',('tv_sec','tv_usec')),
    ('old_itimerval','__kernel_old_itimerval',('it_interval','it_value')),
    ('itimerspec','__kernel_itimerspec',('it_interval','it_value')),
    ('statx_timestamp','statx_timestamp',('tv_sec','tv_nsec')),
    ('statx','statx',('stx_mask','stx_size','stx_blocks','stx_atime','stx_btime','stx_ctime','stx_mtime','stx_mnt_id')),
    ):
    add(name+'_width',f'sizeof(struct {kind})')
    add(name+'_alignment',f'__alignof__(struct {kind})')
    for f in fields:
        add(name+'_'+f+'_width',f'sizeof(((struct {kind}*)0)->{f})')
        add(name+'_'+f+'_offset',f'__builtin_offsetof(struct {kind},{f})')
SOURCE=('#include <linux/types.h>\n#ifdef __kernel_old_timeval\n#define ACTUAL_ARCH_OVERRIDE 1\n#else\n#define ACTUAL_ARCH_OVERRIDE 0\n#endif\n#include <linux/time_types.h>\n#include <linux/stat.h>\n'
        '_Static_assert(sizeof(unsigned long long)==8,"wire constant width");\n'
        '__attribute__((used,section(".hepta_abi"))) const unsigned long long layouts[] = {\n'+
        ''.join(f' (unsigned long long)({expr}),\n' for expr in FIELDS.values())+'};\n').encode()

def physical_profile(name):
    if name=="loongarch32_llvm_header":return ("loongarch","clang",258,1,1,("--target=loongarch32-linux-gnu","-mabi=ilp32s"))
    if name in reused.ALT:return reused.ALT[name]
    if name in alt.ALT:return alt.ALT[name]
    return numeric.profile(name)
def guard(root):
    stat=os.statvfs(root)
    if stat.f_bavail*stat.f_frsize<5*1024**3 or stat.f_favail<70000:raise ValueError('shared resource floor')
def values(raw,path,ident):
    if cross.elf_identity(raw)!=ident:raise ValueError('actual ELF class/machine/endian mismatch')
    read=subprocess.check_output(['readelf','-Wx','.hepta_abi',str(path)]).decode()
    chunks=[]
    for line in read.splitlines():
        tok=line.split()
        if tok and re.fullmatch(r'0x[0-9a-f]+',tok[0]):
            for v in tok[1:5]:
                if re.fullmatch(r'[0-9a-f]{8}',v):chunks.append(v)
                else:break
    data=bytes.fromhex(''.join(chunks))
    if len(data)!=8*len(FIELDS):raise ValueError('wrong ELF field section length')
    reloc=subprocess.check_output(['readelf','-Wr',str(path)]).decode()
    if 'rel.hepta_abi' in reloc or 'rela.hepta_abi' in reloc:raise ValueError('constants contain relocations')
    fmt='<' if ident[2]==1 else '>'
    return dict(zip(FIELDS,struct.unpack(fmt+str(len(FIELDS))+'Q',data),strict=True))
def evaluate(headers,rows,root,spec,env):
    root.mkdir();(root/'home').mkdir()
    exp,compiler,machine,cls,endian,flags=spec
    env={**env,'HOME':str(root/'home')}
    with tempfile.TemporaryDirectory(prefix='headers-',dir=root) as tmp:
        hdr=Path(tmp)
        for name,raw in headers.items():
            p=hdr/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        restored={p.relative_to(hdr).as_posix():fixed.digest(p.read_bytes()) for p in hdr.rglob('*') if p.is_file()}
        if restored!={p:fixed.digest(b) for p,b in headers.items()}:raise ValueError('actual physical restored header identity differs')
        guard(root)
        common=[compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(hdr)]
        deps=numeric.execute([*common,'-M','-MT','hepta-abi','-x','c','-'],env,SOURCE,root/'dep.stderr',60)
        dep=deps.replace(str(hdr).encode(),b'<HEADERS>')
        text=dep.decode().replace('\\\n',' ')
        if not text.startswith('hepta-abi:'):raise ValueError('dependency roster missing')
        indexed={r['installed_path']:r for r in rows};used=[]
        for token in shlex.split(text.split(':',1)[1]):
            if not token.startswith('<HEADERS>/'):raise ValueError('dependency escaped prior exported header tree')
            rel=token.removeprefix('<HEADERS>/')
            if rel not in headers or any(r['installed_path']==rel for r in used):raise ValueError('missing or duplicate dependency')
            used.append(indexed[rel])
        (root/'dependencies.json').write_bytes(fixed.json_bytes(used));(root/'dependencies.mk').write_bytes(dep)
        (root/'layout.c').write_bytes(SOURCE)
        obj=root/'layout.o'
        numeric.execute([*common,'-Werror','-x','c','-c','-','-o',str(obj)],env,SOURCE,root/'compile.stderr',60)
        raw=obj.read_bytes()
        result=values(raw,obj,(machine,cls,endian,1))
        if result['target_BE']!=int(endian==2) or result['statx_width']!=256 or result['timespec_width']!=16 or result['kernel_long_width'] not in (4,8):raise ValueError('public fundamental layout constraints differ')
        (root/'values.json').write_bytes(fixed.json_bytes(result))
        return {'values':result,'elf_identity':[machine,cls,endian,1],'elf_sha256':fixed.digest(raw),'dependency_sha256':fixed.digest((root/'dependencies.json').read_bytes()),'dependency_count':len(used)}
def run(evidence,out,name,tool_path,lib_path,alternate_pin=None):
    guard(out.parent);out.mkdir()
    spec=physical_profile(name);exp,compiler,*_=spec
    _,prior,rows,headers=numeric.load_export(evidence,('hexagon_v60' if exp=='hexagon' else exp))
    env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC','PYTHONDONTWRITEBYTECODE':'1'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    executable=Path(shutil.which(compiler,path=tool_path)).resolve(strict=True)
    prior_tool=prior['target_toolchain'];expected=prior_tool.get('gcc_sha256') or prior_tool['tools']['clang' if compiler=='clang' and name!='loongarch32_llvm_header' else 'gcc']['sha256']
    if name=='loongarch32_llvm_header':
        if alternate_pin is None:raise ValueError('explicit separately qualified LLVM32 compiler receipt required')
        raw=alternate_pin.read_bytes()
        if fixed.digest(raw)!='a36e87d059e2e51a6bc269dc4c522655c36df002e18de4f083572cfe520482e0':raise ValueError('wrong original LLVM32 compiler qualification receipt')
        pin=json.loads(raw)
        if pin['prior_export_compiler_sha256']!=expected:raise ValueError('original export compiler identity differs')
        expected=pin['actual_alternate_compiler_sha256']
    actual=fixed.digest(executable.read_bytes())
    if actual!=expected:raise ValueError('actual compiler differs from prior qualified original export')
    a=evaluate(headers,rows,out/'initial',spec,env);b=evaluate(headers,rows,out/'cold',spec,env)
    if a!=b or any((out/'initial'/p).read_bytes()!=(out/'cold'/p).read_bytes() for p in ('layout.o','layout.c','values.json','dependencies.json','dependencies.mk')):raise ValueError('independent physical cold outputs differ')
    obj=out/'initial/layout.o'
    wrong=(spec[2]+1,spec[3],spec[4],1)
    try:values(obj.read_bytes(),obj,wrong)
    except ValueError as exc:negative=str(exc)
    else:raise ValueError('wrong target label accepted')
    report={'schema':'heptakernel.linux-uapi-public-layout-profile.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'profile':name,'original_export_profile':exp,
       'original_export_tree_sha256':prior['initial']['installed_tree_sha256'],'compiler_sha256':actual,'target_flags':list(spec[-1]),'field_roster':list(FIELDS),'field_count':len(FIELDS),'source_sha256':fixed.digest(SOURCE),'initial':a,'cold':b,'cold_raw_equal':True,'wrong_target_label_control':negative,
       'scope':'copied public header type/layout constants only, no target execution or actual FS/clock/system identity/syscall operations','inventory_complete':False,'full_rewrite_complete':False}
    (out/'report.json').write_bytes(fixed.json_bytes(report));guard(out.parent)
    return report
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',required=True);p.add_argument('--tool-path',required=True);p.add_argument('--lib-path');p.add_argument('--alternate-pin',type=Path);a=p.parse_args()
    r=run(a.evidence,a.out,a.profile,a.tool_path,a.lib_path,a.alternate_pin)
    print(json.dumps({'profile':a.profile,'fields':r['field_count'],'dependency_count':r['initial']['dependency_count'],'elf_identity':r['initial']['elf_identity']}))
