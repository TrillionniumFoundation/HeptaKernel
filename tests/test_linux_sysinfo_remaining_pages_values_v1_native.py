#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Remaining explicit supplied MMU page numeric profiles, shared width contract."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sysinfo_remaining_pages_values_v1 import author
from test_linux_sysinfo32_values_v1_native import code,ident,run,U32,U64
ERR=U64-21
PROFILES={4:(8192,32768,262144),8:(32768,262144)}
def model(raw,w):
 fmt='<I' if w==4 else '<Q';maximum=(1<<(w*8))-1
 r,s=(struct.unpack_from(fmt,raw,i*w)[0] for i in (4,8));u=struct.unpack_from('<I',raw,13*w)[0];assert u in PROFILES[w]
 if (r+s)*u>maximum:return raw
 out=bytearray(raw)
 for i in (4,5,6,7,8,9,11,12):
  struct.pack_into(fmt,out,i*w,struct.unpack_from(fmt,raw,i*w)[0]*u&maximum)
 struct.pack_into('<I',out,13*w,1);return bytes(out)
def native(d,compiler,source,label):
 d.mkdir(parents=True,exist_ok=True);obj=d/(label+'.o');so=d/(label+'.so');obj.write_bytes(run([compiler],input=source,env={'PATH':''}));assert not run(['nm','-u',obj]).strip();run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 f=C.CDLL(str(so)).native_linux_sysinfo_remaining_pages_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,ident(obj.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,n,il=None,ol=None):
 il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+30));prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==prior and v[:13]==before[:13] and v[13+n:]==before[13+n:]
 if rc:assert v==before
 return rc,v[13:13+n]
def original(linux,w):
 c=code(linux)
 if w==8:c=c.replace('sizeof(long)==4,"ILP32"','sizeof(long)==8,"LP64"').replace('sizeof(struct sysinfo)==64','sizeof(struct sysinfo)==112').replace('totalram)==16','totalram)==32').replace('totalswap)==32','totalswap)==64').replace('mem_unit)==52,"native32 layout"','mem_unit)==104,"native64 layout"')
 return c
def prog(c,rows,neg,arch,w):
 n=64 if w==4 else 112;lines=[]
 for i,r in enumerate(rows):
  want=bytearray(model(r,w))
  if neg and i==0:want[0]^=1
  lines.append('{{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,want))))
 if arch=='i386':start='__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}'
 elif arch=='x64':start='__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("syscall"::"a"(60),"D"((long)r):"memory","rcx","r11");__builtin_unreachable();}'
 else:
  nr=4001 if w==4 else 5058
  start='void _start(void){int result=evaluate();register long v0 __asm__("$2")='+str(nr)+';register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}'
 return c+f'''
struct row{{unsigned char input[{n}],output[{n}];}};
static const struct row rows[]={{
'''+ '\n'.join(lines)+f'''
}};
static int evaluate(void){{for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){{struct sysinfo x;memcpy(&x,rows[i].input,{n});if(original(&x))return 1;for(unsigned j=0;j<{n};j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}}return 0;}}
'''+start+'\n'
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','mips-root','qemu-mips64el','qemu-mipsel','qemu-i386'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.mips_root.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 emus={'i386':a.qemu_i386.resolve(),'mips32':a.qemu_mipsel.resolve(),'mips64':a.qemu_mips64el.resolve()}
 lock=json.loads((ROOT/'compatibility/linux-sysinfo-remaining-pages-values-v1-source-lock.json').read_bytes());assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==i for p,i in lock['reused_reference_harness_inputs'].items())
 common=(a.linux_root/'arch/Kconfig').read_text();mips=(a.linux_root/'arch/mips/Kconfig').read_text()
 assert all(f'config PAGE_SIZE_{n}KB' in common and f'depends on HAVE_PAGE_SIZE_{n}KB' in common for n in (8,32,256))
 assert all(f'select HAVE_PAGE_SIZE_{n}KB if !MIPS_VA_BITS_48' in mips for n in (8,32))
 assert all('select HAVE_PAGE_SIZE_256KB' in (a.linux_root/'arch'/p/'Kconfig').read_text() for p in ('hexagon','powerpc'))
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2'
 expected={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','mips32':'40be2a933d47494134ddc8947ce09c41af6ea29056a4e552da8e8cd8375f2229','mips64':'34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149'};assert all(ident(p.read_bytes())['sha256']==expected[k] for k,p in emus.items())
 src=(ROOT/'src/linux_sysinfo_remaining_pages_values_v1.hepta').read_bytes();assert src==author().encode();prov=[native(d/('cold_'+i),compiler,src,'shared') for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 rng=random.Random(832256);rows={4:[],8:[]};counts={};sha=H.sha256();guards=0
 def row(w,r,s,u):
  n=64 if w==4 else 112;x=bytearray(rng.randbytes(n));fmt='<I' if w==4 else '<Q'
  struct.pack_into(fmt,x,4*w,r);struct.pack_into(fmt,x,8*w,s);struct.pack_into('<I',x,13*w,u);return bytes(x)
 for w,units in PROFILES.items():
  maximum=(1<<(8*w))-1
  for u in units:
   cap=maximum//u;edge=(0,1,cap-1,cap,cap+1,cap+2,maximum>>1,(maximum>>1)+1,maximum-1,maximum)
   group=[row(w,r,s,u) for r in edge for s in edge]+[row(w,rng.getrandbits(cap.bit_length()-1 if i%2 else 8*w),rng.getrandbits(cap.bit_length()-1 if i%2 else 8*w),u) for i in range(128)]
   rows[w]+=group;counts[f'{w*8}:{u}']=[0,0]
   for raw in group:
    want=model(raw,w);counts[f'{w*8}:{u}'][int(raw!=want)]+=1;sha.update(want)
    for f,*_ in prov:assert invoke(f,raw,len(raw))==(0,want)
 for f,*_ in prov:
  for w,units in PROFILES.items():
   n=64 if w==4 else 112;r=rows[w][0]
   for il,ol in ((0,n),(n-1,n),(n+1,n),(n,0),(n,n-1),(n,n+1),(n,112 if w==4 else 64)):
    assert invoke(f,r,n,il,ol)[0]==ERR;guards+=1
   for u in (0,1,4096,16384,65536,8191,32767,262143,262145,U32,*([] if w==4 else [8192])):
    assert invoke(f,row(w,1,2,u),n)[0]==ERR;guards+=1
 refs={}
 for arch,w in (('i386',4),('x64',8),('mips32',4),('mips64',8)):
  cc=gcc if arch.startswith('mips') else 'gcc';c=original(a.linux_root,w)
  flags=['-mabi='+('32' if w==4 else '64'),'-march='+('mips32r2' if w==4 else 'mips64r2'),'-fno-pic','-mno-abicalls'] if arch.startswith('mips') else ['-m'+str(w*8),'-fno-pie']
  flags += ['-ffreestanding','-fno-builtin','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=arch+'_'+opt+('_negative' if neg else '');p=d/(label+'.c');out=d/label;p.write_text(prog(c,rows[w],neg,arch,w));run([cc,'-'+opt,*flags,p,'-o',out],env=env if arch.startswith('mips') else None);hdr=run(['readelf','-Wh',out]);assert f'ELF{w*8}'.encode() in hdr and b'little endian' in hdr
   rc=S.run([str(emus[arch]),str(out)] if arch in emus else [str(out)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
 mutants={}
 for n,x,y,w,p in [('s8','sh8:u64 = const() {"value":13}','sh8:u64 = const() {"value":12}',4,8192),('s32','sh32:u64 = const() {"value":15}','sh32:u64 = const() {"value":14}',8,32768),('s256','sh256:u64 = const() {"value":18}','sh256:u64 = const() {"value":17}',4,262144),('mask32','am:u64 = const() {"value":4294967295}','am:u64 = const() {"value":18446744073709551615}',4,32768),('sumwrap','branch wraps unchanged(fi,fo,fn_) check_scale(fi,fo,fw,fn_,fs,fits)','branch wraps check_scale(fi,fo,fw,fn_,fs,fits) check_scale(fi,fo,fw,fn_,fs,fits)',8,262144)]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;f,o,_=native(d,compiler,mut,n);v=row(w,(U32 if n=='mask32' else U64 if n=='sumwrap' else 1),1 if n in ('mask32','sumwrap') else 0,p);assert invoke(f,v,len(v))!=(0,model(v,w));mutants[n]=o
 result={'status':'PASS','case_groups':counts,'cases_per_provider':sum(len(x) for x in rows.values()),'guards':guards,'mutants':mutants,'object':prov[0][1],'provider':prov[0][2],'originals':refs,'mips_compiler':ident(gcc.read_bytes()),'qemu':{k:ident(p.read_bytes()) for k,p in emus.items()},'transcript_sha256':sha.hexdigest(),'new_hia_exports':1,'scope':'explicit supplied page arithmetic, no actual physical configuration or live observation','physical_targets':'HOLD; actual i386/MIPS O32/N64 C ELF QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':result['cases_per_provider'],'guards':guards,'groups':counts}))
if __name__=='__main__':main()
