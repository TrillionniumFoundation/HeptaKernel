#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit page post-compat ABI and original two-stage copied values."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_compat_sysinfo_large_values_v1 import author
U32=2**32-1;U64=2**64-1;ERR=U64-21;PAGES=(8192,16384,65536);FIELDS=(32,40,48,56,64,72,88,96)
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def scale_model(raw,page):
 r,s=(struct.unpack_from('<Q',raw,i)[0] for i in (32,64))
 if (r+s)*page>U64:return raw
 v=bytearray(raw)
 for k in FIELDS:struct.pack_into('<Q',v,k,(struct.unpack_from('<Q',raw,k)[0]*page)&U64)
 struct.pack_into('<I',v,104,1);return bytes(v)
def project_model(raw,page):
 vals=list(struct.unpack_from('<4Q',raw));mem=[struct.unpack_from('<Q',raw,i)[0] for i in FIELDS];unit=struct.unpack_from('<I',raw,104)[0]
 assert unit in (1,page)
 if unit==1 and (mem[0]>U32 or mem[4]>U32):
  mem=[x//page for x in mem];unit=page
 return struct.pack('<10IHH3I8x',*[x&U32 for x in vals+mem[:6]],struct.unpack_from('<H',raw,80)[0],0,*[x&U32 for x in mem[6:]],unit)
def original(linux):
 s=(linux/'kernel/sys.c').read_text();h=(linux/'include/uapi/linux/sysinfo.h').read_text();record=re.search(r'^struct sysinfo \{.*?^};',h,re.M|re.S).group();compat=re.search(r'^struct compat_sysinfo \{.*?^};',s,re.M|re.S).group()
 start=s.index('mem_total = info->totalram + info->totalswap;',s.index('static int do_sysinfo('));end=s.index('\n}',start)+2;scale=s[start:end]
 i=s.index('if (upper_32_bits(s.totalram) || upper_32_bits(s.totalswap))');j=s.index('\n\tif (copy_to_user(info, &s_32,',i);projection=s[i:j]
 c='''typedef long __kernel_long_t;
typedef unsigned long __kernel_ulong_t;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef int s32;
typedef unsigned int u32;
typedef unsigned short u16;
#define upper_32_bits(n) ((u32)(((n)>>16)>>16))
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
'''+record+'\n'+compat+'''
_Static_assert(sizeof(long)==8&&sizeof(struct sysinfo)==112&&sizeof(struct compat_sysinfo)==64,"actual LP64 and compat wire");
_Static_assert(__builtin_offsetof(struct sysinfo,mem_unit)==104&&__builtin_offsetof(struct compat_sysinfo,mem_unit)==52,"unit offsets");
static int native_scale(struct sysinfo*info){unsigned long mem_total,sav_total;unsigned int mem_unit,bitcount;
'''+scale+'\n'
 for page in PAGES:
  c+=f'#define PAGE_SIZE {page}UL\nstatic void project_{page}(struct sysinfo s, void*out){{struct compat_sysinfo s_32;\n'+projection+'\nmemcpy(out,&s_32,sizeof(s_32));}\n#undef PAGE_SIZE\n'
 return c
def linked(d,compiler,src,scale,want):
 d.mkdir(parents=True,exist_ok=True);obj=d/'project.o';old=d/'scale.o';so=d/'provider.so'
 for p,s in ((obj,src),(old,scale)):
  p.write_bytes(run([compiler],input=s,env={'PATH':''}));assert not run(['nm','-u',p]).strip()
 assert ident(old.read_bytes())==want;run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj,old]);lib=C.CDLL(str(so));fs=[]
 for n in ('native_linux_compat_sysinfo_large_values_v1','native_linux_sysinfo64_scale_large_pages_values_v1'):
  f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,ident(obj.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,n,il=None,ol=None):
 il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+30));prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==prior and v[:13]==before[:13] and v[13+n:]==before[13+n:]
 if rc:assert v==before
 return rc,v[13:13+n]
def prog(c,rows,neg,arch):
 lines=[]
 for i,(page,raw,chain) in enumerate(rows):
  want=bytearray(project_model(scale_model(raw,page) if chain else raw,page))
  if neg and i==0:want[0]^=1
  lines.append('{%d,%d,{%s},{%s}},'%(page,chain,','.join(map(str,raw)),','.join(map(str,want))))
 start=('__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("syscall"::"a"(60),"D"((long)r):"memory","rcx","r11");__builtin_unreachable();}' if arch=='x64' else 'void _start(void){int result=evaluate();register long v0 __asm__("$2")=5058;register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}')
 return c+'''
struct row{unsigned long page;unsigned chain;unsigned char input[112],output[64];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;unsigned char out[64];memcpy(&x,rows[i].input,112);if(rows[i].chain&&native_scale(&x))return 1;if(rows[i].page==8192)project_8192(x,out);else if(rows[i].page==16384)project_16384(x,out);else project_65536(x,out);for(unsigned j=0;j<64;j++)if(out[j]!=rows[i].output[j])return 2;}return 0;}
'''+start+'\n'
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','mips-root','qemu-mips64el','prior-projection-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mips64el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-compat-sysinfo-large-values-v1-source-lock.json').read_bytes());assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items())
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149'
 peer=a.prior_projection_source.read_bytes();assert ident(peer)==lock['prior_projection_source']['source'];scale=(ROOT/lock['prior_scale']['source_path']).read_bytes();assert ident(scale)==lock['prior_scale']['source'];src=(ROOT/'src/linux_compat_sysinfo_large_values_v1.hepta').read_bytes();assert src==author(peer).encode()
 prov=[linked(d/('cold_'+i),compiler,src,scale,lock['prior_scale']['object']) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 rng=random.Random(1206416)
 def raw(r,s,u):
  x=bytearray(rng.randbytes(112));struct.pack_into('<Q',x,32,r);struct.pack_into('<Q',x,64,s);struct.pack_into('<I',x,104,u);return bytes(x)
 rows=[]
 for page in PAGES:
  cap=U64//page;edges=(0,1,U32-1,U32,U32+1,cap-1,cap,cap+1,U64-1,U64)
  rows += [(page,raw(r,s,u),0) for r in edges for s in edges for u in (1,page)]
  rows += [(page,raw(r,s,page),1) for r in edges for s in edges]
  rows += [(page,raw(rng.getrandbits(64 if i%2==0 else 30),rng.getrandbits(64 if i%2==0 else 30),page if i%3 else 1),0) for i in range(128)]
  rows += [(page,raw(rng.getrandbits(64 if i%2==0 else cap.bit_length()-1),rng.getrandbits(64 if i%2==0 else cap.bit_length()-1),page),1) for i in range(128)]
 sha=H.sha256();guards=0;counts={str(p):[0,0] for p in PAGES}
 for page,r,chain in rows:
  intermediate=scale_model(r,page) if chain else r;want=project_model(intermediate,page);sha.update(want);counts[str(page)][chain]+=1
  for (f,s),*unused in prov:
   if chain:assert invoke(s,r,112)==(0,intermediate)
   assert invoke(f,intermediate+struct.pack('<Q',page),64)==(0,want)
 for (f,s),*unused in prov:
  sample=raw(1,2,8192)+struct.pack('<Q',8192)
  for il,ol in ((0,64),(119,64),(121,64),(120,0),(120,63),(120,65)):
   assert invoke(f,sample,64,il,ol)[0]==ERR;guards+=1
  for page in (0,1,4096,8191,8193,32768,65537,U64):
   assert invoke(f,raw(1,2,8192)+struct.pack('<Q',page),64)[0]==ERR;guards+=1
  for u in (0,2,4096,16384,65536,U32):
   assert invoke(f,raw(1,2,u)+struct.pack('<Q',8192),64)[0]==ERR;guards+=1
 c=original(a.linux_root);refs={}
 for arch in ('x64','mips64el'):
  flags=['-m64','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if arch=='x64' else ['-mabi=64','-march=mips64r2','-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=arch+'_'+opt+('_negative' if neg else '');p=d/(label+'.c');out=d/label;p.write_text(prog(c,rows,neg,arch));run([gcc if arch=='mips64el' else 'gcc','-'+opt,*flags,p,'-o',out],env=env if arch=='mips64el' else None);hdr=run(['readelf','-Wh',out]);assert b'ELF64' in hdr and b'little endian' in hdr
   rc=S.run([str(emu),str(out)] if arch=='mips64el' else [str(out)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,page,witness in [('s8','s8:u64 = const() {"value":13}','s8:u64 = const() {"value":12}',8192,raw(U32+1,0,1)),('s16','s16:u64 = const() {"value":14}','s16:u64 = const() {"value":13}',16384,raw(U32+1,0,1)),('s64','s64:u64 = const() {"value":16}','s64:u64 = const() {"value":15}',65536,raw(U32+1,0,1)),('bound','bound:u64 = const() {"value":4294967295}','bound:u64 = const() {"value":4294967296}',8192,raw(U32+1,0,1)),('tail_zero','tailout:u64 = const() {"value":56}','tailout:u64 = const() {"value":55}',8192,raw(1,1,1))]:
  mut=src.replace(old.encode(),new.encode(),1);assert mut!=src;(f,_),obj,_=linked(d/label,compiler,mut,scale,lock['prior_scale']['object']);assert invoke(f,witness+struct.pack('<Q',page),64)!=(0,project_model(witness,page));mutants[label]=obj
 r={'status':'PASS','cases_per_provider':len(rows),'direct_and_chain_by_page':counts,'guards':guards,'mutants':mutants,'new_hia_exports':1,'object':prov[0][1],'provider':prov[0][2],'prior_scale_object':lock['prior_scale']['object'],'originals':refs,'mips_compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'transcript_sha256':sha.hexdigest(),'scope':'explicit page copied values only; no actual resource/identity/system observation','physical_mips64':'HOLD; actual N64 C ELF64 QEMU-user, ordinary HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases_per_provider':len(rows),'groups':counts,'guards':guards}))
if __name__=='__main__':main()
