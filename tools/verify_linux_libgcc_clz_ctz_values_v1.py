#!/usr/bin/env python3
"""Exact original generic scalar helper C and actual typed ordinary FLS/FFS reuse."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,pathlib as P,random,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('compiler','qemu-i386','upstream','bit-root','analyzer','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-libgcc-clz-ctz-values-v1-source-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 x=os.statvfs(a.upstream);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();qemu=a.qemu_i386.resolve()
assert ident(comp.read_bytes())['sha256']==lock['compiler_sha256'] and ident(qemu.read_bytes())['sha256']==lock['qemu_i386_sha256']
c=check((a.upstream/'clz_ctz.c').read_bytes(),lock['upstream']['lib/clz_ctz.c']).decode();t=check((a.upstream/'clz_tab.c').read_bytes(),lock['upstream']['lib/clz_tab.c']).decode()
body=c[c.index('int __weak __ctzsi2'):];tab=t[t.index('const unsigned char __clz_tab'):];assert (body+'\n'+tab).encode()==check((root/lock['fixture']['path']).read_bytes(),lock['fixture'])
tabdata=[int(x) for x in re.findall(r'\d+',tab[tab.index('{'):tab.index('}')])];assert len(tabdata)==256 and tabdata==[x.bit_length() for x in range(256)]
bitroot=a.bit_root.resolve();provider=check((bitroot/lock['provider']['path']).read_bytes(),lock['provider']);raw=check((root/lock['source']['path']).read_bytes(),lock['source'])
bitops=check((bitroot/lock['original_bitops']['path']).read_bytes(),lock['original_bitops']);ffs64=check((bitroot/lock['original_ffs64_excerpt']['path']).read_bytes(),lock['original_ffs64_excerpt']);assert ffs64 in bitops
inc=b/'include';inc.mkdir();(inc/'asm').mkdir();(inc/'asm/types.h').write_text('typedef unsigned long long __u64; typedef unsigned long long u64; typedef unsigned int u32; typedef unsigned int __u32;\n')
for r in lock['original_generic_headers']:
 name=P.Path(r['path']).name;(inc/name).write_bytes(check((bitroot/r['path']).read_bytes(),r))
reference='''#define __always_inline inline __attribute__((always_inline))
#define __attribute_const__ __attribute__((const))
#define __weak __attribute__((weak))
#define EXPORT_SYMBOL(s)
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#include <asm/types.h>
#include "__fls.h"
#include "fls.h"
#include "fls64.h"
#include "__ffs.h"
'''+ffs64.decode()+'\n'+body+'\n'+tab+'''
typedef unsigned long long U;
int row(unsigned k,U v){switch(k){
 case 0:return __ctzsi2((int)v);case 1:return __clzsi2((int)v);
 case 2:return __clzdi2(v);case 3:return __ctzdi2(v);default:return __clz_tab[v];}}
'''
cf=b/'original.c';cf.write_text(reference);refs=[];profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=b/f'original{i}.so';run('gcc','-shared','-fPIC','-fno-builtin',*flags,'-I'+str(inc),cf,'-o',so);l=C.CDLL(str(so));f=l.row;f.argtypes=[C.c_uint32,C.c_uint64];f.restype=C.c_int32;refs.append(f);profiles.append(dict(flags=flags,elf=ident(so.read_bytes())))
names=['native_linux_libgcc_'+n+'_v1' for n in ('ctzsi2','clzsi2','clzdi2','ctzdi2','clz_tab_byte_value')]
def build(tag,src):
 o=b/(tag+'.o');o.write_bytes(run(comp,input=src,env={'PATH':''}));return o
def link(tag,objs):
 so=b/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
 lib=C.CDLL(str(so));fs=[]
 for i,n in enumerate(names):
  f=getattr(lib,n);f.argtypes=[C.c_int32 if i<2 else C.c_uint64];f.restype=C.c_uint64 if i==4 else C.c_int32;fs.append(f)
 return so,fs,ident(so.read_bytes())
o0=build('caller0',raw);o1=build('caller1',raw);po0=build('provider0',provider);po1=build('provider1',provider)
assert o0.read_bytes()==o1.read_bytes() and po0.read_bytes()==po1.read_bytes() and ident(po0.read_bytes())['sha256']==lock['provider_object_sha256']
# Exact real typed relocation and ABI closure.
rel=re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',o0));assert sorted(rel)==sorted([b'native_linux_ffs32_v1',b'native_linux_fls32_v1',b'native_linux_fls64_v1',b'native_linux_ffs64_nonzero_v1',b'native_linux_fls32_v1'])
def records(o):
 l=next(x for x in run('readelf','-WS',o).decode().splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',x));_,off,sz=map(lambda x:int(x,16),l.split('PROGBITS',1)[1].split()[:3]);raw=o.read_bytes()[off:off+sz];assert raw[:8]==b'HIALVW01';v,n,st=struct.unpack_from('<QQQ',raw,8);assert v==1 and st==320 and len(raw)==32+n*320;out=[]
 for i in range(n):
  at=32+i*320;k,l,ar,ret,eff=struct.unpack_from('<5Q',raw,at);pars=list(struct.unpack_from('<'+'Q'*ar,raw,at+40));nm=raw[at+168:at+168+l].decode();out.append(dict(kind=k,name=nm,params=pars,result=ret,effects=eff))
 return out
cr=records(o0);pr=records(po0);assert len(cr)==9 and len(pr)==5
for x in cr:
 if x['kind']==1:
  y=next(z for z in pr if z['name']==x['name']);assert x['kind']!=y['kind'] and {k:v for k,v in x.items() if k!='kind'}=={k:v for k,v in y.items() if k!='kind'}
s0,f0,r0=link('forward',[o0,po0]);s1,f1,r1=link('reverse',[po1,o1])
missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(o0)],capture_output=True);assert missing.returncode and b'native_linux_fls32_v1' in missing.stderr
M=(1<<64)-1;INVALID=M-21
def model(k,v):
 if k==4:return v.bit_length() if v<=255 else INVALID
 if k<2:v&=(1<<32)-1;width=32
 else:width=64
 if k in (0,3):return (v&-v).bit_length()-1 if v else -22
 return width-v.bit_length()
rng=random.Random(0x434c5a43545a)
values32={0,1,(1<<32)-1,0x55555555,0xaaaaaaaa};values64={0,1,M,0x5555555555555555,0xaaaaaaaaaaaaaaaa}
for vals,width in ((values32,32),(values64,64)):
 for i in range(width):
  x=1<<i;vals.update((x,x-1,min((1<<width)-1,x+1),((1<<width)-1)^x))
rows=[]
for k in range(4):
 width=32 if k<2 else 64;vals=sorted(values32 if k<2 else values64);rows.extend((k,x) for x in vals);rows.extend((k,rng.getrandbits(width)) for _ in range(16384))
rows.extend((4,x) for x in range(256));guards=[(0,0),(3,0),(4,256),(4,257),(4,1<<63),(4,M)]
h=hashlib.sha256();target=[];cnt=0;native=0;undefined=0
for i,(k,v) in enumerate(rows):
 want=model(k,v);assert f0[k](v)==f1[k](v)==want;native+=2
 if k in (0,3) and v==0:undefined+=1;continue
 assert all(f(k,v)==want for f in refs),(k,v,want);cnt+=3;h.update(struct.pack('<IQQ',k,v,want))
 if i%19==0 or k==4 or v==0 or v&(v-1)==0:target.append((k,v,want))
for k,v in guards:assert f0[k](v)==f1[k](v)==model(k,v)
# True i386 C profile using the original generic width branch; no actual kernel invocation.
table='\n'.join('{'+f'{k},{v}ULL,{w}'+'},' for k,v,w in target)
src32=b/'original32.c';src32.write_text(reference+'''
_Static_assert(sizeof(unsigned long)==4,"i386 word");
struct r{unsigned k;U v;int w;};static const struct r rows[]={
'''+table+'''
};
void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct r *p=&rows[i];if(row(p->k,p->v)!=p->w){status=1;break;}}
 __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}
''')
def build32(src,exe,opt):run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-I'+str(inc),src,'-o',exe)
target_profiles=[]
for opt in ('-O0','-O2'):
 exe=b/('i386'+opt);build32(src32,exe,opt);hdr=run('readelf','-h',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;run(qemu,exe);target_profiles.append(dict(opt=opt,rows=len(target),elf=ident(exe.read_bytes())))
badref=b/'wrong_expected.c';badref.write_text(src32.read_text().replace('!=p->w','!=p->w+1',1));badexe=b/'wrong_expected';build32(badref,badexe,'-O2');assert S.run([str(qemu),str(badexe)],capture_output=True).returncode==1
muts=[]
for n,needle,repl,k,case in [('ctz32_off_by_one',b'{"value":1}',b'{"value":0}',0,8),('clz32_width',b'{"value":32}',b'{"value":31}',1,0),('table_range',b'{"value":255}',b'{"value":254}',4,255)]:
 assert raw.count(needle)==1;o=build(n,raw.replace(needle,repl));_,f,r=link(n,[o,po0]);assert records(o)==cr;got=f[k](case);assert got!=model(k,case);muts.append(dict(name=n,case=case,expected=model(k,case),observed=got,object=ident(o.read_bytes()),elf=r))
# Real same-ABI wrong original FLS provider affects both callers; no change to canonical provider.
i=provider.index(b'fn native_linux_fls32_v1');j=provider.index(b'\nend\n',i)+5;z=provider[i:j];tok=b'absent_result:u64 = const() {"value":0}';assert z.count(tok)==1
wrongp=build('wrong-provider',provider[:i]+z.replace(tok,b'absent_result:u64 = const() {"value":1}')+provider[j:]);assert records(wrongp)==pr;_,wf,wr=link('wrong-provider',[o0,wrongp]);assert wf[1](0)==31 and wf[4](0)==1
anfile=a.analyzer.resolve();check(anfile.read_bytes(),lock['ordinary_analyzer']);sp=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an)
an.NAMES={x['name'] for x in cr+pr if x['kind']==2};assert len(an.NAMES)==10;allfn=len(re.findall(rb'^fn ',raw,re.M))+len(re.findall(rb'^fn ',provider,re.M))
host=root/lock['stack_consumer']['path'];check(host.read_bytes(),lock['stack_consumer']);guards_out=[]
for order,so in (('forward',s0),('reverse',s1)):
 st=an.analyze(so,allfn);assert st['engineering_pass']==10 and st['engineering_hold']==0
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(b),'-Wl,--no-undefined','-l:'+so.name,'-o',exe)
 proc=S.run([str(exe)],env=dict(os.environ,LD_LIBRARY_PATH=str(b)),capture_output=True,timeout=30);assert proc.returncode==0,(proc.returncode,proc.stderr)
 g=json.loads(proc.stdout);assert g==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=41,guard_faults=2);guards_out.append(dict(order=order,static=st,ordinary_guard=g,consumer=ident(exe.read_bytes())))
end=resource();print(json.dumps(dict(scope=lock['scope'],status='QUALIFIED_ORDINARY_GENERIC_HELPER_VALUES',source=ident(raw),provider_source=ident(provider),caller_object=ident(o0.read_bytes()),provider_object=ident(po0.read_bytes()),two_cold_objects_identical=True,forward=r0,reverse=r1,typed_caller_records=cr,typed_provider_records=pr,actual_plt32_count=len(rel),missing_provider_rejected=missing.returncode,rows_including_two_undefined_adapter_rows=len(rows),original_undefined_zero_calls=0,undefined_zero_adapter_rows=undefined,additional_adapter_guards=len(guards),native_calls=native+2*len(guards),original_c_calls=cnt,original_profiles=profiles,i386_original_profiles=target_profiles,i386_wrong_expected_refused=True,original_table_rows=256,transcript_sha256=h.hexdigest(),same_abi_mutants=muts,wrong_same_abi_provider=dict(object=ident(wrongp.read_bytes()),elf=wr,clz32_zero_observed=31,table_zero_observed=1),results=guards_out,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),indent=2,sort_keys=True))
