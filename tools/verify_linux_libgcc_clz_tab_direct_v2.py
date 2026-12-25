#!/usr/bin/env python3
"""Exact original generic scalar helper C and actual typed ordinary FLS/FFS reuse."""
import sys,statistics,argparse,ctypes as C,hashlib,importlib.util,json,os,pathlib as P,random,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('compiler','qemu-i386','upstream','bit-root','analyzer','build','prior'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--benchmark',action='store_true');a=p.parse_args();newroot=P.Path(__file__).resolve().parents[1];root=a.prior.resolve();lock=json.loads((root/'compatibility/native-linux-libgcc-clz-ctz-values-v1-source-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 x=os.statvfs(a.upstream);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start_resource=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();qemu=a.qemu_i386.resolve()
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
nr=(newroot/'src/linux_libgcc_clz_tab_direct_v2.hepta').read_bytes()
assert ident(nr)['sha256']=='b5cba52187fc4aa607ffb80e560c47de0b5953c4e5e684152a7d4378a1807309'
run(sys.executable,newroot/'tools/author_linux_libgcc_clz_tab_direct_v2.py','--prior',root/lock['source']['path'],'--check')
cut=raw.index(b'fn native_linux_libgcc_clz_tab_byte_value_v1');assert raw[:cut]==nr[:cut]
n0=build('direct0',nr);n1=build('direct1',nr)
assert n0.read_bytes()==n1.read_bytes() and ident(n0.read_bytes())['sha256']=='47372769c6bbb1948d2ac0a147e23d847c4b9aebd293297d9b22d9f25458dc84'
assert ident(o0.read_bytes())['sha256']=='91be3b3908ee8fe4106dec4ad9e5d32b0939fe8bf01fa4325490c9c6b054bb95'
newrel=re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',n0))
assert sorted(newrel)==sorted([b'native_linux_ffs32_v1',b'native_linux_fls32_v1',b'native_linux_fls64_v1',b'native_linux_ffs64_nonzero_v1'])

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
assert records(n0)==records(o0)
s0,f0,r0=link('forward',[o0,po0]);s1,f1,r1=link('reverse',[po1,o1])
nso0,nf0,nr0=link('direct-forward',[n0,po0]);nso1,nf1,nr1=link('direct-reverse',[po1,n1])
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
 want=model(k,v);assert f0[k](v)==f1[k](v)==nf0[k](v)==nf1[k](v)==want;native+=4
 if k in (0,3) and v==0:undefined+=1;continue
 assert all(f(k,v)==want for f in refs),(k,v,want);cnt+=3;h.update(struct.pack('<IQQ',k,v,want))
 if i%19==0 or k==4 or v==0 or v&(v-1)==0:target.append((k,v,want))
for k,v in guards:assert f0[k](v)==f1[k](v)==nf0[k](v)==nf1[k](v)==model(k,v)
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

assert h.hexdigest()=='1ed1fe9fd8bc7b5e0c2bd2d98946c85e0975727c50f2460747dcd49520638659' and len(rows)==66556
# Actual expanded invalid inputs for bounded leaf; original C table never indexed there.
invalid_values=[256,257,511,512,65535,1<<32,1<<63,M]+[rng.randrange(256,1<<64) for _ in range(4096)]
for v in invalid_values:assert f0[4](v)==f1[4](v)==nf0[4](v)==nf1[4](v)==INVALID
# Exact old provider still used by other 4 entry paths. A compiled same-ABI wrong provider
# changes old leaf 0 but the new direct leaf is independent. No original provider modified.
i=provider.index(b'fn native_linux_fls32_v1');j=provider.index(b'\nend\n',i)+5;z=provider[i:j];tok=b'absent_result:u64 = const() {"value":0}';assert z.count(tok)==1
wrongp=build('wrong-provider',provider[:i]+z.replace(tok,b'absent_result:u64 = const() {"value":1}')+provider[j:]);assert records(wrongp)==pr
_,wf,wr=link('old-wrong-provider',[o0,wrongp]);_,nw,nwr=link('new-wrong-provider',[n0,wrongp])
assert wf[1](0)==nw[1](0)==31 and wf[4](0)==1 and nw[4](0)==0
# Wrong table bound same ABI, actual refusal for previously valid 255.
needle=b'max:u64 = const() {"value":255}';assert nr.count(needle)==1
mb=build('new-wrong-bound',nr.replace(needle,b'max:u64 = const() {"value":254}'));assert records(mb)==cr
_,mf,mr=link('new-wrong-bound',[mb,po0]);assert mf[4](255)==INVALID and nf0[4](255)==8
dup=S.run(['ld','-shared','--no-undefined','-o',str(b/'duplicate.so'),str(o0),str(n0),str(po0)],capture_output=True);assert dup.returncode and not (b/'duplicate.so').exists() and b'multiple definition' in dup.stderr
anfile=a.analyzer.resolve();check(anfile.read_bytes(),lock['ordinary_analyzer']);sp=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an)
an.NAMES={x['name'] for x in cr+pr if x['kind']==2};assert len(an.NAMES)==10;allfn=len(re.findall(rb'^fn ',raw,re.M))+len(re.findall(rb'^fn ',provider,re.M));assert allfn==10
host=root/lock['stack_consumer']['path'];check(host.read_bytes(),lock['stack_consumer']);guards_out=[]
for order,so in (('old-forward',s0),('old-reverse',s1),('direct-forward',nso0),('direct-reverse',nso1)):
 st=an.analyze(so,allfn);assert st['engineering_pass']==10 and st['engineering_hold']==0
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(b),'-Wl,--no-undefined','-l:'+so.name,'-o',exe)
 proc=S.run([str(exe)],env=dict(os.environ,LD_LIBRARY_PATH=str(b)),capture_output=True,timeout=30);assert proc.returncode==0,(proc.returncode,proc.stderr)
 g=json.loads(proc.stdout);assert g==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=41,guard_faults=2);guards_out.append(dict(order=order,static=st,ordinary_guard=g,consumer=ident(exe.read_bytes())))
end=resource()
prior_receipt=root/'validation/native-linux-libgcc-clz-ctz-values-v1-20261224/receipt.json';assert ident(prior_receipt.read_bytes())['sha256']=='ab9a6d28176f180a89d9941cfc25027bc7e5292ff602b06695f1ac8209f5a065'
out=dict(schema='native-linux-libgcc-clz-tab-direct-v2',status='PASS_BOUNDED_CALLABLE_ONLY',scope='Original previously qualified anonymous scalar values. Only the 0..255 bit-width callable leaf specializes to three fixed shifts; no original data symbol or compiler/real kernel adoption. Four other original helper candidate bodies exact unchanged. No actual system access.',old_source=ident(raw),new_source=ident(nr),provider_source=ident(provider),old_caller_object=ident(o0.read_bytes()),new_caller_object=ident(n0.read_bytes()),provider_object=ident(po0.read_bytes()),old_receipt=ident(prior_receipt.read_bytes()),old_source_lock=ident((root/'compatibility/native-linux-libgcc-clz-ctz-values-v1-source-lock.json').read_bytes()),two_cold_objects_identical=True,old_forward=r0,old_reverse=r1,new_forward=nr0,new_reverse=nr1,typed_caller_records_exact=cr,typed_provider_records=pr,old_relocation_count=len(rel),new_relocation_count=len(newrel),rows=len(rows),additional_adapter_guards=len(guards),additional_invalid_table_domain=len(invalid_values),native_calls=native+4*(len(guards)+len(invalid_values)),original_c_calls=cnt,original_c_profiles=profiles,i386_original_profiles=target_profiles,i386_wrong_expected_refused=True,old_transcript_sha256=h.hexdigest(),original_table_rows=256,original_undefined_zero_calls=0,actual_wrong_provider=dict(old_table0=wf[4](0),direct_table0=nw[4](0),old_clz0=wf[1](0),direct_clz0=nw[1](0),object=ident(wrongp.read_bytes())),actual_wrong_bound=dict(case255=mf[4](255),object=ident(mb.read_bytes())),duplicate_link_refused=dup.returncode,actual_stack_guards=guards_out,actual_linux_replacements=0,original_immutable_data_symbol_replacements=0,original_weak_function_replacements=0,old_default_unchanged=True)
print(json.dumps(out,indent=2,sort_keys=True))
if a.benchmark:
 bench=b/'bench';run('cc','-O2',newroot/'tests/fixtures/linux_libgcc_clz_tab_direct_v2/bench.c','-ldl','-o',bench)
 rows=[]
 for order in (0,1):
  lines=run(bench,s0,nso0,order).decode().splitlines();assert len(lines)==24
  for line in lines:
   r,i,k,ns,total=map(int,line.split());rows.append(dict(process=order,round=r,slot=i,provider=('old','direct')[k],elapsed_ns=ns,checksum=total))
 assert len({x['checksum'] for x in rows})==1
 med={k:statistics.median(x['elapsed_ns'] for x in rows if x['provider']==k) for k in ('old','direct')}
 ratios=[statistics.median(x['elapsed_ns'] for x in rows if x['provider']=='direct' and x['process']==p)/statistics.median(x['elapsed_ns'] for x in rows if x['provider']=='old' and x['process']==p) for p in (0,1)]
 (b/'performance.json').write_text(json.dumps(dict(scope='Ordinary host scalar same-caller benchmark only; no kernel acceleration or adoption',calls_per_sample=65536,pairs='ABBA and BAAB',samples=rows,median_ns=med,process_direct_over_old_median_ratios=ratios,bench_elf=ident(bench.read_bytes())),indent=2,sort_keys=True)+'\n')
