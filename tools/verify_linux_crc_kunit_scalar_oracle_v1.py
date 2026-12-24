#!/usr/bin/env python3
"""Pinned upstream pure KUnit reference arithmetic; never runs actual KUnit suite."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,re,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--stage',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];stage=args.stage.resolve();build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
lock=json.loads((root/'compatibility/native-linux-crc-kunit-scalar-oracle-v1-lock.json').read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,expected):
 assert all(expected[k]==v for k,v in ident(b).items())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)==lock['compiler_sha256']
raw=args.upstream.read_bytes();check(raw,lock['upstream']);t=raw.decode()
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
orig=extract(t,'struct crc_variant {','\n};')+'\n'+extract(t,'static u64 crc_mask(','\n}')+'\n'+extract(t,'static u64 crc_ref(','\n}')+'\n'
variants=lock['selected_variants'];vtext=''.join(extract(t,'static const struct crc_variant crc_variant_'+v+' = {','\n};')+'\n' for v in variants)
for name,value in [('original.c.inc',orig),('variants.c.inc',vtext)]:
 b=(root/'tests/linux_reference/crc_kunit_scalar_locked'/name).read_bytes();check(b,lock['fixtures'][name]);assert b.decode()==value
profiles=[]
spec=[]
for variant in variants:
 d=extract(vtext,'static const struct crc_variant crc_variant_'+variant+' = {','\n};')
 width=int(re.search(r'\.bits = (\d+)',d).group(1));le=bool(re.search(r'\.le = true',d));poly=int(re.search(r'\.poly = (0x[0-9a-fA-F]+)',d).group(1),16)
 spec.append(dict(variant=variant,bits=width,le=le,poly=poly))
table=',\n'.join('{'+str(v['bits'])+','+str(int(v['le']))+','+str(v['poly'])+'ULL,0}' for v in spec)
cfile=build/'original_oracle.c';cfile.write_text('#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\ntypedef uint64_t u64;typedef uint8_t u8;\n'+orig+'\nstatic const struct crc_variant v[]={\n'+table+'\n};\nu64 scalar_ref(unsigned k,u64 seed,u8 x){return crc_ref(v+k,seed,&x,1);}\n')
for flags in (['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']):
 so=build/f'original_{len(profiles)}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',so]);f=C.CDLL(str(so)).scalar_ref;f.argtypes=[C.c_uint,C.c_uint64,C.c_uint8];f.restype=C.c_uint64;profiles.append(f)
parts=lock['providers']
def compile_all(tag):
 objs=[]
 for part in parts:
  src=stage/part['part']/part['source']['path'];receipt=stage/part['part']/part['receipt']['path']
  check(src.read_bytes(),part['source']);check(receipt.read_bytes(),part['receipt']);obj=build/(tag+'_'+part['part']+'.o')
  obj.write_bytes(run([compiler],input=src.read_bytes(),env={'PATH':''}));assert sha(obj)==part['object_sha256']
  objs.append(obj)
 return objs
a=compile_all('a');b=compile_all('b')
def link(tag,objs):
 so=build/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);return so
forward=link('forward',a);reverse=link('reverse',list(reversed(b)))
def entries(so):
 l=C.CDLL(str(so))
 names=['native_linux_crc7_be_byte_value_v1','native_linux_crc16_ibm_byte_value_v1','native_linux_blk_crc32_le_byte_scalar_v1','native_linux_crc32_be_byte_value_v1','native_linux_crc32c_byte_value_v1','native_linux_crc64_be_byte_value_v1']
 types=[C.c_uint8,C.c_uint16,C.c_uint32,C.c_uint32,C.c_uint32,C.c_uint64];fs=[]
 for name,typ in zip(names,types):
  f=getattr(l,name);f.argtypes=[typ,C.c_uint8];f.restype=typ;fs.append(f)
 return fs
fa=entries(forward);fb=entries(reverse)
def native(f,k,s,x):return f[k](s<<1,x)>>1 if k==0 else f[k](s,x)
rng=random.Random(0xc7a64);h=hashlib.sha256();counts=[]
for k,v in enumerate(spec):
 w=v['bits'];mask=(1<<w)-1;seeds={0,1,mask,mask-1,1<<(w-1),(1<<(w-1))-1,mask//3,(mask//3)*2}
 for bit in (1,max(1,w//2),w-1):seeds.update((1<<bit,(1<<bit)-1))
 rows=[(s,x) for s in sorted(seeds) for x in range(256)]
 rows.extend((rng.getrandbits(w),rng.getrandbits(8)) for _ in range(256))
 for s,x in rows:
  y=profiles[0](k,s,x);assert all(f(k,s,x)==y for f in profiles);assert native(fa,k,s,x)==native(fb,k,s,x)==y
  h.update(bytes([k,x])+s.to_bytes(8,'little')+y.to_bytes(8,'little'))
 counts.append(len(rows))
# Deliberately wrong compiled same-symbol CRC32C polynomial; oracle must detect.
p=next(p for p in parts if p['part']=='crc32extra')
source=(stage/p['part']/p['source']['path']).read_bytes();wrong=source.replace(b'2197175160',b'2197175161',1);assert wrong!=source
obj=build/'wrong.o';obj.write_bytes(run([compiler],input=wrong,env={'PATH':''}))
idx=next(i for i,p in enumerate(parts) if p['part']=='crc32extra')
wrong_so=link('wrong',a[:idx]+[obj]+a[idx+1:]);wf=entries(wrong_so);bad=sum(native(wf,4,0,x)!=profiles[0](4,0,x) for x in range(256));assert bad
# These objects have no consumer relocations: omission is detected by the
# required export roster, not falsely described as an undefined-link failure.
omit=link('missing_crc64',a[:-1]);missing=False
try:entries(omit)
except AttributeError:missing=True
assert missing
print(json.dumps(dict(scope=lock['scope'],linux_commit=lock['linux_commit'],source_identity=lock['upstream'],variant_specs=spec,rows_by_variant=counts,original_oracle_calls=3*sum(counts),native_positive_calls=2*sum(counts),ordered_elves=[sha(forward),sha(reverse)],exact_five_objects={p['part']:p['object_sha256'] for p in parts},actual_link_no_undefined=True,native_objects=5,covered_variant_exports=6,unexercised_crc8_exports_in_link=2,wrong_provider_disagreements=bad,missing_export_roster_detected=missing,transcript_sha256=h.hexdigest(),actual_KUnit_suite_runs=0,actual_kselftest_LTP_runs=0,actual_linux_replacements=0),indent=2,sort_keys=True))
