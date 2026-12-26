#!/usr/bin/env python3
"""Basic positive-divisor reciprocal proof witnesses on the real ordinary pack."""
import hashlib,itertools,json,pathlib,random,re,shutil,subprocess,sys,tempfile
P=pathlib.Path
ref,mathh,pack=map(P,sys.argv[1:4]);ref=ref.resolve();mathh=mathh.resolve();pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
orig=ref/'lib/math/reciprocal_div.c';head=ref/'include/linux/reciprocal_div.h';g=ref/'include/asm-generic/div64.h'
assert [blob(p.read_bytes()) for p in (orig,g,mathh)]==["6cb4adbb81d27b497d91e538c46cf1359fdbb051","25e7b4b58dcf55a395b9db72e01f2cd220da58a0","1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"]
lib=pack/'ordinary_math_v15.so';hdr=pack/'ordinary_math_v15.h';cat=pack/'catalog.json'
assert [sha(p.read_bytes()) for p in (lib,hdr,cat)]==["6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8","1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c","5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"]
catalog=json.loads(cat.read_text())['exports']
def generate(d,W):
 l=(d-1).bit_length();return W*((1<<l)-d)//d+1,min(l,1),max(l-1,0)
def value(a,m,s1,s2,W):
 t=a*m//W;assert 0<=t<=a
 return (t+((a-t)>>s1))>>s2
small=[]
for W in (4,8,16,32,64,256):
 rows=0
 for d in range(1,W):
  m,x,y=generate(d,W);assert 1<=m<W
  for a in range(W):assert value(a,m,x,y,W)==a//d;rows+=1
 small.append({'modulus':W,'all_positive_divisor_dividend_rows':rows})
W=2**32;M=W-1;rng=random.Random(492)
dens=sorted({1,M,*[2**k+j for k in range(32) for j in (-1,0,1) if 1<=2**k+j<=M]})
basic=[]
for d in dens:
 m,x,y=generate(d,W);a0=(M//d)*d
 for a in sorted({0,1,M-1,M,*[z for z in (d-1,d,d+1,2*d-1,2*d,2*d+1,a0-1,a0,a0+1) if 0<=z<=M]}):
  q=value(a,m,x,y,W);assert q==a//d;basic.append((a,d,m,x,y,q))
for _ in range(2048):
 d=rng.randrange(1,W);a=rng.randrange(W);m,x,y=generate(d,W);basic.append((a,d,m,x,y,a//d))
scale=[];bounds=0
def cdiv(a,b):return (a+b-1)//b
for ep in dens:
 for q in sorted({0,ep-1,ep//2,ep//3}):
  lo=cdiv(q*W,ep);hi=cdiv((q+1)*W,ep)-1;assert lo<=hi
  for a in (lo,hi):assert a*ep//W==q;scale.append((a,ep,q));bounds+=1
for a in (0,1,M):scale.append((a,0,0))
for _ in range(1024):
 a,ep=rng.randrange(W),rng.randrange(W);q=a*ep//W
 if ep:assert cdiv(q*W,ep)<=a<=cdiv((q+1)*W,ep)-1
 scale.append((a,ep,q))
def function(s,name):
 p=re.search(r'^[^\n#]*\b'+name+r'\([^\n]*\)\n\{',s,re.M);assert p
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
def macro(s,n):
 p=re.search(r"^#\s*define "+n+r"\(",s,re.M);assert p;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith("\\"):break
 return "\n".join(ls)+"\n"
ht=head.read_text();struct0=re.search(r'struct reciprocal_value \{.*?\};',ht,re.S).group(0)
gmacro=macro(g.read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0],'do_div')
source='''#include "ordinary_math_v15.h"
typedef uint64_t u64;typedef uint32_t u32;typedef uint8_t u8;
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
static inline int fls(u32 x){return x?32-__builtin_clz(x):0;}
'''+gmacro+struct0+'\n'+function(orig.read_text(),'reciprocal_value')+function(ht,'reciprocal_divide')+function(mathh.read_text(),'reciprocal_scale')
source+='struct basic_row {u32 a,d,m;u8 x,y;u32 q;};static const struct basic_row br[]={\n'+''.join('{'+','.join(str(v)+'U' for v in row)+'},\n' for row in basic)+'};\n'
source+='struct scale_row {u32 a,e,q;};static const struct scale_row sr[]={\n'+''.join('{'+','.join(str(v)+'U' for v in row)+'},\n' for row in scale)+'};\n'
source+='''
int main(void){
 for(size_t i=0;i<sizeof(br)/sizeof(br[0]);i++){
  const struct basic_row*p=br+i;struct reciprocal_value r=reciprocal_value(p->d);
  uint64_t packed=r.m|((u64)r.sh1<<32)|((u64)r.sh2<<40);
  if(r.m!=p->m||r.sh1!=p->x||r.sh2!=p->y||reciprocal_divide(p->a,r)!=p->q)return 1;
  if(native_linux_reciprocal_value_packed_v1(p->d)!=packed||native_linux_reciprocal_divide_scalar_v1(p->a,r.m,r.sh1,r.sh2)!=p->q)return 2;
 }
 for(size_t i=0;i<sizeof(sr)/sizeof(sr[0]);i++){
  const struct scale_row*p=sr+i;
  if(reciprocal_scale(p->a,p->e)!=p->q||native_linux_reciprocal_scale_typed_v1(p->a,p->e)!=p->q)return 3;
 }
 return 0;
}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(hdr,d/hdr.name);profiles=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  cp=d/(name+'.c');cp.write_text(source if name!='bad' else source.replace('reciprocal_divide(p->a,r)!=p->q','reciprocal_divide(p->a,r)!=p->q+1U',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11',*flags,str(cp),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(1 if name=='bad' else 0)
  imports={x.split()[-1] for x in subprocess.check_output(['nm','-D','-u',str(exe)],text=True).splitlines() if x.strip() and x.split()[-1].startswith('native_linux_')}
  if name!='bad':assert imports=={'native_linux_reciprocal_value_packed_v1','native_linux_reciprocal_divide_scalar_v1','native_linux_reciprocal_scale_typed_v1'}
  profiles.append({'name':name,'exit':rc,'elf_sha256':sha(exe.read_bytes()),'actual_native_imports':sorted(imports)})
 print(json.dumps({'original_blobs':{p.name:blob(p.read_bytes()) for p in (orig,head,g,mathh)},'native_pack_sha256':sha(lib.read_bytes()),'native_source_blobs':{n:catalog[n]['source_blob'] for n in ('native_linux_reciprocal_value_packed_v1','native_linux_reciprocal_divide_scalar_v1','native_linux_reciprocal_scale_typed_v1')},'reduced_width_exhaustion':small,'actual_original_C_and_external_pack_basic_rows_per_profile':len(basic),'actual_original_C_and_external_pack_scale_rows_per_profile':len(scale),'actual_inverse_bin_endpoint_rows':bounds,'actual_C_external_profiles':profiles,'transcript_sha256':sha(json.dumps([basic,scale]).encode()),'scope':'All-positive-u32-divisor basic reciprocal numerical proof and reciprocal-scale bin proof. Actual original basic-only source excerpts and ordinary C external pack consumer O0/O2/UBSan. No advanced generation/JIT, arbitrary unqualified tuples, actual kernel/device/state or production replacement.'},indent=2,sort_keys=True))
