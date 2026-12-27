#!/usr/bin/env python3
import hashlib,json,pathlib,re,random,subprocess,sys,tempfile,shutil
P=pathlib.Path;repo,pack=map(lambda p:P(p).resolve(),sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
h=repo/'tests/linux_reference/int_pow_locked/include/linux/math.h';g=repo/'tests/linux_reference/reciprocal_div_locked/include/asm-generic/div64.h';s=repo/'src/linux_ull_round_mixed_scalar_v1.hepta'
assert [blob(p.read_bytes()) for p in (h,g,s)]==['1e8fb3efbc8ce9099e11f43db6ff3088f1570e46','25e7b4b58dcf55a395b9db72e01f2cd220da58a0','b08c3117f1a33c99337084aa4fdb5eb117604005']
lib=pack/'ordinary_math_v15.so';hdr=pack/'ordinary_math_v15.h'
assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
assert sha(hdr.read_bytes())=='1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c'
def offs(d):return (0,d-1,d//2)
def row(n,d,W,m):
 M=(1<<W)-1;c=offs(d)[m];q=((n+c)&M)//d;ref=(n+c)//d
 assert (q!=ref)==(n>M-c)
 if q!=ref:assert q==0 and ref>0
 return q,ref
small=[]
for W in range(2,9):
 M=(1<<W)-1;count=0;bad=[0,0,0]
 for d in range(1,M+1):
  for n in range(M+1):
   for m in range(3):
    q,r=row(n,d,W,m);count+=1;bad[m]+=q!=r
 assert bad==[sum(offs(d)[m] for d in range(1,M+1)) for m in range(3)]
 small.append({'width':W,'rows':count,'divergence_by_mode':bad})
M=(1<<64)-1;U=(1<<32)-1;rng=random.Random(494)
divs={1,U,*[d for k in range(32) for d in ((1<<k)-1,1<<k,(1<<k)+1) if 1<=d<=U],*[rng.randrange(1,U+1) for _ in range(64)]}
rows=[];bad=[0,0,0];rescued=0
for d in sorted(divs):
 for m,c in enumerate(offs(d)):
  ns={0,1,M,M-1,*[n for n in (M-c-1,M-c,M-c+1,M-c+2,d-1,d,d+1,2*d-1,2*d,2*d+1,(M//d)*d-1,(M//d)*d,(M//d)*d+1) if 0<=n<=M]}
  for n in sorted(ns):
   q,r=row(n,d,64,m);rows.append((m,n,d,q));bad[m]+=q!=r
   if m==1 and n+d==M+1:assert q==r;rescued+=1
def macro(s,n):
 p=re.search(r'^#\s*define '+n+r'\(',s,re.M);assert p;out=[]
 for l in s[p.start():].splitlines():
  out.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(out)+'\n'
base='#include "ordinary_math_v15.h"\n'+macro(g.read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0],'do_div')+''.join(macro(h.read_text(),n) for n in ('DIV_ROUND_DOWN_ULL','DIV_ROUND_UP_ULL','DIV_ROUND_CLOSEST_ULL'))
base+='struct row{uint32_t m;uint64_t n;uint32_t d;uint64_t q;};static const struct row rows[]={\n'+''.join('{%dU,%dULL,%dU,%dULL},\n'%r for r in rows)+'};\n'
base+='''
int main(void){
 for(size_t j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  const struct row*p=rows+j;uint64_t n=p->n;uint32_t d=p->d;uint64_t v;
  if(p->m==0)v=DIV_ROUND_DOWN_ULL(n,d);
  else if(p->m==1)v=DIV_ROUND_UP_ULL(n,d);
  else v=DIV_ROUND_CLOSEST_ULL(n,d);
  if(v!=p->q)return 1;
  if(native_linux_ull_round_mixed_flags_v1(p->m,3,2,n,d)!=0)return 2;
  if(native_linux_ull_round_mixed_kernel_value_v1(p->m,3,2,n,d)!=v)return 3;
 }
 return 0;
}
'''
profiles=[]
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(hdr,d/hdr.name)
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  c=d/(n+'.c');c.write_text(base if n!='bad' else base.replace('v!=p->q','v!=p->q+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11',*flags,str(c),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(n=='bad')
  profiles.append({'name':n,'exit':rc,'elf_sha256':sha(exe.read_bytes())})
print(json.dumps({'original_source_blobs':{p.name:blob(p.read_bytes()) for p in (h,g,s)},'native_pack_sha256':sha(lib.read_bytes()),'reduced_width_exhaustive':small,'actual_original_C_rows_per_profile':len(rows),'actual_native_calls_per_profile':2*len(rows),'actual_threshold_divergence_by_mode':bad,'actual_ceil_intermediate_carry_rescued_rows':rescued,'profiles':profiles,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'u64 dividend and positive u32 divisor original rounding raw value theorem; explicit preserved wrap, not production replacement or mixed off-contract domain claim.'},indent=2,sort_keys=True))
