#!/usr/bin/env python3
"""Pure integer-square-root invariant, original C and external ABI witnesses."""
import hashlib,json,math,pathlib,re,subprocess,sys,tempfile,shutil,random
P=pathlib.Path
repo,pack=map(lambda p:P(p).resolve(),sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
orig=repo/'tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c'
head=repo/'tests/linux_reference/int_pow_locked/include/linux/math.h'
src=[repo/'src/linux_int_sqrt_v1.hepta',repo/'src/linux_int_sqrt_typed_v1.hepta']
assert [blob(p.read_bytes()) for p in [orig,head,*src]]==['a8170bb9142f396263a4164db4d83ba56665bdef','1e8fb3efbc8ce9099e11f43db6ff3088f1570e46','890bf1f86f1b5bf55ad7a501a67d93d79ab16222','7c83ee69566242fb35ff122bc8a7d6edb0f94536']
lib=pack/'ordinary_math_v15.so';hdr=pack/'ordinary_math_v15.h'
assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
assert sha(hdr.read_bytes())=='1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c'
def trace(N,W):
 R=1<<(W//2);p=R//2;x=N;y=r=0;skips=takes=0;steps=0
 while p:
  assert r%(2*p)==0 and r+2*p<=R and r*r<=N<(r+2*p)**2
  assert x==N-r*r and y==2*r*p
  b=y+p*p;assert 3*b<=R*R and 0<=y<=b
  y//=2
  if x>=b:x-=b;y+=p*p;r+=p;takes+=1
  else:skips+=1
  assert r*r<=N<(r+p)**2 and y==r*p and x==N-r*r
  p//=2;steps+=1
 assert y==r==math.isqrt(N)
 return takes,skips,steps
small=[]
for W in (2,4,6,8,10,12,14,16):
 sums=[0,0,0]
 for n in range(1<<W):
  for i,v in enumerate(trace(n,W)):sums[i]+=v
 small.append({'width':W,'inputs':1<<W,'takes':sums[0],'skips':sums[1],'iterations':sums[2]})
def fn(s,n):
 p=re.search(r'^[^\n#]*\b'+n+r'\([^\n]*\)\n\{',s,re.M);assert p
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
base='#include "ordinary_math_v15.h"\n#include <limits.h>\ntypedef uint32_t u32;typedef uint64_t u64;\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\n'
base+=fn(orig.read_text(),'int_sqrt')+fn(head.read_text(),'int_sqrt64')
rng=random.Random(493)
rows=[]
for W in (32,64):
 R=1<<(W//2);M=R*R-1
 roots={0,1,2,R-1,R-2,*[r for k in range(W//2) for r in ((1<<k)-1,1<<k,(1<<k)+1) if r<R]}
 roots.update(rng.randrange(R) for _ in range(64))
 vals={v for r in roots for v in (r*r-1,r*r,r*r+1,(r+1)**2-1,(r+1)**2) if 0<=v<=M}
 for k in range(W):vals.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<=M)
 for n in sorted(vals):
  trace(n,W);rows.append((W,n,math.isqrt(n)))
base+='struct row {uint32_t w; uint64_t n,r;};static const struct row rows[]={\n'+''.join('{%dU,%dULL,%dULL},\n'%r for r in rows)+'};\n'
base+='''
int main(void){
 for(size_t i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
  const struct row *p=rows+i;uint64_t n=p->n,r=p->r;
  if(int_sqrt64(n)!=r)return 1;
  if(p->w==32){
   if(native_linux_int_sqrt32_v1(n)!=r||native_linux_int_sqrt_u32_typed_v1((u32)n)!=r)return 2;
   if(native_linux_int_sqrt32_v1(n|(1ULL<<63))!=r)return 3;
  }else if(native_linux_int_sqrt64_v1(n)!=r||native_linux_int_sqrt64_typed_v1(n)!=r)return 4;
 }
 return 0;
}
'''
profiles=[]
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(hdr,d/hdr.name);shutil.copyfile(lib,d/lib.name)
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  c=d/(name+'.c');c.write_text(base if name!='bad' else base.replace('int_sqrt64(n)!=r','int_sqrt64(n)!=r+1ULL',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11',*flags,str(c),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(name=='bad')
  imports={l.split()[-1] for l in subprocess.check_output(['nm','-D','-u',str(exe)],text=True).splitlines() if l.strip() and l.split()[-1].startswith('native_linux_')}
  if name!='bad':assert imports=={'native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1','native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1'}
  profiles.append({'name':name,'exit':rc,'native_imports':sorted(imports),'elf_sha256':sha(exe.read_bytes())})
print(json.dumps({'source_blobs':{str(p.relative_to(repo)):blob(p.read_bytes()) for p in [orig,head,*src]},'pack_sha256':sha(lib.read_bytes()),'reduced_width_complete_traces':small,'actual_original_C_rows_per_profile':len(rows),'actual_native_calls_per_profile':sum(3 if w==32 else 2 for w,_,_ in rows),'profiles':profiles,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Original full-width integer square-root source proof and ordinary external pack witnesses, no production replacement or machine-code formal claim.'},indent=2,sort_keys=True))
