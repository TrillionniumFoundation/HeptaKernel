#!/usr/bin/env python3
"""Original pure binary GCD bound and ordinary external value ABI."""
import hashlib,json,math,pathlib,random,re,subprocess,sys,tempfile,shutil
P=pathlib.Path;repo,orig,pack=map(lambda p:P(p).resolve(),sys.argv[1:4])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
assert blob(orig.read_bytes())=='62efca6787aef244b769b82a28b36aa304db2104'
p=repo/'src/linux_binary_gcd_values_scalar_v1.hepta';assert blob(p.read_bytes())=='2530214540664a83aae522c4d3aba8c3cb573a1e'
lib=pack/'ordinary_math_v15.so';hdr=pack/'ordinary_math_v15.h'
assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
assert sha(hdr.read_bytes())=='1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c'
def trace(a,b,W):
 M=(1<<W)-1;assert 0<=a<=M and 0<=b<=M
 g=math.gcd(a,b)
 if not a or not b:assert a|b==g;return 0
 r=a|b;s=(r&-r).bit_length()-1
 a//=a&-a;b//=b&-b;count=0;S=a+b
 while True:
  assert a%2==b%2==1 and math.gcd(a,b)<<s==g
  if min(a,b)==1:assert r&-r==g;break
  if a==b:assert a<<s==g;break
  if a<b:a,b=b,a
  diff=a-b;assert diff>0 and diff%2==0
  a=diff//(diff&-diff);count+=1
  assert 2*(a+b)<=S;S=a+b
 assert count<=max(0,W-2)
 return count
small=[]
for W in range(1,10):
 maxit=0;count=0;witness=None
 for a in range(1<<W):
  for b in range(1<<W):
   i=trace(a,b,W);count+=i
   if i>maxit:maxit=i;witness=(a,b)
 assert maxit==max(0,W-2)
 if W>=3:assert trace((1<<W)-3,3,W)==W-2
 small.append({'width':W,'all_pairs':1<<(2*W),'total_subtractions':count,'maximum_subtractions':maxit,'witness':witness})
rng=random.Random(496);rows=[];maxima={}
for W in (32,64):
 M=(1<<W)-1;v=[0,1,2,3,5,M,M-1,M-2,1<<(W-1)]
 pairs=[(a,b) for a in v for b in v]+[(rng.getrandbits(W),rng.getrandbits(W)) for _ in range(512)]
 pairs.extend(((1<<k)-1,(1<<k)-3) for k in range(2,W+1))
 pairs.append(((1<<W)-3,3))
 maxima[str(W)]=max(trace(a,b,W) for a,b in pairs);assert maxima[str(W)]==W-2
 rows.extend((W,a,b,math.gcd(a,b)) for a,b in pairs)
body=re.search(r'static unsigned long binary_gcd\([^\n]+\)\n\{.*?\n\}',orig.read_text(),re.S).group(0)
base='#include "ordinary_math_v15.h"\n#define __ffs(x) __builtin_ctzl(x)\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\n'+body
base+='\nunsigned long ordinary_gcd(unsigned long a,unsigned long b){return !a||!b?a|b:binary_gcd(a,b);}\n'
base+='struct row {uint32_t w;uint64_t a,b,g;};static const struct row rows[]={\n'+''.join('{%dU,%dULL,%dULL,%dULL},\n'%r for r in rows)+'};\n'
base+='''
int main(void){
 for(size_t j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  const struct row*p=rows+j;
  if(ordinary_gcd(p->a,p->b)!=p->g)return 1;
  if(p->w==32){
   if(native_linux_binary_gcd32_value_v1(p->a,p->b)!=p->g||native_linux_gcd32_v1(p->a,p->b)!=p->g)return 2;
  }else if(native_linux_binary_gcd64_value_v1(p->a,p->b)!=p->g||native_linux_gcd64_v1(p->a,p->b)!=p->g)return 3;
 }
 return 0;
}
'''
profiles=[]
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(hdr,d/hdr.name)
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  c=d/(n+'.c');c.write_text(base if n!='bad' else base.replace('!=p->g','!=p->g+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11',*flags,str(c),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(n=='bad')
  profiles.append({'name':n,'exit':rc,'elf_sha256':sha(exe.read_bytes())})
print(json.dumps({'original_gcd_blob':blob(orig.read_bytes()),'pure_original_body_sha256':sha(body.encode()),'candidate_source_blob':blob(p.read_bytes()),'native_pack_sha256':sha(lib.read_bytes()),'reduced_width_complete_traces':small,'actual_original_C_rows_per_profile':len(rows),'actual_external_pack_calls_per_profile':2*len(rows),'full_width_observed_subtraction_max':maxima,'profiles':profiles,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Pure supplied binary GCD branch, exact mathematical bound and original ordinary C/external pack values. No external dispatcher, actual kernel/privileged state or production.'},indent=2,sort_keys=True))
