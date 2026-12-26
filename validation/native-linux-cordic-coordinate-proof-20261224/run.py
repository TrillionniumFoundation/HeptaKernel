#!/usr/bin/env python3
"""Exact rational constants and original fixed-coordinate external ABI."""
from fractions import Fraction as F
import hashlib,json,pathlib,re,subprocess,sys,tempfile,shutil
P=pathlib.Path;repo,pack=map(lambda p:P(p).resolve(),sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
ref=repo/'tests/linux_reference/cordic_locked';orig=ref/'lib/math/cordic.c';head=ref/'include/linux/cordic.h';native=repo/'src/linux_cordic_scalar_v1.hepta'
assert [blob(p.read_bytes()) for p in (orig,head,native)]==['8ef27c12956f5a809dd5aa831658ee3bf0621735','3d656f54d64f6247f47264544ea0826f5bfa1153','e070e94f0726784facaf84ad2685993d0a6abaad']
lib=pack/'ordinary_math_v15.so';hdr=pack/'ordinary_math_v15.h'
assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
assert sha(hdr.read_bytes())=='1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c'
T=list(map(int,re.findall(r'\d+',orig.read_text().split('static const s32 arctan_table[] = {')[1].split('};')[0])))
g=int(re.search(r'CORDIC_ANGLE_GEN\s+(\d+)',head.read_text()).group(1));S=1<<16
assert len(T)==18 and g==39797
def atan(x):
 assert 0<x<=F(1,2)
 s=sum((-1)**i*x**(2*i+1)/F(2*i+1) for i in range(32))
 return s,s+x**65/65
a,b=atan(F(1,5));c,d=atan(F(1,239));plo,phi=16*a-4*d,16*b-4*c
assert F(3)<plo<phi<F(22,7)
bounds=[]
for k,v in enumerate(T):
 if k==0:lo=hi=F(45*S)
 else:
  l,h=atan(F(1,1<<k));lo=l*180*S/phi;hi=h*180*S/plo
 assert F(v)-F(1,2)<=lo<=hi<=F(v)+F(1,2)
 bounds.append((str(lo-v),str(hi-v)))
G2=F(1)
for k in range(18):G2*=1+F(1,4**k)
assert G2<F(25,9)
assert (g-F(1,2))**2*G2<S*S<(g+F(1,2))**2*G2
B=[90*S]
for t in T:B.append(max(t,B[-1]-t))
assert B[-1]==29 and sum(T)<2**31
err=F(17)*F(3,2)*F(5,3)+F(5,6)+F(38)*F(22,7)/180
assert err<44 and g*F(5,3)+F(17)*F(3,2)*F(5,3)<66400
def model(theta):
 t=theta*S;sgn=1 if t>=0 else -1
 pre=t+sgn*180*S
 remainder=sgn*(abs(pre)%(360*S))
 t=remainder-sgn*180*S
 side=1
 if t>90*S:t-=180*S;side=-1
 elif t<-90*S:t+=180*S;side=-1
 a=0;x,y=g,0
 for k,v in enumerate(T):
  di=1 if t>a else -1
  x,y,a=x-di*(y//(1<<k)),y+di*(x//(1<<k)),a+di*v
  assert abs(t-a)<=B[k+1]
 return ((x*side)&0xffffffff)|(((y*side)&0xffffffff)<<32)
rows=[(a,model(a)) for a in range(-180,181)]
csrc='#include "ordinary_math_v15.h"\n#include <linux/cordic.h>\nstruct row{int32_t a;uint64_t expected;};static const struct row r[]={\n'+''.join('{%d,%dULL},\n'%r for r in rows)+'};\n'
csrc+='''
int main(void){
 for(size_t j=START;j<sizeof(r)/sizeof(r[0]);j++){
  struct cordic_iq q=cordic_calc_iq(r[j].a);
  uint64_t v=(uint32_t)q.i|((uint64_t)(uint32_t)q.q<<32);
  if(v!=r[j].expected)return 1;
  if(native_linux_cordic_iq_packed_v1(r[j].a)!=v)return 2;
 }
 return 0;
}
'''
profiles=[]
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir()
 (d/'linux/types.h').write_text('#include <stdint.h>\ntypedef int32_t s32;\n')
 (d/'linux/module.h').write_text('#define EXPORT_SYMBOL(x)\n#define MODULE_DESCRIPTION(x)\n#define MODULE_AUTHOR(x)\n#define MODULE_LICENSE(x)\n')
 shutil.copyfile(head,d/'linux/cordic.h');shutil.copyfile(lib,d/lib.name);shutil.copyfile(hdr,d/hdr.name)
 for name,flags,start in [('kernel_O0',['-O0','-fno-strict-overflow'],0),('kernel_O2',['-O2','-fno-strict-overflow'],0),('kernel_UBSan',['-O2','-fno-strict-overflow','-fsanitize=undefined','-fno-sanitize-recover=all'],0),('strict_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],180),('bad',['-O2','-fno-strict-overflow'],0)]:
  c=d/(name+'.c');c.write_text(csrc if name!='bad' else csrc.replace('v!=r[j].expected','v!=(r[j].expected^1ULL)',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11',*flags,'-I'+str(d),'-DSTART='+str(start),str(orig),str(c),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(name=='bad')
  profiles.append({'name':name,'exit':rc,'rows_if_positive':361-start if name!='bad' else 0,'elf_sha256':sha(exe.read_bytes())})
print(json.dumps({'original_blobs':{p.name:blob(p.read_bytes()) for p in (orig,head,native)},'table_rounding_interval_digests':[sha(json.dumps(v).encode()) for v in bounds],'gain_square':str(G2),'quantized_residual_bounds':B,'euclidean_error_upper_fraction':str(err),'actual_external_pack_sha256':sha(lib.read_bytes()),'profiles':profiles,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Documented integer-angle purely numerical fixed coordinate error bound; no external signal, hardware, actual kernel, machine-code proof or production replacement.'},indent=2,sort_keys=True))
