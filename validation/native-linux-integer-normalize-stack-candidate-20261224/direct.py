#!/usr/bin/env python3
"""Exact ordinary normalization value proof witnesses including raw kind alias."""
import pathlib,ctypes as C,hashlib,json,random,subprocess,sys,tempfile
P=pathlib.Path;repo,pack,cc=map(lambda p:P(p).resolve(),sys.argv[1:4])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
old=repo/'src/linux_integer_promotion_scalar_v1.hepta';new=repo/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
assert blob(old.read_bytes())=='42791f74d9e50f2cf0bf297f69ed9577273f2a2a'
assert old.read_text().split('fn native_linux_integer_common_kind_v1(',1)[1]==new.read_text().split('fn native_linux_integer_common_kind_v1(',1)[1]
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
oldlib=C.CDLL(str(lib));f=oldlib.native_linux_integer_normalize_v1;f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64
M=(1<<64)-1;rng=random.Random(497)
def model(k,x):
 width=8<<(k&3);low=x&((1<<width)-1)
 return (low-(1<<width) if k>=4 and low>=1<<(width-1) else low)&M
pairs=[]
for k in [*range(32),2**32-1,2**32,2**63,M]:
 for x in sorted({0,1,M,M-1,*[z for j in range(64) for z in ((1<<j)-1,1<<j,(1<<j)+1) if z<=M],*[rng.getrandbits(64) for _ in range(32)]}):
  pairs.append((k,x,model(k,x)))
for _ in range(2048):
 k,x=rng.getrandbits(64),rng.getrandbits(64);pairs.append((k,x,model(k,x)))
assert all(f(k,x)==y for k,x,y in pairs)
def obj_by_sha(h):
 found=[o for o in (pack/'objects').glob('*.o') if sha(o.read_bytes())==h];assert len(found)==1;return found[0]
deps=[obj_by_sha(h) for h in ('62eac867a34d259ab327aa68ca88ff11fe9d3230a5dcfd396af7c6e6c28b42b2','ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33')]
base='''
#include <stdint.h>
#include <stddef.h>
uint64_t native_linux_integer_normalize_v1(uint64_t,uint64_t);
uint64_t original_cast(uint64_t k,uint64_t x){
 if(k>=4){
  switch(k&3){case 0:return (uint64_t)(int8_t)x;case 1:return (uint64_t)(int16_t)x;case 2:return (uint64_t)(int32_t)x;default:return x;}
 }else{
  switch(k&3){case 0:return (uint8_t)x;case 1:return (uint16_t)x;case 2:return (uint32_t)x;default:return x;}
 }
}
'''
base+='struct row{uint64_t k,x,y;};static const struct row rows[]={\n'+''.join('{%dULL,%dULL,%dULL},\n'%r for r in pairs)+'};\n'
base+='int main(void){for(size_t j=0;j<sizeof(rows)/sizeof(rows[0]);j++){const struct row*p=rows+j;if(original_cast(p->k,p->x)!=p->y)return 1;if(native_linux_integer_normalize_v1(p->k,p->x)!=p->y)return 2;}return 0;}\n'
profiles=[]
with tempfile.TemporaryDirectory() as td:
 d=P(td);o=d/'new.o';o.write_bytes(subprocess.check_output([str(cc)],input=new.read_bytes(),env={'PATH':''}));assert o.read_bytes()==subprocess.check_output([str(cc)],input=new.read_bytes(),env={'PATH':''})
 so=d/'new.so';subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),str(o),*map(str,deps)])
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2'])]:
  c=d/(n+'.c');c.write_text(base if n!='bad' else base.replace('!=p->y','!=p->y+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11',*flags,str(c),'-L'+str(d),'-l:new.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  rc=subprocess.run([str(exe)],env={'PATH':''}).returncode;assert rc==(n=='bad')
  profiles.append({'name':n,'exit':rc,'elf_sha256':sha(exe.read_bytes())})
 print(json.dumps({'old_source_blob':blob(old.read_bytes()),'candidate_source_blob':blob(new.read_bytes()),'new_object_sha256':sha(o.read_bytes()),'old_pack_sha256':sha(lib.read_bytes()),'source_tail_other_six_exports_unchanged':True,'old_native_model_rows':len(pairs),'actual_C_and_candidate_rows_per_positive_profile':len(pairs),'profiles':profiles,'transcript_sha256':sha(json.dumps(pairs).encode()),'scope':'Original abstract numeric type normalization projection. Width 8/16/32/64, all k raw alias semantics retained, plain GCC fixed-width value casts as independent C comparator. No production.'},sort_keys=True,indent=2))
