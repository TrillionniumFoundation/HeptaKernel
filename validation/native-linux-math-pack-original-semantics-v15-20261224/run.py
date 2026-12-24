#!/usr/bin/env python3
"""Real ordinary C external pack consumer of original-semantics corner cases."""
import hashlib,json,pathlib,re,shutil,subprocess,sys,tempfile
sys.dont_write_bytecode=True
P=pathlib.Path
repo,pack,align=map(P,sys.argv[1:4]);repo=repo.resolve();pack=pack.resolve();align=align.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
lib=pack/'ordinary_math_v15.so';header=pack/'ordinary_math_v15.h'
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
assert sha(header.read_bytes())=="1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c"
pins={
'validation/native-linux-rational-midpoint-proof-20261224/receipt.json':'e75de1c8a5eaf49864d3fe07a8261ff97628f710',
'validation/native-linux-mult-frac-overflow-proof-20261224/receipt.json':'861f15ce92dc63f7d4c5dd2c30136052bbe56d3a',
'validation/native-linux-wide-math-proof-20261224/receipt.json':'8aa6a5765a592b7ac939ea7b234c38d83e56e1b1',
'validation/native-linux-u128-shl-check-values-20261224/receipt.json':'aa7f16df8d7fc3ae45447cd2203bda9017c2ed02',
'validation/native-linux-align-mixed-values-20261224/receipt.json':'98d39ec036c6107c7297fffe57c1c0567c53bc7b',
'validation/native-linux-sector-numeric-alias-values-20261224/receipt.json':'7c57ece7fad4a723187a5c83136010add0826473'}
for p,h in pins.items():assert blob((repo/p).read_bytes())==h
r=repo/'tests/linux_reference';mathh=r/'polynomial_locked/include/linux/math.h';const=r/'math_align_locked/include/uapi/linux/const.h';overflow=r/'overflow_values_locked/include/linux/overflow.h';rat=r/'rational_locked/lib/math/rational.c';rath=r/'rational_locked/include/linux/rational.h'
assert [blob(p.read_bytes()) for p in (mathh,const,overflow,rat,align)]==["1e8fb3efbc8ce9099e11f43db6ff3088f1570e46","565f309b9df8b158b8c5f91ccec25b55e957480d","a8cb6319b4fb7cffea42067464e4de817f8c3761","d2c34e629ee1d246548dd84f276852e237e10a1b","02dd8626b5c5aa59d2ee0b15799b6e9adb343f65"]
def macro(s,n):
 p=re.search(r'^#define '+n+r'(?:\(|\s+)',s,re.M);assert p;ls=[]
 for line in s[p.start():].splitlines():
  ls.append(line)
  if not line.endswith('\\'):break
 return '\n'.join(ls)+'\n'
ov=overflow.read_text();check=re.search(r'static __always_inline bool __must_check __must_check_overflow\([^\n]*\)\n\{.*?\n\}',ov,re.S).group(0)
base='''#include "ordinary_math_v15.h"
#include <limits.h>
#include <string.h>
#include <linux/rational.h>
#define __must_check
#define unlikely(x) (x)
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
typedef unsigned __int128 U128;
extern uint64_t mul_u64_add_u64_div_u64(uint64_t a,uint64_t b,uint64_t c,uint64_t d);
'''+check+'\n'+macro(ov,'check_shl_overflow')+macro(mathh.read_text(),'mult_frac')+macro(const.read_text(),'__ALIGN_KERNEL')+macro(const.read_text(),'__ALIGN_KERNEL_MASK')+''.join(macro(align.read_text(),n) for n in ('ALIGN','ALIGN_DOWN','__ALIGN_MASK','IS_ALIGNED'))
base+='''
#define M UINT64_MAX
#define U UINT32_MAX
int main(void){
 /* Exact original nearest-ratio midpoint wrap: preserve old result. */
 unsigned long p=9,q=9;uint64_t ri[4]={1,M-1,1,UINT64_C(9223372036854775808)},ro[2]={9,9};
 rational_best_approximation(ri[0],ri[1],ri[2],ri[3],&p,&q);
 if(p!=0||q!=1||native_linux_rational_best_approximation_v1(ri,sizeof(ri),ro,sizeof(ro))||ro[0]!=p||ro[1]!=q)return 1;
 ri[0]=27;ri[1]=32;ri[2]=16;ri[3]=16;
 rational_best_approximation(ri[0],ri[1],ri[2],ri[3],&p,&q);
 if(p!=11||q!=13||native_linux_rational_best_approximation_v1(ri,sizeof(ri),ro,sizeof(ro))||ro[0]!=p||ro[1]!=q)return 2;
 /* Original i386 witness is independently locked in the prior receipt. */
 if(native_linux_rational_best_approximation32_packed_v1(1,U-1,1,UINT32_C(2147483648))!=UINT64_C(4294967296))return 3;
 /* Uniform unsigned remainder-product wrapping, mathematical quotient fits. */
 uint64_t x=2,n=UINT64_C(9223372036854775808),d=3;
 uint64_t raw=mult_frac(x,n,d),ideal=(uint64_t)(((U128)x*n)/d);
 if(raw!=0||ideal!=UINT64_C(6148914691236517205)||native_linux_mult_frac_u64_scalar_v1(x,n,d)!=raw)return 4;
 uint32_t x32=2,n32=UINT32_C(2147483648),d32=3,raw32=mult_frac(x32,n32,d32);
 if(raw32!=0||((uint64_t)x32*n32)/d32!=UINT32_C(1431655765)||native_linux_mult_frac_u32_scalar_v1(x32,n32,d32)!=raw32)return 5;
 /* The quotient product alone wrapping is not a modulo discrepancy. */
 x=M;n=2;d=1;raw=mult_frac(x,n,d);
 if(raw!=M-1||raw!=(uint64_t)(((U128)x*n)/d)||native_linux_mult_frac_u64_scalar_v1(x,n,d)!=raw)return 6;
 /* Strict signed domain refuses source intermediate even when final fits.
    Original wrap result is only called in the -fwrapv profiles. */
 int64_t sx=INT64_MAX-1,sn=2,sd=INT64_MAX;
 if(native_linux_mult_frac_i64_strict_ok_v1(sx,sn,sd)||native_linux_mult_frac_i64_wrap_scalar_v1(sx,sn,sd)!=0)return 7;
 #ifdef WRAP
 if(mult_frac(sx,sn,sd)!=0)return 8;
 #endif
 if(native_linux_mult_frac_i64_strict_ok_v1(7,-3,2)!=true||native_linux_mult_frac_i64_wrap_scalar_v1(7,-3,2)!=mult_frac((int64_t)7,(int64_t)-3,(int64_t)2))return 9;
 /* Generic original saturation ambiguity must retain exact fit flag. */
 if(mul_u64_add_u64_div_u64(M,1,0,1)!=M||native_linux_mul_u64_add_u64_div_u64_generic_linked_v1(M,1,0,1)!=M||!native_linux_mul_u64_add_u64_div_u64_fit_linked_v1(M,1,0,1))return 10;
 if(mul_u64_add_u64_div_u64(M,M,M,1)!=M||native_linux_mul_u64_add_u64_div_u64_generic_linked_v1(M,M,M,1)!=M||native_linux_mul_u64_add_u64_div_u64_fit_linked_v1(M,M,M,1))return 11;
 /* Original checked shift unsigned128 narrowing to ULL64. Do not execute original UB count64. */
 U128 a=((U128)1<<64)|3,b;bool over=check_shl_overflow(a,1,&b);
 if(!over||b!=6||native_linux_u128_shl_check_flags_v1(0,1,1,3)!=8||native_linux_u128_shl_check_low_v1(0,1,1,3)!=6)return 12;
 over=check_shl_overflow(a,128,&b);
 if(!over||b!=3||native_linux_u128_shl_check_flags_v1(0,128,1,3)!=12||native_linux_u128_shl_check_low_v1(0,128,1,3)!=3)return 13;
 if(native_linux_u128_shl_check_flags_v1(0,64,0,1)!=2||native_linux_u128_shl_check_low_v1(0,64,0,1)!=0)return 14;
 /* Original complement at declared mask width; not pointer macros. */
 uint64_t ux=UINT64_C(4294967296);uint32_t mask=3;
 if(__ALIGN_MASK(ux,mask)!=0||native_linux_align_mixed_projection_v1(0,2,3,2,ux,mask)!=0)return 15;
 uint8_t small=5;uint32_t large=256;
 if(IS_ALIGNED(small,large)||native_linux_align_mixed_projection_v1(0,3,0,2,small,large)!=0||native_linux_align_mixed_projection_v1(1,3,0,2,small,large)!=4)return 16;
 /* Selected original ILP32-vs-LP64 unit alias values already independently measured. */
 if(native_linux_sector_round_alias_value_v1(0,3,5,UINT64_C(4294967297))!=1||native_linux_sector_round_alias_value_v1(1,3,5,UINT64_C(4294967297))!=UINT64_C(4294967301))return 17;
 return 0;
}
'''
sys.path.insert(0,str(repo/'tests'))
import test_linux_wide_mul_div_v1_native as oldwide
generic,_=oldwide.originals_source()
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(header,d/header.name)
 inc=d/'linux';inc.mkdir();(inc/'rational.h').write_bytes(rath.read_bytes());(inc/'compiler.h').write_text('');(inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
 (inc/'minmax.h').write_text('#define min(x,y) ((x)<(y)?(x):(y))\n');(inc/'limits.h').write_text('#include <limits.h>\n');(inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n')
 g=d/'wide.c';g.write_text(generic)
 results=[]
 for name,flags in [('O0_wrap',['-O0','-fwrapv','-DWRAP']),('O2_wrap',['-O2','-fwrapv','-DWRAP']),('O2_strict_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('bad',['-O2','-fwrapv','-DWRAP'])]:
  cp=d/(name+'.c');cp.write_text(base if name!='bad' else base.replace('ideal!=UINT64_C(6148914691236517205)','ideal==UINT64_C(6148914691236517205)',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11',*flags,'-I',str(d),str(cp),str(g),str(rat),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  r0=subprocess.run([str(exe)],env={'PATH':''},capture_output=True);assert r0.returncode==(4 if name=='bad' else 0),(name,r0.returncode,r0.stderr)
  imports={x.split()[-1] for x in subprocess.check_output(['nm','-D','-u',str(exe)],text=True).splitlines() if x.strip() and x.split()[-1].startswith('native_linux_')}
  results.append({'name':name,'exit':r0.returncode,'elf_sha256':sha(exe.read_bytes()),'actual_native_import_symbols':sorted(imports)})
 print(json.dumps({'math_pack_sha256':sha(lib.read_bytes()),'header_sha256':sha(header.read_bytes()),'source_fixture_sha256':sha(base.encode()),'prior_exact_evidence_blobs':pins,'actual_C_profiles':results,'positive_corner_check_groups_each_wrap_profile':17,'positive_corner_check_groups_strict_profile':16,'scope':'Independent actual ordinary C external pack consumer tying original raw rational, mult_frac, generic wide, unsigned128 checked-shift and mixed integer mask semantics to verified HIA entry results. Explicit original source UB not executed in strict profile; original i386-specific alias witnesses come from pinned prior actual original C receipts. No actual disk/clock/device/address/pointer macros, kernel state or production integration.'},indent=2,sort_keys=True))
