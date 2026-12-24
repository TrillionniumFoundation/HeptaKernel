#!/usr/bin/env python3
"""Algebraic invariant cross-check and reduced-width exhaustive ordinary values."""
import ctypes as C,hashlib,itertools,json,pathlib,sys
P=pathlib.Path
src,pack=map(P,sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
paths=['linux_wide_product_scalar_v1.hepta','linux_wide_mul_div_linked_scalar_v1.hepta','linux_wide_mul_shift_scalar_v1.hepta','linux_xprod64_scalar_v1.hepta']
pins=['ec2df22c80463928c674c00d177f62f324efaee5','', 'ec61a689443aad326bd4710a76ba837aa03a4e6e','9cabafbbd3c4b573f1c46c6aec4531f5c2eed715']
cat=json.loads((pack/'catalog.json').read_text());assert cat['source_head']=='2c849f7913840d7b34e8757671a2030caa0ac7f7'
for i,p in enumerate(paths):
 b=(src/p).read_bytes();pin=blob(b)
 if pins[i]:assert pins[i]==pin
 else:
  expect=cat['exports']['native_linux_mul_u64_add_u64_div_u64_generic_linked_v1']['source_blob'];assert pin==expect;pins[i]=pin
# Bind the proof to the reviewed numerical operation sequences. This is not a
# general formal source parser or machine code verifier.
p0=(src/paths[0]).read_text();p1=(src/paths[1]).read_text();p2=(src/paths[2]).read_text();p3=(src/paths[3]).read_text()
for snippet in ['mid:u64 = int.add.wrap(partial,p2lo)','h2:u64 = int.add.wrap(h1,midhi)','carry:bool = compare.lt(added,low)']:assert snippet in p0
for snippet in ['good:bool = compare.lt(fh,fdv)','reduce:bool = bool.or(carry,large)','remainder:u64 = int.sub.wrap(sr,sd)','with_bit:u64 = bit.or(sq,oneq)']:assert snippet in p1
for snippet in ['from_low:u64 = int.shr.checked(cl,cs)','from_hi:u64 = int.shl.checked(ch,comp)','combined:u64 = bit.or(from_low,from_hi)']:assert snippet in p2
assert 'branch bias calc(m,n,m) calc(m,n,zero)' in p3
def product(a,b,c,w,mut=None):
 B=1<<(w//2);W=1<<w;mask=W-1
 a1,a0=divmod(a,B);b1,b0=divmod(b,B)
 p0,p1,p2,p3=a0*b0,a0*b1,a1*b0,a1*b1
 mid=p0//B+p1%B+p2%B;hi=p3+p1//B+p2//B+(0 if mut=='no_mid' else mid//B)
 lo=a*b%W;added=(lo+c)%W;carry=added<lo
 return ((hi+(carry and mut!='no_carry'))%W,added)
def divide(hi,lo,d,w,mut=None):
 W=1<<w;assert d and hi<d
 r=hi;q=0;prefix=hi
 for i in range(w-1,-1,-1):
  e=(lo>>i)&1;z=2*r+e;word=z%W;carry=r>=(W//2);reduce=(carry and mut!='ignore_carry') or word>=d
  q=2*q+reduce;r=(word-d)%W if reduce else word;prefix=2*prefix+e
  if mut is None:assert prefix==q*d+r and 0<=r<d and 0<=q<W
 return q,r
def sh(hi,lo,s,w):
 W=1<<w
 if s==0:return lo
 if s<w:return ((lo>>s)|((hi<<(w-s))%W))
 return hi>>(s-w)
def xprod(m,n,b,w,fast):
 B=1<<(w//2);W=1<<w;m1,m0=divmod(m,B);n1,n0=divmod(n,B)
 if fast:
  assert m1+m0<B
  x=m0*n0+(m if b else 0);assert x<W
  x=x//B+m0*n1+m1*n0;assert x<W
  x=x//B+m1*n1
 else:
  x=m0*n0+(m0 if b else 0);assert x<W
  y=m0*n1+x//B+(m1 if b else 0);assert y<W
  x=m1*n1+y//B;assert x<W
  y=m1*n0+y%B;assert y<W
  x+=y//B
 assert x<W;return x
small=[];mutation={}
for w in (2,4,6):
 W=1<<w;cp=cd=cs=cx=0
 # Full reduced-width product at w=2,4; broader w=6 product sample.
 triples=itertools.product(range(W),repeat=3) if w<6 else itertools.product(range(W),range(W),[0,1,W//2,W-1])
 for a,b,c in triples:
  actual=product(a,b,c,w);want=divmod(a*b+c,W);assert actual==want;cp+=1
  for mut in ('no_mid','no_carry'):
   if mut not in mutation and product(a,b,c,w,mut)!=want:mutation[mut]=[w,a,b,c,want,product(a,b,c,w,mut)]
 for d in range(1,W):
  for hi in range(d):
   for lo in range(W):
    want=divmod(hi*W+lo,d);assert divide(hi,lo,d,w)==want;cd+=1
    if 'ignore_carry' not in mutation and divide(hi,lo,d,w,'ignore_carry')!=want:mutation['ignore_carry']=[w,hi,lo,d,want,divide(hi,lo,d,w,'ignore_carry')]
 for hi,lo,s in itertools.product(range(W),range(W),range(2*w)):
  assert sh(hi,lo,s,w)==((hi*W+lo)>>s)%W;cs+=1
 B=1<<(w//2)
 for m,n,b in itertools.product(range(W),range(W),(False,True)):
  want=(m*n+(m if b else 0))//W;assert xprod(m,n,b,w,False)==want;cx+=1
  if m//B+m%B<B:assert xprod(m,n,b,w,True)==want;cx+=1
 small.append({'word_bits':w,'product_rows':cp,'division_rows_and_loop_invariants':cd,'shift_rows':cs,'xprod_branch_rows':cx})
assert set(mutation)=={'no_mid','no_carry','ignore_carry'}
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
l=C.CDLL(str(lib));u=C.c_uint64;u32=C.c_uint32
def f(n,t,r=u):
 x=getattr(l,n);x.argtypes=t;x.restype=r;return x
lo=f('native_linux_wide_product_low_v1',[u]*3);hi=f('native_linux_wide_product_high_v1',[u]*3)
q=f('native_linux_mul_u64_add_u64_div_u64_generic_linked_v1',[u]*4);fit=f('native_linux_mul_u64_add_u64_div_u64_fit_linked_v1',[u]*4,C.c_bool)
s=f('native_linux_mul_u64_u64_shr_scalar_v1',[u,u,u32]);xp=f('native_linux_xprod64_scalar_v1',[u,u,C.c_bool])
W=2**64;M=W-1;V=[0,1,2,2**32-1,2**32,2**63-1,2**63,M-1,M];digest=hashlib.sha256();pr=dr=sr=xr=0;legitimate_max=overflow=carry_step=0
for a,b,c in itertools.product(V,repeat=3):
 h,z=divmod(a*b+c,W);assert (hi(a,b,c),lo(a,b,c))==(h,z)==product(a,b,c,64);pr+=1
 for d in V[1:]:
  expect=(a*b+c)//d;eligible=expect<W
  assert fit(a,b,c,d)==eligible==(h<d) and q(a,b,c,d)==min(expect,M)
  legitimate_max+=expect==M;overflow+=not eligible;dr+=1
  if eligible:assert divide(h,z,d,64)==divmod(a*b+c,d)
  digest.update(f'{a},{b},{c},{d},{h},{z},{expect}\n'.encode())
for a,b,t in itertools.product(V,V,[0,1,31,32,63,64,65,127]):
 assert s(a,b,t)==(a*b>>t)&M;sr+=1
for a,b,bias in itertools.product(V,V,(False,True)):
 assert xp(a,b,bias)==(a*b+(a if bias else 0))//W;xr+=1
assert legitimate_max and overflow
print(json.dumps({'source_blobs':dict(zip(paths,pins)),'pack_sha256':sha(lib.read_bytes()),'reduced_width_checks':small,'formula_mutation_counterexamples':mutation,'full_width_actual_pack_rows':{'product':pr,'divide_and_fit':dr,'shift':sr,'biased_high':xr},'valid_max_quotient_rows':legitimate_max,'overflow_sentinel_rows':overflow,'native_transcript_sha256':digest.hexdigest(),'scope':'All-width algebraic argument in proof.md plus reduced-width exhaustive source-formula invariants and actual 64-bit ordinary pack boundary checks. No formal compilation proof, no SMT claim, no kernel/device/crypto/address/state, no new original C behavioral domain or production replacement.'},indent=2,sort_keys=True))
