#!/usr/bin/env python3
"""Exact rational bounds for original integer logarithms, actual pack values."""
import ctypes as C,hashlib,json,pathlib,re,sys,tempfile
from fractions import Fraction as F
P=pathlib.Path
repo,source,pack=map(P,sys.argv[1:4]);repo=repo.resolve();source=source.resolve();pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
orig=repo/'tests/linux_reference/int_log_locked/lib/math/int_log.c'
assert blob(orig.read_bytes())=="8f9da3a2ad3901572a3d48e3393065be4d4be612"
s=orig.read_text();table=[int(v,16) for v in re.findall(r'0x[0-9a-f]+',s.split('static const unsigned short logtable[256] = {')[1].split('};')[0])]
assert len(table)==256 and table[0]==0
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
cat=json.loads((pack/'catalog.json').read_text())['exports']
source=source/'linux_int_log_v1.hepta';assert blob(source.read_bytes())==cat['native_linux_intlog2_scalar_v1']['source_blob']
def ln(z):
 assert 1<=z<=2
 r=(z-1)/(z+1);n=32;v=2*sum((r**(2*k+1)/F(2*k+1) for k in range(n)),F(0))
 tail=2*r**(2*n+1)/((2*n+1)*(1-r*r));return v,v+tail
def ratio(a,b):
 assert b[0]>0
 return a[0]/b[1],a[1]/b[0]
l2=ln(F(2));assert l2[0]>F(2,3)
l125=ln(F(5,4));l10=(l125[0]+3*l2[0],l125[1]+3*l2[1]);alpha=ratio(l2,l10);beta=F(646456993,2**31)
assert beta<alpha[0]<=alpha[1]<beta+F(1,2**32) and beta<F(302,1000)
for i,t in enumerate(table):
 lo,hi=ratio(ln(F(256+i,256)),l2)
 assert F(t)-F(1,2)<lo*65536<=hi*65536<F(t)+F(1,2)
inc=[b-a for a,b in zip(table,table[1:]+[65536])];assert min(inc)>0 and max(inc)<512 and (2**23-1)*max(inc)<2**32
assert F(32,1)/l2[0]<48
assert F(302,1000)*177+F(1,8)+1<55 and F(302,1000)*128<39
M=2**32-1;S=2**24
values={(2**31)+(i<<23)+r for i in range(256) for r in (0,1,2**22,2**23-1)}
values.update(1<<k for k in range(32));values.update(max(1,(1<<k)-1) for k in range(32));values.update({1,2,3,6,10,100,1000,10000,M})
l=C.CDLL(str(lib));f=l.native_linux_intlog2_scalar_v1;g=l.native_linux_intlog10_scalar_v1
for q in (f,g):q.argtypes=[C.c_uint32];q.restype=C.c_uint32
sys.dont_write_bytecode=True;sys.path.insert(0,str(repo/'tests'))
import test_linux_int_log_v1_native as prior
prior.verify_table()
with tempfile.TemporaryDirectory() as td:
 refs=prior.c_oracles(P(td))
 rows=[];low2=None;high2=None;low10=None;high10=None
 for x in sorted(values):
  k=x.bit_length()-1;v=x<<(31-k);i=(v>>23)&255;r=v&((1<<23)-1)
  h=(k<<24)+(table[i]<<8)+(r*inc[i]>>15);j=h*646456993>>31
  assert (f(x),g(x))==(h,j) and all((a(x),b(x))==(h,j) for a,b,_,_ in refs)
  z=F(x,1<<k);lz=ln(z)
  t2=ratio(lz,l2);t2=(S*(k+t2[0]),S*(k+t2[1]))
  t10=ratio((k*l2[0]+lz[0],k*l2[1]+lz[1]),l10);t10=(S*t10[0],S*t10[1])
  e2=(h-t2[1],h-t2[0]);e10=(j-t10[1],j-t10[0])
  assert -177<e2[0]<=e2[1]<=128 and -55<e10[0]<=e10[1]<39
  low2=min(low2,e2[0]) if low2 is not None else e2[0];high2=max(high2,e2[1]) if high2 is not None else e2[1]
  low10=min(low10,e10[0]) if low10 is not None else e10[0];high10=max(high10,e10[1]) if high10 is not None else e10[1]
  rows.append((x,h,j))
 # Actual original zero observation uses local test warning stub only.
 zero=[]
 for a,b,w,c in refs:
  c();assert a(0)==0 and b(0)==0 and w()==2;zero.append(w())
 assert (f(0),g(0))==(0,0)
 def floor(x):return x.numerator//x.denominator
 def ceil(x):return -floor(-x)
 print(json.dumps({'original_blob':blob(orig.read_bytes()),'source_blob':blob(source.read_bytes()),'table_exact_Rational_rounding_witnesses':len(table),'positive_table_increment_min_max':[min(inc),max(inc)],'rational_series_terms':32,'analytic_Q24_error_bounds':{'intlog2':['-177 exclusive','128 inclusive'],'intlog10':['-55 exclusive','39 exclusive']},'sampled_error_enclosing_integer_bounds':{'intlog2':[floor(low2),ceil(high2)],'intlog10':[floor(low10),ceil(high10)]},'original_and_pack_sample_rows':len(rows),'original_C_profiles':['O0','O2','UBSan'],'original_zero_local_warning_counts':zero,'original_intlog10_10':g(10),'pack_sha256':sha(lib.read_bytes()),'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'All-positive-u32 numerical approximation bounds derived analytically, exact rational table/constant verification, actual selected original C and native pack values compared using rational error intervals. Preserve original zero behavior, no real kernel warning path, no formal machine-code proof or production replacement.'},indent=2,sort_keys=True))
