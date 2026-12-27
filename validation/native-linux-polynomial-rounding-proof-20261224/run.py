#!/usr/bin/env python3
"""Exact rational polynomial error proof and original C/native witnesses."""
import pathlib,json,hashlib,sys,random,ctypes as C,struct,tempfile
from fractions import Fraction as F
P=pathlib.Path;repo,pack=map(lambda p:P(p).resolve(),sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
support=repo/'tests/test_linux_polynomial_calc_v1_native.py'
assert blob(support.read_bytes())=='d0ee9200f301152901d42981e1d0a3f22aa3c210'
sys.dont_write_bytecode=True;sys.path.insert(0,str(repo/'tests'))
import test_linux_polynomial_calc_v1_native as old
old.verify_lock()
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
l=C.CDLL(str(lib));fs=[]
for n in ('native_linux_polynomial_calc_v1','native_linux_polynomial_calc_linked_v1','native_linux_polynomial_calc32_linked_v1'):
 f=getattr(l,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
def check32(f,row,e):
 x,D,t=row;raw=struct.pack('<2i',x,D)+b''.join(struct.pack('<I3i',*v) for v in t)
 i=C.create_string_buffer(b'L'*8+raw+b'R'*8);o=C.create_string_buffer(b'X'*24)
 rc=f(C.addressof(i)+8,len(raw),C.addressof(o)+8,4)
 assert rc==0 and struct.unpack_from('<i',o.raw,8)[0]==e
 assert i.raw==b'L'*8+raw+b'R'*8+b'\0' and o.raw==b'X'*8+struct.pack('<i',e)+b'X'*12+b'\0'
def exact(row):
 x,D,terms=row;D=D or 1;z=[];u=[];bound=F(0)
 for k,c,d,lft in terms:
  a=F(x,d) if k else F(0);v=c;w=F(c);B=F(0)
  for _ in range(k):
   v=int(a*v);w*=a;B=abs(a)*B+1
   assert abs(v-w)<B
   assert v==0 or (v>0)==(w>0)
  v=int(F(v,lft));w/=lft;assert abs(v-w)<B/abs(lft)+1
  assert abs(v)<=abs(w) and (v==0 or (v>0)==(w>0))
  bound+=B/abs(lft)+1;z.append(w);u.append(v)
 model=int(F(sum(u),D));ideal=sum(z)/D;bound=bound/abs(D)+1
 assert abs(model-ideal)<bound
 same=all(v>=0 for v in z) or all(v<=0 for v in z)
 if same:assert abs(model)<=abs(int(ideal)) and (model==0 or (model>0)==(ideal>0))
 return model,ideal,bound,same
rng=random.Random(495)
rows=[(3,1,((2,1,2,1),(1,-3,4,1),(0,0,0,1))),(3,1,((2,1,2,1),(0,0,0,1))),(3,1,((2,1,2,1),(0,-2,0,1))),(2,1,((1,1,3,1),(1,1,3,1),(0,-1,0,1)))]
for _ in range(2048):
 n=rng.randrange(1,5);terms=tuple((rng.randrange(1,6) if i<n-1 else 0,rng.randrange(-100,101),rng.choice([-7,-3,-2,-1,1,2,3,7]),rng.choice([-5,-2,-1,1,2,5])) for i in range(n))
 rows.append((rng.randrange(-7,8),rng.randrange(-5,6),terms))
dig=hashlib.sha256();same=diff=0;cancellation=[];opposed=0
with tempfile.TemporaryDirectory() as td:
 refs=old.c_refs(P(td))
 for row in rows:
  model,ideal,bound,ss=exact(row);assert old.model(*row)==(0,model)
  assert all(old.original(f,row)==model for f in refs)
  assert all(old.call(f,row)==(0,model) for f in fs[:2]);check32(fs[2],row,model)
  same+=ss;diff+=model!=int(ideal)
  if not ss and model!=0 and int(ideal)==0 and len(cancellation)<5:cancellation.append({'row':row,'actual':model,'ideal':str(ideal),'bound':str(bound)})
  opposed+=model!=0 and ideal!=0 and (model>0)!=(ideal>0)
  dig.update(json.dumps([row,model,str(ideal),str(bound)]).encode()+b'\n')
assert cancellation and diff>0
print(json.dumps({'original_source_lock':str(old.LOCK.relative_to(repo)),'original_support_blob':blob(support.read_bytes()),'actual_native_pack_sha256':sha(lib.read_bytes()),'rows':len(rows),'native_calls':3*len(rows),'actual_original_C_profiles':['O0','O2','UBSan'],'actual_original_rows_per_profile':len(rows),'same_sign_rows':same,'different_from_final_exact_truncation':diff,'opposite_sign_rows':opposed,'cancellation_witnesses':cancellation,'transcript_sha256':dig.hexdigest(),'scope':'Strict ordinary finite copied polynomial values; mathematical error bound and three actual pack entries. No hardware, actual sensor/controls, kernel or production.'},indent=2,sort_keys=True))
