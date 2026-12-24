#!/usr/bin/env python3
"""Exact original ordinary signed128 source range/castability projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,cth,root,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(x.read_bytes()) for x in (h,ch,cth)]==["a8cb6319b4fb7cffea42067464e4de817f8c3761","cb2f6050bdf7dcada93e394d3c5a06f3f666126c","c5921f13900791fe4e4a5967dad70d252e6b1492"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool","U128","S128"];M=2**64-1;U=2**128-1
def maxval(i):
 if i==8:return 1
 if i==9:return U
 if i==10:return 2**127-1
 w=8<<(i&3);return (1<<(w-(i>=4)))-1
def minval(i):
 if i==10:return -(2**127)
 if 4<=i<=7:return -(1<<((8<<(i&3))-1))
 return 0
def macro(text,n):
 out=[]
 for l in text[re.search(r"^#define "+re.escape(n)+r"\(",text,re.M).start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
macros="".join(macro(ch.read_text(),n) for n in ["is_signed_type","is_unsigned_type","__is_constexpr"])+macro(cth.read_text(),"__same_type")+"".join(macro(h.read_text(),n) for n in ["__type_half_max","__type_max","type_max","__type_min","type_min","__overflows_type_constexpr","__overflows_type","check_add_overflow","overflows_type","castable_to_type"])
base="#include <stdint.h>\n#include <stdbool.h>\n#define __force\nstatic inline bool __must_check_overflow(bool b){return b;}\ntypedef unsigned __int128 U128;typedef __int128 S128;\n"+macros
literals=[]
for i,t in enumerate(T):
 base+=f"bool ca{i}(uint64_t ah,uint64_t al){{volatile S128 input_value=(S128)(((U128)ah<<64)|al);_Static_assert(!__is_constexpr(input_value),\"variable\");return castable_to_type(input_value,{t});}}\n"
 if i!=8:base+=f"bool ov{i}(uint64_t ah,uint64_t al){{volatile S128 input_value=(S128)(((U128)ah<<64)|al);return overflows_type(input_value,{t});}}\n"
 base+=f"void literals{i}(void){{\n"
 for v in sorted({0,1,-1,-2**127,2**127-1,*[x for lim in (minval(i),maxval(i)) for x in (lim-1,lim,lim+1) if -2**127<=x<2**127]}):
  expr=f"((S128)(((U128)UINT64_C({(v&U)>>64})<<64)|UINT64_C({v&M})))";bad=int(v>maxval(i) or v<minval(i))
  base+=f'_Static_assert(__is_constexpr({expr}),"constant");\n_Static_assert(castable_to_type({expr},{t})=={1-bad},"literal castable");\n'
  if i!=8:base+=f'_Static_assert(overflows_type({expr},{t})=={bad},"literal overflow");\n'
  literals.append((i,v,bad))
 base+="}\n"
provider=root/'validation/native-linux-type-fit-stack-candidate-20261224/candidate.hepta';path=root/'validation/native-linux-i128-type-fit-stack-candidate-20261224/candidate.hepta';up=root/'src/linux_u128_type_fit_scalar_v1.hepta'
assert blob(up.read_bytes())=='ec792bc5eec7b0d4d8965d7ee92758f3bba7fe79'
assert blob(provider.read_bytes())=="256c8ee983fe77bacd8a899aceb2fd87d7d84eb9"
with tempfile.TemporaryDirectory() as td:
 d=P(td);cp=d/'ref.c';cp.write_text(base);refs=[]
 def f(l,n,k,rt=C.c_uint64):
  q=getattr(l,n);q.argtypes=[C.c_uint64]*k;q.restype=rt;return q
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));refs.append(([f(l,f'ca{j}',2,C.c_bool) for j in range(11)],[None if j==8 else f(l,f'ov{j}',2,C.c_bool) for j in range(11)]))
 cp=d/'badbool.c';cp.write_text(base+'\nbool bad(S128 x){return overflows_type(x,_Bool);}\n')
 r=subprocess.run(['gcc','-std=gnu11','-c',str(cp),'-o',str(d/'bad.o')],capture_output=True,text=True);assert r.returncode and '_Bool' in r.stderr
 def comp(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obj=comp(path.read_bytes(),'obj');prov=comp(provider.read_bytes(),'prov');uobj=comp(up.read_bytes(),'uobj')
 def link(oo,n,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_i128_overflows_type_v1',4),f(l,'native_linux_i128_castable_type_v1',4)]
 fs=[link([obj,prov,uobj],'fwd'),link([uobj,prov,obj],'rev')];link([obj,prov],'without_u128',True);link([obj,uobj],'missing_type',False)
 mutations=[('branch high fits(nd,nl) no()','branch high no() fits(nd,nl)',0,(0,7,M,M),0),('good:bool = compare.le(min,fl)','good:bool = compare.lt(min,fl)',0,(0,7,M,2**63),0),('branch same yes() no()\nblock yes()', 'branch same no() yes()\nblock yes()',1,(0,10,0,0),1)]
 raw=path.read_text()
 for i,(a,b,j,args,v) in enumerate(mutations):
  assert a in raw;assert link([comp(raw.replace(a,b,1).encode(),f'mut{i}'),prov,uobj],f'bad{i}')[j](*args)!=v
 rel=subprocess.check_output(['readelf','-Wr',str(obj)],text=True);assert sum('R_X86_64_PLT32' in l for l in rel.splitlines())==2
 rng=random.Random(890);edges=[0,1,2,127,128,255,256,32767,32768,65535,65536,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M-1,M]
 rows=[];digest=hashlib.sha256();original=0;invalid=0;unsupported=0;diff=0
 vals=[(a<<64)|b for a,b in itertools.product(edges,repeat=2)]+[rng.getrandbits(128) for _ in range(512)]+[rng.getrandbits(64) for _ in range(512)]+[v&U for _,v,_ in literals]+[(U-rng.getrandbits(64)) for _ in range(512)]
 for d0,bits,mode in itertools.product(range(13),vals,range(3)):
  v=bits if bits<2**127 else bits-2**128
  if d0>10 or mode>1:o,c=2,2;invalid+=1
  else:
   bad=int(v>maxval(d0) or v<minval(d0));o=3 if d0==8 else bad;c=(1-bad) if mode else int(d0==10)
   unsupported+=d0==8
   if mode==0:
    assert all(ref[0][d0]((v&U)>>64,v&M)==c and (d0==8 or ref[1][d0]((v&U)>>64,v&M)==o) for ref in refs)
    original+=1;diff+=(c!=(1-bad))
  assert all((f[0](mode,d0,(v&U)>>64,v&M),f[1](mode,d0,(v&U)>>64,v&M))==(o,c) for f in fs)
  rows.append(1);digest.update(f'{mode},{d0},{v},{o},{c}\n'.encode())
 for d0,v,bad in literals:
  assert all((f[0](1,d0,(v&U)>>64,v&M),f[1](1,d0,(v&U)>>64,v&M))==(3 if d0==8 else bad,1-bad) for f in fs)
 print(json.dumps({'source_blob':blob(path.read_bytes()),'provider_blob':blob(provider.read_bytes()),'object_sha256':sha(obj.read_bytes()),'provider_object_sha256':sha(prov.read_bytes()),'rows':len(rows),'actual_original_variable_rows_per_profile':original,'actual_constant_compiler_assertions':sum(2+(i!=8) for i,v,bad in literals),'literal_candidate_rows':len(literals),'invalid_descriptors':invalid,'unsupported_bool_overflow_rows':unsupported,'variable_type_vs_value_differences':diff,'actual_missing_provider_controls':1,'actual_compiled_mutants':len(mutations),'actual_plt32_sites':2,'unsigned128_provider_blob':blob(up.read_bytes()),'unsigned128_provider_object':sha(uobj.read_bytes()),'transcript_sha256':digest.hexdigest(),'scope':'Exact original signed128 source LP64 GCC original variable/constant modes. Destinations ordinary signed/unsigned 8/16/32/64, bool castability only, unsigned and signed128. Variable castability is original type identity, literal value range. Original outer overflows_type with bool destination rejected by GCC. No other source profile, generic i386 128-bit type, real memory/state or production replacement.'},indent=2,sort_keys=True))
