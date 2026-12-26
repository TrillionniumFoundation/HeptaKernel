#!/usr/bin/env python3
"""Exact wrapping_add/sub/mul scalar provider and linked local-value assignment caller."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc,qemu=map(P,sys.argv[1:5]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a8cb6319b4fb7cffea42067464e4de817f8c3761"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def model(m,a,b,k,x,y):
 aa=norm(a,x);bb=norm(b,y);v=(aa+bb,aa-bb,aa*bb)[m];out=norm(k,v)
 return out&M,int(v!=out)
def macro(name):
 s=h.read_text();p=re.search(r"^#define "+name+r"\(",s,re.M);assert p;lines=[]
 for l in s[p.start():].splitlines():
  lines.append(l)
  if not l.endswith("\\"):break
 return "\n".join(lines)+"\n"
macros={n:macro(n) for n in ['wrapping_add','wrapping_sub','wrapping_mul','wrapping_assign_add','wrapping_assign_sub']}
base='#include <stdint.h>\n'+''.join(macros.values())
names=[]
for a,b,k in itertools.product(range(8),repeat=3):
 n=f'p{a}_{b}_{k}';names.append(n)
 code=f'uint64_t {n}(uint64_t m,uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;{T[k]} r;if(m==2)r=wrapping_mul({T[k]},a,b);else if(m)r=wrapping_sub({T[k]},a,b);else r=wrapping_add({T[k]},a,b);'
 if a==k:code+='if(m<2){unsigned count=0;__typeof__(a) z=m?wrapping_assign_sub(a,(count++,b)):wrapping_assign_add(a,(count++,b));if(z!=r||a!=r||count!=1)__builtin_trap();}'
 base+=code+'return (uint64_t)r;}\n'
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_mixed_integer_overflow_values_v1.hepta','linux_wrapping_assign_scalar_v1.hepta','linux_wrapping_arithmetic_scalar_v1.hepta','linux_wrapping_assign_linked_v1.hepta']]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(base);libs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[3].read_bytes())=='6c301ab581e7623594424ceebec608d2cda17638d791653e3cfdfa9c93a7e5e2'
 assert sha(obs[4].read_bytes())=='2443a7a3a7026c78b3e58bb2a209f67a42e31739622349d6af9e827b01d94dea'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 dlls=[link('fwd',obs),link('rev',obs[::-1])]
 # Demonstrate new typed graph independently of old comparison objects.
 link('new_only',[obs[i] for i in (0,1,2,5,6)])
 fs=[f(l,'native_linux_wrapping_arithmetic_value_v1',6) for l in dlls]
 assign=[f(l,'native_linux_wrapping_assign_value_linked_v1',5) for l in dlls]
 oldassign=[f(l,'native_linux_wrapping_assign_value_v1',5) for l in dlls]
 olds=[]
 for l in dlls:
  z=l.native_linux_mixed_integer_overflow_values_v1;z.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];z.restype=C.c_uint64;olds.append(z)
 for i in (0,1,2,5):link(f'missing{i}',[obs[j] for j in (0,1,2,5,6) if j!=i],False)
 mut=[(5,'call(mx,my,zero)','call(mx,mx,zero)',(2,0,0,0,5,3),'native_linux_wrapping_arithmetic_value_v1',6,15),(5,'call(rk,rv)','call(rk,zero)',None,None,0,0),(6,'call(cm,ca,cb,ca,cx,cy)','call(cm,ca,cb,cb,cx,cy)',(0,0,3,255,1),'native_linux_wrapping_assign_value_linked_v1',5,0)]
 # Replace the second mutant with a valid altered scalar expression.
 mut[1]=(5,'jump result(ad,raw)','jump result(ad,aa)',(0,0,0,0,9,2),'native_linux_wrapping_arithmetic_value_v1',6,11)
 for i,(idx,a,b,args,sym,k,want) in enumerate(mut):
  raw=paths[idx].read_text();assert a in raw
  oo=obs[:];oo[idx]=compile(raw.replace(a,b,1).encode(),'mut'+str(i))
  mutant=link('bad'+str(i),oo);assert f(mutant,sym,k)(*args)!=want
 wrong=paths[-1].read_text().replace('u64,u64,u64,u64,u64,u64) ->','u64,u64,u64,u64,u64,u8) ->',1)
 assert subprocess.run([str(cc)],input=wrong.encode(),capture_output=True,env={'PATH':''}).returncode!=0
 plt={}
 for idx in (5,6):
  rel=subprocess.check_output(['readelf','-Wr',str(obs[idx])],text=True)
  imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[idx])],text=True).splitlines()]
  plt[paths[idx].name]={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports}
 assert len(plt[paths[5].name])==3 and len(plt[paths[6].name])==1
 def old_call(fn,row):
  raw=b'\xa7'*8+struct.pack('<6Q',*row)+b'\x37'*8;i=C.create_string_buffer(raw);sent=b'\xd1'*32;o=C.create_string_buffer(sent)
  st=fn(C.addressof(i)+8,48,C.addressof(o)+8,16)
  assert st==0 and i.raw==raw+b'\0' and o.raw[:8]==sent[:8] and o.raw[24:]==sent[24:]+b'\0'
  return struct.unpack_from('<2Q',o.raw,8)
 rng=random.Random(381);digest=hashlib.sha256();rows=0;over=0;assignrows=0;target=[]
 for i,(a,b,k) in enumerate(itertools.product(range(8),repeat=3)):
  cs=[f(l,names[i],3) for l in libs]
  def edges(t):
   w=8<<(t&3);return [0,1,2,(1<<(w-1))-1,1<<(w-1),(1<<w)-1]
  for j,(x,y) in enumerate(list(itertools.product(edges(a),edges(b)))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(8)]):
   for m in (0,1,2):
    expected,ov=model(m,a,b,k,x,y);rows+=1;over+=ov
    assert all(fn(m,x,y)==expected for fn in cs);assert all(fn(m,a,b,k,x,y)==expected for fn in fs)
    row=(m,a,b,k,norm(a,x)&M,norm(b,y)&M);assert all(old_call(fn,row)==(expected,ov) for fn in olds)
    if a==k and m<2:
     assignrows+=1;assert all(fn(m,a,b,x,y)==expected for fn in assign+oldassign)
    if j%22==0:target.append((i,m,x,y,expected))
    digest.update(f'{m},{a},{b},{k},{x},{y},{expected},{ov}\n'.encode())
 for fn in fs:
  for m,a,b,k in [(3,0,0,0),(0,8,0,0),(0,0,8,0),(0,0,0,8)]:assert fn(m,a,b,k,M,M)==0
 for fn in assign:
  for m,a,b in [(2,0,0),(0,8,0),(0,0,8)]:assert fn(m,a,b,M,M)==0
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 tar+='struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'macro_sha256':{n:sha(s.encode()) for n,s in macros.items()},'type_tuples_per_operation':512,'rows':rows,'wrap_rows':over,'assignment_link_old_new_and_original_local_rows':assignrows,'old_descriptor_exact_value_flag_and_guard_rows_per_link':rows,'new_graph_without_old_comparison_objects':True,'actual_plt32_by_import':plt,'missing_providers':4,'typed_mismatch_refused':True,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'provider consolidation only: ordinary wrapping_add/sub/mul explicit scalar values and linked wrapping_assign return value, original local C observations; old exact descriptor and old scalar assignment comparison remain, no duplicate original routine coverage. No actual pointers or assignment in HIA, native i386 backend or production replacement.'},indent=2,sort_keys=True))
