#!/usr/bin/env python3
"""Original wrapping_assign_add/sub scalar value; existing mixed provider parity."""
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
def model(m,a,b,x,y):
 aa=norm(a,x);bb=norm(b,y);v=aa+bb if m==0 else aa-bb
 out=norm(a,v);return out&M,int(v!=out)
def macro(name):
 s=h.read_text();p=re.search(r"^#define "+name+r"\(",s,re.M);assert p;lines=[]
 for l in s[p.start():].splitlines():
  lines.append(l)
  if not l.endswith("\\"):break
 return "\n".join(lines)+"\n"
macros={n:macro(n) for n in ['wrapping_add','wrapping_sub','wrapping_assign_add','wrapping_assign_sub']}
base='#include <stdint.h>\n'+''.join(macros.values())
names=[]
for a,b in itertools.product(range(8),repeat=2):
 n=f'p{a}_{b}';names.append(n)
 # Only local original scalar variable, no external pointer or state.
 base+=f'uint64_t {n}(uint64_t m,uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;{T[a]} r;unsigned count=0;if(m)r=wrapping_assign_sub(a,(count++,b));else r=wrapping_assign_add(a,(count++,b));if(count!=1||r!=a)__builtin_trap();return (uint64_t)a;}}\n'
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_mixed_integer_overflow_values_v1.hepta','linux_wrapping_assign_scalar_v1.hepta']]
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
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 dlls=[link('fwd',obs),link('rev',obs[::-1])]
 fs=[f(l,'native_linux_wrapping_assign_value_v1',5) for l in dlls]
 olds=[]
 for l in dlls:
  z=l.native_linux_mixed_integer_overflow_values_v1;z.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];z.restype=C.c_uint64;olds.append(z)
 # Three mandatory fresh scalar provider dependencies (old mixed is comparison only).
 for i in range(3):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 s=paths[-1].read_text()
 for i,(a,b,args) in enumerate([('compare.eq(cm,zero)','compare.ne(cm,zero)',(0,0,0,7,2)),('call(ca,raw)','call(cb,raw)',(0,0,3,255,1))]):
  mutant=link('bad'+str(i),obs[:-1]+[compile(s.replace(a,b,1).encode(),'mut'+str(i))]);mf=f(mutant,'native_linux_wrapping_assign_value_v1',5)
  assert mf(*args)!=model(*args)[0]
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==2 and all(plt.values())
 def old_call(fn,row):
  raw=b'\xa7'*8+struct.pack('<6Q',*row)+b'\x37'*8;i=C.create_string_buffer(raw);sent=b'\xd1'*32;o=C.create_string_buffer(sent)
  st=fn(C.addressof(i)+8,48,C.addressof(o)+8,16)
  assert st==0 and i.raw==raw+b'\0' and o.raw[:8]==sent[:8] and o.raw[24:]==sent[24:]+b'\0'
  return struct.unpack_from('<2Q',o.raw,8)
 rng=random.Random(782);digest=hashlib.sha256();rows=0;over=0;target=[]
 edges=[0,1,2,3,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M-1,M]
 for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],3) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]):
   for m in (0,1):
    expected,ov=model(m,a,b,x,y);rows+=1;over+=ov
    assert all(fn(m,x,y)==expected for fn in cs);assert all(fn(m,a,b,x,y)==expected for fn in fs)
    row=(m,a,b,a,norm(a,x)&M,norm(b,y)&M)
    assert all(old_call(fn,row)==(expected,ov) for fn in olds)
    if j%55==0:target.append((i,m,x,y,expected))
    digest.update(f'{m},{a},{b},{x},{y},{expected},{ov}\n'.encode())
 for fn in fs:
  for m,a,b in [(2,0,0),(0,8,0),(0,0,8),(M,0,0)]:assert fn(m,a,b,M,M)==0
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
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'macro_sha256':{n:sha(s.encode()) for n,s in macros.items()},'type_pairs':64,'rows':rows,'wrap_rows':over,'original_c_local_store_return_and_offset_once_rows_per_profile':rows,'old_descriptor_exact_value_flag_and_guard_rows_per_link':rows,'actual_plt32_by_import':plt,'missing_providers':3,'compiled_mutants':2,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'explicit scalar before-value and offset, no actual address or assignment by HIA. Original local C macro returned/stored value and offset once verified; exact previously qualified mixed checked descriptor numerical result/flag and guards compared, not replaced. HIA new value function is composition of canonical normalizer and raw wrap providers. No pointer/lvalue semantics, actual kernel update, native i386 HIA, or production replacement.'},indent=2,sort_keys=True))
