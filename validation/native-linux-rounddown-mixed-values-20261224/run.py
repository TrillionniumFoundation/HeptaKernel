#!/usr/bin/env python3
"""Original math.h rounddown mixed integer value projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc,qemu,libgcc=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def common(a,b):return 3 if 3 in (a,b) else 7 if 7 in (a,b) else 2 if 2 in (a,b) else 6
def model(a,b,x,y):
 k=common(a,b);xx=norm(k,norm(a,x));yy=norm(k,norm(b,y))
 if not yy:return 2,0
 if k>=4 and xx==-(1<<(8<<(k&3))>>1) and yy==-1:return 4,0
 q=(abs(xx)//abs(yy))*(-1 if (xx<0)!=(yy<0) else 1)
 return 0,(q*yy)&M
s=h.read_text();m=re.search(r"^#define rounddown\(",s,re.M);assert m
out=[]
for l in s[m.start():].splitlines():
 out.append(l)
 if not l.endswith("\\"):break
macro="\n".join(out)+"\n"
base="#include <stdint.h>\n"+macro
names=[]
for a,b in itertools.product(range(8),repeat=2):
 n=f"p{a}_{b}";names.append(n)
 base+=f"uint64_t {n}(uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;return (uint64_t)rounddown(a,b);}}\n"
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_rounddown_mixed_scalar_v1.hepta']]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(base);libs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_rounddown_mixed_flags_v1',4),f(l,'native_linux_rounddown_mixed_value_v1',4)]
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('int.sub.wrap(rv,rem)','int.add.wrap(rv,rem)',(0,0,5,3),1,3),('branch badmin minbad() good()','branch badmin good() minbad()',(6,6,2**31,M),0,4)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw
  pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==5 and all(plt.values())
 rng=random.Random(1281);digest=hashlib.sha256();counts={0:0,2:0,4:0};target=[];negative=0
 edges=[0,1,2,3,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M-1,M]
 for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],2) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(128)]):
   flag,e=model(a,b,x,y);counts[flag]+=1
   assert all(F(a,b,x,y)==flag and V(a,b,x,y)==e for F,V in fs),(a,b,x,y,flag,e)
   if flag==0:
    assert all(z(x,y)==e for z in cs),(a,b,x,y,e)
    if norm(a,x)<0 or norm(b,y)<0:negative+=1
    if j%34==0:target.append((i,x,y,e))
   digest.update(f'{a},{b},{x},{y},{flag},{e}\n'.encode())
 for F,V in fs:
  for a,b in [(8,0),(0,8),(M,0),(8,M)]:assert F(a,b,M,M)==1 and V(a,b,M,M)==0
 # Run original undefined cases only in isolated strict UBSan executables.
 ctr=[]
 for name,expr in [('zero','p0_0(9,0)'),('min32','p6_6(2147483648ULL,4294967295ULL)'),('min64','p7_7(9223372036854775808ULL,18446744073709551615ULL)')]:
  cp=d/(name+'.c');cp.write_text(base+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 tar+='struct row {uint32_t i; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'macro_sha256':sha(macro.encode()),'type_pairs':64,'defined_rows':counts[0],'zero_divisor_undefined':counts[2],'signed_min_remainder_undefined':counts[4],'defined_negative_operand_rows':negative,'actual_plt32_by_import':plt,'missing_providers':4,'compiled_mutants':2,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan':ctr,'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'only explicit fixed-width arithmetic values (not address alignment); original usual arithmetic conversions, C remainder toward zero, quotient*divisor independent identity; zero or signed-min/-1 UB refused; exact original macro not generalized mathematical floor for negative values. No native i386 HIA, kernel caller integration, or replacement.'},indent=2,sort_keys=True))
