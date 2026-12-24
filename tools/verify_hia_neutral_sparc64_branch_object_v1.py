#!/usr/bin/env python3
"""Bounded neutral SPARC64 unsigned threshold with independent two-arm scalar interpreter."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="c97406be2288c266241f786331a7a1df59b21aeb08a0fcdb141304b5c955660e"
OBJ="9ab2eafb6780a0c79e7c3698a4249e6ae3fcf66163174aedd2317db04280642b"
START="eb4ff2c7c852b7163cd4428c15922a033b0a3c00376020afa762b31845bff27d"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee",
 "sparc64-linux-gnu-as":"0c9fc2b38c034b59660baa81aa496cc198553b0f9c2c56ed33b5e5aea26f2a88",
 "sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586"}
NATIVE="native_hia_neutral_sparc64_branch_object_v1";NAME="__ordinary_sparc_branch";OPS=("add","and","or","xor")
SIZE=640;BAD=1<<63;MASK=(1<<64)-1;NOP=0x01000000;RET=0x81c3e008
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def sig(raw):return raw-8192 if raw&4096 else raw
def wire(t,a,b):return bytes([t&255,t>>8,len(a),len(b)]+[x for op,raw in a+b for x in (op,raw&255,raw>>8)])
def inspect(p,na,nb,neutral=True):
 b=p.read_bytes();assert b[:7]==b"\x7fELF\x02\x02\x01"
 h=struct.unpack_from(">HHIQQQIHHHHHH",b,16);assert h[0:2]==(1,43) and h[7]==64 and h[9]==0 and h[10]==64
 secs=[struct.unpack_from(">IIQQQQIIQQ",b,h[5]+i*64) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(b);return b[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs];idx=names.index(".text");tx=secs[idx]
 assert tx[1]==1 and tx[2]==6 and tx[8]>=4
 sy=next(s for s in secs if s[1]==2);assert sy[9]==24;strings=body(secs[sy[6]]);matches=[]
 nbytes=28+4*(na+nb)
 for off in range(0,sy[5],24):
  no,info,other,ndx,val,size=struct.unpack_from(">IBBHQQ",body(sy),off)
  if cstr(strings,no)==NAME:assert info==0x12 and other==0 and ndx==idx and val==0 and size==nbytes;matches.append((val,size))
 assert len(matches)==1;code=body(tx)[:nbytes];assert len(code)==nbytes
 words=struct.unpack(">"+"I"*(nbytes//4),code)
 assert words[3+na:5+na]==(RET,NOP) and words[-2:]==(RET,NOP)
 if neutral:
  assert len(b)==SIZE and h[6]==2 and tx[4]==64 and tx[5]==nbytes and tx[8]==4 and h[5]+6*64==SIZE
  assert names==["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack"] and sy[5]==48
  assert b[64+len(code):128]==bytes(64-len(code)) and not any(s[1] in (4,9) for s in secs) and secs[-1][2]==0
 return {"object":ident(p),"elf_class":64,"byte_order":"big","machine":43,"symbol":NAME,"type":"FUNC","binding":"GLOBAL","symbol_bytes":nbytes,"code_hex":code.hex(),"code_sha256":sha(code),"text_alignment":tx[8]}
def asm_source(t,less,ge,invert=False,delay_mutation=False):
 s=[".text",".align 4",".global "+NAME,".type "+NAME+",#function",NAME+":",f"cmp %o0, {t}",("blu" if invert else "bgeu")+",pn %xcc, .Lge",("add %o0, 1, %o0" if delay_mutation else "nop")]
 for op,raw in less:s.append(f"{OPS[op]} %o0, {sig(raw)}, %o0")
 s += ["retl","nop",".Lge:"]
 for op,raw in ge:s.append(f"{OPS[op]} %o0, {sig(raw)}, %o0")
 s += ["retl","nop",".size "+NAME+", .-"+NAME,'.section .note.GNU-stack,"",@progbits']
 return "\n".join(s)+"\n"
def evalarm(x,records):
 for op,raw in records:
  y=sig(raw)&MASK;x=[(x+y)&MASK,x&y,x|y,x^y][op]
 return x
def consumer_source(t,less,ge,values):
 d=["_Static_assert(sizeof(unsigned long)==8,\"SPARC64 LP64\");","extern unsigned long "+NAME+"(unsigned long);",
  "struct record {unsigned op,raw;};"]
 for name,records in (("less",less),("ge",ge)):
  d+=["static const struct record "+name+"[]={"]+(["{"+str(op)+","+str(raw)+"}," for op,raw in records] or ["{0,0},"])+["};"]
 d+=["static const struct {unsigned long x,expected;} rows[]={"]
 d += [f"{{0x{x:016x}UL,0x{evalarm(x,less if x<t else ge):016x}UL}}," for x in values]
 d+=["};","static unsigned long interp(unsigned long x){const struct record *p;unsigned count;",
  f"if(x<{t}UL){{p=less;count={len(less)};}}else{{p=ge;count={len(ge)};}}",
  "for(unsigned i=0;i<count;i++){unsigned raw=p[i].raw;unsigned long y=(raw&4096)?((unsigned long)raw|~8191UL):(unsigned long)raw;",
  "switch(p[i].op){case 0:x+=y;break;case 1:x&=y;break;case 2:x|=y;break;case 3:x^=y;break;}}return x;}",
  "int ordinary_consume(void){unsigned fail=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){",
  "unsigned long e=interp(rows[i].x);fail+=e!=rows[i].expected; fail+="+NAME+"(rows[i].x)!=e;}return fail?2:0;}"]
 return "\n".join(d)+"\n"
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","sparc-root","qemu-sparc64","start","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_sparc64.resolve();root=a.sparc_root.resolve();b=root/"usr/bin";start=a.start.resolve()
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(start)["sha256"]==START and ident(a.stack_decoder)["sha256"]==DEC
 tm={n:ident(b/n) for n in TOOLS};assert all(tm[n]["sha256"]==x for n,x in TOOLS.items())
 gcc=b/"sparc64-linux-gnu-gcc-14";env=dict(os.environ,PATH=str(b)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 flags=["-m64","-mcpu=v9","-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables","-fno-builtin"]
 startobj=d/"start.o";run(gcc,"-O2",*flags,"-c",start,"-o",startobj,env=env)
 decspec=importlib.util.spec_from_file_location("stack",a.stack_decoder);dec=importlib.util.module_from_spec(decspec);decspec.loader.exec_module(dec);dec.NAMES={NATIVE}
 src=R/"src/hia_neutral_sparc64_branch_object_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_branch_object_v1.py","--check").decode().strip()==f"{SIZE} {SRC}"
 funcs=[];stacks=[];guards=[];dsos=[];invalid=0
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(dec.analyze(so,12));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so))
  lib=ctypes.CDLL(str(so));fn=getattr(lib,NATIVE);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64;funcs.append((lib,fn))
  bad=[b"",b"\0\0\0",b"\0\x10\0\0",b"\0\0\x05\0"+bytes(15),b"\0\0\0\x05"+bytes(15),
       b"\0\0\0\0\0",b"\0\0\x01\0",b"\0\0\x01\0\x04\0\0",b"\0\0\x01\0\0\0\x20",
       b"\0\0\x01\x01\0\0\0\x04\0\0",b"\0\0\x01\x01\0\0\0\0\0\x20"]
  for x in bad:
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(x,len(x),out,SIZE)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  for ol in [0,SIZE-1,SIZE+1]:
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(bytes(4),4,out,ol)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  guard=d/f"guard{j}";gp=R/"tests/fixtures/hia_neutral_sparc64_branch_object_v1/guard.c"
  run("cc","-std=gnu11","-O2","-pthread",gp,"-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":6,"guard_faults":8};guards.append(g)
 assert dsos[0]==dsos[1] and stacks[0]==stacks[1]
 rng=random.Random(20261224)
 thresholds=[0,1,4095,17,2048]
 cases=[]
 for nl in range(5):
  for ng in range(5):
   t=thresholds[(nl*3+ng)%5];less=[(i%4,(1234+251*i+137*nl+29*ng)%8192) for i in range(nl)]
   ge=[((i+2)%4,(8191-257*i-13*nl-31*ng)%8192) for i in range(ng)]
   cases.append((t,less,ge))
 # Noncommuting branch alternatives with each threshold edge; explicit 13-bit extremes in full arms.
 cases += [(t,[(0,1)],[(3,1)]) for t in (0,1,4095)]
 cases.append((4095,[(0,4095),(1,4096),(2,0),(3,8191)],[(3,4096),(2,8191),(1,4095),(0,0)]))
 report=[];wrong=[];meta_refusals=0;targets=set();exes=0;value_count=0;unsigned_high_cases=0
 def execute(caller,provider,exe,expected):
  run(gcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-e,_start",startobj,caller,provider,"-o",exe,env=env)
  r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==expected and not r.stdout and not r.stderr
  return ident(exe)
 for index,(t,less,ge) in enumerate(cases):
  x=wire(t,less,ge);outbytes=[]
  for _,fn in funcs:
   inp=ctypes.create_string_buffer(b"\x73"*16+x+b"\x8c"*16,len(x)+32);out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
   assert fn(ctypes.addressof(inp)+16,len(x),ctypes.addressof(out)+16,SIZE)==SIZE
   assert inp.raw==b"\x73"*16+x+b"\x8c"*16 and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16;outbytes.append(out.raw[16:-16])
  assert outbytes[0]==outbytes[1]
  target=d/f"target{index}.o";target.write_bytes(outbytes[0]);m=inspect(target,len(less),len(ge));targets.add(m["object"]["sha256"])
  assert b"There are no relocations" in run("readelf","-Wr",target) and not run("nm","-u",target).strip()
  s=d/f"asm{index}.S";s.write_text(asm_source(t,less,ge));ref=d/f"ref{index}.o";run(gcc,"-m64","-mcpu=v9","-c",s,"-o",ref,env=env);r=inspect(ref,len(less),len(ge),False)
  assert m["code_hex"]==r["code_hex"]
  words=struct.unpack(">"+"I"*(m["symbol_bytes"]//4),bytes.fromhex(m["code_hex"]))
  expected=[0x80a22000|t,0x1a600000|(4+len(less)),NOP]+[0x90022000|(op<<19)|raw for op,raw in less]+[RET,NOP]+[0x90022000|(op<<19)|raw for op,raw in ge]+[RET,NOP]
  assert words==tuple(expected)
  values=sorted(set([0,1,2,7,15,31,255,256,4094,4095,4096,(t-1)&MASK,t,t+1,
    (1<<32)-1,1<<32,(1<<32)+t,max(1<<32,(1<<32)+t-1), (1<<63), (1<<63)+t,MASK-1,MASK]+[rng.getrandbits(64) for _ in range(64)]))
  c=d/f"caller{index}.c";c.write_text(consumer_source(t,less,ge,values));runs=[]
  for opt in ("O0","O2"):
   caller=d/f"caller{index}_{opt}.o";run(gcc,"-"+opt,*flags,"-c",c,"-o",caller,env=env)
   for arm,provider in [("HIA_EMITTED",target),("ASM_REFERENCE",ref)]:
    exe=d/f"run{index}_{opt}_{arm}";meta=execute(caller,provider,exe,0)
    runs.append({"arm":arm,"profile":opt,"actual_target_values":len(values),"actual_c_interpreter_vs_python_values":len(values),"elf":meta,"exit":0});exes+=1;value_count+=len(values);unsigned_high_cases+=sum(v>=1<<32 for v in values)
   if opt=="O2" and 25<=index<=27:
    for label,inv,delay,off in [("inverted_unsigned_condition",True,False,4),("non_neutral_delay_slot",False,True,8)]:
     variant=d/f"variant{index}_{label}.S";variant.write_text(asm_source(t,less,ge,inv,delay));variant_obj=d/f"variant{index}_{label}.o";run(gcc,"-m64","-mcpu=v9","-c",variant,"-o",variant_obj,env=env)
     vm=inspect(variant_obj,len(less),len(ge),False);variant_code=bytes.fromhex(vm["code_hex"]);original=bytes.fromhex(m["code_hex"])
     assert variant_code[:off]==original[:off] and variant_code[off+4:]==original[off+4:] and variant_code[off:off+4]!=original[off:off+4]
     changed=bytearray(outbytes[0]);changed[64+off:64+off+4]=variant_code[off:off+4]
     wo=d/f"wrong{index}_{label}.o";wo.write_bytes(changed);inspect(wo,len(less),len(ge))
     wrong.append({"chain_index":index,"threshold":t,"legal_change":label,"exit":2,"elf":execute(caller,wo,d/f"wrong{index}_{label}",2)})
  report.append({"index":index,"threshold":t,"less_arm":less,"ge_arm":ge,"input_sha256":sha(x),"actual_hia_target":m,"actual_asm_reference":r,
    "exact_code_match_to_assembler":True,"branch_displacement_words":4+len(less),"actual_delay_slots_nop":3,"runs":runs})
  if index==24:
   h=struct.unpack_from(">HHIQQQIHHHHHH",outbytes[0],16)
   for label,off,val,fmt in [("symbol_size",128+24+16,4,">Q"),("text_flags",h[5]+64+8,2,">Q")]:
    z=bytearray(outbytes[0]);struct.pack_into(fmt,z,off,val);p=d/f"bad_{label}.o";p.write_bytes(z)
    try:inspect(p,len(less),len(ge))
    except (AssertionError,ValueError,IndexError,struct.error):meta_refusals+=1
    else:raise RuntimeError("bad metadata accepted")
 reject=d/"wrong_x64.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(reject),str(d/"target0.o")],capture_output=True);assert r.returncode and not reject.exists()
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<12*1024*1024
 assert len(targets)==len(cases)==29 and len(wrong)==6 and meta_refusals==2
 print(json.dumps({"schema":"hia-neutral-sparc64-branch-object-v1","status":"PASS_BOUNDED_NEUTRAL_SPARC64_UNSIGNED_THRESHOLD_BRANCH_ONLY",
  "scope":"Host x86-64 HIA bounded unsigned threshold branch with two anonymous scalar immediate arms, actual SPARC64 BE ELF FUNC bytes. Actual QEMU user-mode C interpreter and Python model, distinct GNU assembler object. Only bgeu,pn %xcc and explicit neutral delay slots, no general control-flow backend, original functions, real kernel, actual toolchain or hardware.",
  "compiler_sha256":COMP,"source_sha256":SRC,"host_machine_object_sha256":OBJ,"host_cold_machine_objects_identical":True,
  "strict_static":stacks[0],"host_emitter_dsos":dsos,"stack_decoder_sha256":DEC,"actual_guard_profiles":guards,
  "actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "target_tools":tm,"qemu_sha256":QEMU,"start_source_sha256":START,"allowed_operations":OPS,"allowed_signed_immediate_range":[-4096,4095],"allowed_unsigned_threshold":[0,4095],"allowed_each_arm_length":[0,4],
  "actual_valid_host_emitter_calls":2*len(cases),"actual_invalid_shape_no_write":invalid,"distinct_target_object_count":len(targets),
  "actual_asm_exact_code_matches":len(cases),"records":report,"actual_target_runs":exes,"actual_target_values_compared":value_count,
  "actual_c_interpreter_vs_python_values_compared":value_count,"actual_high_unsigned_inputs_compared":unsigned_high_cases,
  "actual_wrong_legal_condition_or_delay_rejections":wrong,"actual_bad_metadata_refusals":meta_refusals,"actual_wrong_x64_link_exit":r.returncode,
  "owned_stage_bytes":owned,"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"general_sparc_backend":"HOLD","physical_sparc":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
