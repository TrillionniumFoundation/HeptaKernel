#!/usr/bin/env python3
"""Fixed neutral SPARC64 WDISP30 inter-object call, not generic linker/backend."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/hia_neutral_sparc64_call_object_v1"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="cb0cf6422fc7195489296e9d7da2ed0c0893bc978b171e03dbd29b7858730b55"
OBJ="d7b57564bbd9927f36c5eff5049442b3a9c12bc471d8b276587c5f90f290e1b1"
TARGET="3ae533e48194deca6e5a9d2c5620e0ab945048648da373ba796a227735226b31"
PROVIDER="f45ba352ce320bc7a59f11d0fed9ab3c28099286d17bff54a4b1e1de547027f4"
PROVIDER_RECEIPT="2bf66c3f02aa66646a83edd8990c925102b2c42220fb6e42054bc366458c61c3"
PROVIDER_C="9fad2f25d73aa11f8069cd9bf48a4cace81f1ba8c5f29c08f58e18abd7357b5a"
START="eb4ff2c7c852b7163cd4428c15922a033b0a3c00376020afa762b31845bff27d"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee",
 "sparc64-linux-gnu-as":"0c9fc2b38c034b59660baa81aa496cc198553b0f9c2c56ed33b5e5aea26f2a88",
 "sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586"}
NATIVE="native_hia_neutral_sparc64_call_object_v1";CALL="__ordinary_sparc_call_add";ADD="__ordinary_sparc_add";XOR="__ordinary_sparc_xor"
CODE=bytes.fromhex("9de3bf50921000194000000090100018b01a205a81cfe00801000000")
ADD_CODE=bytes.fromhex("81c3e00890020009");XOR_CODE=bytes.fromhex("81c3e008901a0009")
SIZE=752;BAD=1<<63;MASK=(1<<64)-1
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def parse(p):
 b=p.read_bytes();assert b[:7]==b"\x7fELF\x02\x02\x01";h=struct.unpack_from(">HHIQQQIHHHHHH",b,16)
 assert h[1]==43 and h[7]==64 and h[10]==64
 secs=[struct.unpack_from(">IIQQQQIIQQ",b,h[5]+i*64) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(b);return b[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs]
 si=next(i for i,s in enumerate(secs) if s[1]==2);sy=secs[si];assert sy[9]==24
 strings=body(secs[sy[6]]);symbols=[]
 for off in range(0,sy[5],24):
  no,info,other,ndx,val,size=struct.unpack_from(">IBBHQQ",body(sy),off);symbols.append({"name":cstr(strings,no),"info":info,"other":other,"ndx":ndx,"value":val,"size":size})
 return b,h,secs,names,si,symbols
def find(symbols,name):
 matches=[x for x in symbols if x["name"]==name];assert len(matches)==1;return matches[0]
def function_bytes(b,secs,sym,linked=False):
 sec=secs[sym["ndx"]];assert sec[2]&4 and sym["info"]==0x12 and sym["other"]==0
 off=sec[4]+sym["value"]-(sec[3] if linked else 0);assert off>=sec[4] and off+sym["size"]<=sec[4]+sec[5]
 return b[off:off+sym["size"]]
def inspect_consumer(p,neutral=True):
 b,h,secs,names,si,syms=parse(p);assert h[0]==1 and h[6]==2 and h[9]==0
 fn=find(syms,CALL);imp=find(syms,ADD)
 assert fn["size"]==28 and fn["value"]==0 and function_bytes(b,secs,fn)==CODE
 assert imp=={"name":ADD,"info":0x10,"other":0,"ndx":0,"value":0,"size":0}
 ri=names.index(".rela.text");rel=secs[ri]
 assert rel[1]==4 and rel[2]==0x40 and rel[5]==24 and rel[6]==si and rel[7]==fn["ndx"] and rel[8]==8 and rel[9]==24
 offset,info,addend=struct.unpack_from(">QQq",b,rel[4]);assert offset==8 and info&0xffffffff==7 and syms[info>>32]==imp and addend==0
 assert struct.unpack_from(">I",CODE,offset)[0]==0x40000000
 if neutral:
  assert len(b)==SIZE and names==["",".text",".rela.text",".symtab",".strtab",".shstrtab",".note.GNU-stack"]
  assert secs[fn["ndx"]][4]==64 and secs[fn["ndx"]][8]==4 and rel[4]==96 and info>>32==2 and len(syms)==3
 return {"object":ident(p),"elf_class":64,"byte_order":"big","machine":43,"code_sha256":sha(CODE),"code_hex":CODE.hex(),
  "defined_symbol":fn,"undefined_neutral_symbol":imp,"relocation":{"offset":offset,"type":7,"type_name":"R_SPARC_WDISP30","symbol_index":info>>32,"symbol":ADD,"addend":addend,"call_placeholder":"40000000","link_section":rel[6],"target_section":rel[7]},
  "sections":names}
def inspect_provider(p,wrong=False):
 b,h,secs,names,_,syms=parse(p);assert h[0]==1
 f=find(syms,ADD);assert function_bytes(b,secs,f)==(XOR_CODE if wrong else ADD_CODE)
 if not wrong:assert function_bytes(b,secs,find(syms,XOR))==XOR_CODE
 return {"object":ident(p),"add_code":function_bytes(b,secs,f).hex(),"machine":43,"elf_class":64}
def inspect_linked(p,wrong=False):
 b,h,secs,names,_,syms=parse(p);assert h[0]==2
 f=find(syms,CALL);g=find(syms,ADD);code=function_bytes(b,secs,f,True);provider=function_bytes(b,secs,g,True)
 assert code[:8]==CODE[:8] and code[12:]==CODE[12:] and provider==(XOR_CODE if wrong else ADD_CODE)
 word=struct.unpack_from(">I",code,8)[0];assert word>>30==1
 disp=word&0x3fffffff
 if disp&(1<<29):disp-=1<<30
 P=f["value"]+8;S=g["value"];assert P+disp*4==S and S-P==disp*4
 return {"elf":ident(p),"call_word":f"{word:08x}","P":P,"S":S,"actual_disp_words":disp,"byte_delta":S-P,"decoded_target":P+disp*4,"actual_consumer_symbol":CALL,"actual_provider_symbol":ADD}
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","sparc-root","qemu-sparc64","start","provider","provider-receipt","provider-c","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_sparc64.resolve();root=a.sparc_root.resolve();b=root/"usr/bin";start=a.start.resolve();provider=a.provider.resolve()
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(start)["sha256"]==START and ident(a.stack_decoder)["sha256"]==DEC
 assert ident(provider)["sha256"]==PROVIDER and ident(a.provider_receipt)["sha256"]==PROVIDER_RECEIPT and ident(a.provider_c)["sha256"]==PROVIDER_C
 prior=json.loads(a.provider_receipt.read_text());assert prior["actual_neutral_sparc64_object"]["object"]["sha256"]==PROVIDER
 tm={n:ident(b/n) for n in TOOLS};assert all(tm[n]["sha256"]==x for n,x in TOOLS.items())
 gcc=b/"sparc64-linux-gnu-gcc-14";env=dict(os.environ,PATH=str(b)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 flags=["-m64","-mcpu=v9","-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables","-fno-builtin"]
 startobj=d/"start.o";run(gcc,"-O2",*flags,"-c",start,"-o",startobj,env=env)
 decspec=importlib.util.spec_from_file_location("stack",a.stack_decoder);dec=importlib.util.module_from_spec(decspec);decspec.loader.exec_module(dec);dec.NAMES={NATIVE}
 src=R/"src/hia_neutral_sparc64_call_object_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_call_object_v1.py","--check").decode().strip()==f"{SIZE} {SRC}"
 outputs=[];stacks=[];guards=[];dsos=[];invalid=0
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(dec.analyze(so,5));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so))
  lib=ctypes.CDLL(str(so));fn=getattr(lib,NATIVE);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
  out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
  assert fn(ctypes.addressof(out)+16,SIZE)==SIZE and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
  outputs.append(out.raw[16:-16])
  for ol in [0,SIZE-1,SIZE+1]:
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(out,ol)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  guard=d/f"guard{j}";run("cc","-std=gnu11","-O2","-pthread",F/"guard.c","-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":6,"guard_faults":5};guards.append(g)
 assert outputs[0]==outputs[1] and sha(outputs[0])==TARGET and dsos[0]==dsos[1] and stacks[0]==stacks[1]
 target=d/"target.o";target.write_bytes(outputs[0])
 cc=d/"c_consumer.o";run(gcc,"-O2",*flags,"-fno-optimize-sibling-calls","-c",F/"consumer.c","-o",cc,env=env)
 ac=d/"asm_consumer.o";run(gcc,"-m64","-mcpu=v9","-c",F/"consumer.S","-o",ac,env=env)
 default_call=d/"asm_default_wplt.o";run(gcc,"-m64","-mcpu=v9","-c",F/"consumer_default_call.S","-o",default_call,env=env)
 rb,rh,rs,rnames,rsi,rsyms=parse(default_call)
 rrel=rs[rnames.index(".rela.text")];roff,rinfo,radd=struct.unpack_from(">QQq",rb,rrel[4])
 assert roff==8 and rinfo&0xffffffff==18 and rsyms[rinfo>>32]["name"]==ADD and radd==0
 default_observation={"object":ident(default_call),"relocation_type":18,"relocation_name":"R_SPARC_WPLT30","linked_or_executed":False,"explicit_asm_reloc_control":"R_SPARC_WDISP30"}
 consumers={"HIA":target,"C":cc,"ASM_EXPLICIT_WDISP30":ac};cm={n:inspect_consumer(p,n=="HIA") for n,p in consumers.items()}
 assert len(set(x["code_sha256"] for x in cm.values()))==1
 cp=d/"c_provider.o";run(gcc,"-O2",*flags,"-c",a.provider_c.resolve(),"-o",cp,env=env)
 asp=d/"asm_provider.o";run(gcc,"-m64","-mcpu=v9","-c",F/"provider.S","-o",asp,env=env)
 providers={"HIA_PRIOR":provider,"C":cp,"ASM":asp};pm={n:inspect_provider(p) for n,p in providers.items()}
 rng=random.Random(20261224);bounds=[0,1,2,7,15,31,255,256,0xffffffff,0x100000000,0x7fffffffffffffff,0x8000000000000000,MASK-2,MASK-1,MASK]
 rows=[(x,y) for x in bounds for y in bounds]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024)]
 c=d/"caller.c";lines=["_Static_assert(sizeof(unsigned long)==8,\"SPARC64 LP64\");",f"extern unsigned long {CALL}(unsigned long,unsigned long);",
   "static const struct {unsigned long a,b,y;} rows[]={"]
 for x,y in rows:lines.append(f"{{0x{x:016x}UL,0x{y:016x}UL,0x{(((x+y)&MASK)^90):016x}UL}},")
 lines+=["};",f"int ordinary_consume(void){{unsigned fail=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)fail+={CALL}(rows[i].a,rows[i].b)!=rows[i].y;return fail?2:0;}}"]
 c.write_text("\n".join(lines)+"\n")
 runs=[];neg=[];directions=set()
 def link(caller,objects,exe):run(gcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-e,_start",startobj,caller,*objects,"-o",exe,env=env)
 for opt in ("O0","O2"):
  caller=d/f"caller_{opt}.o";run(gcc,"-"+opt,*flags,"-c",c,"-o",caller,env=env)
  for cn,cobj in consumers.items():
   for pn,pobj in providers.items():
    for order in ("consumer-first","provider-first"):
     exe=d/f"run_{opt}_{cn}_{pn}_{order}"
     link(caller,[cobj,pobj] if order=="consumer-first" else [pobj,cobj],exe)
     obs=inspect_linked(exe);directions.add("positive" if obs["actual_disp_words"]>0 else "negative")
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     runs.append({"caller_profile":opt,"consumer":cn,"provider":pn,"link_order":order,"actual_values":len(rows),"exit":0,"actual_relocation":obs})
  if opt=="O2":
   for label,objs in [("missing_provider",[target]),("duplicate_strong_provider",[target,provider,cp])]:
    exe=d/f"reject_{label}";r=subprocess.run([str(gcc),"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-e,_start",str(startobj),str(caller),*[str(x) for x in objs],"-o",str(exe)],capture_output=True,env=env)
    assert r.returncode and not exe.exists() and ADD.encode() in r.stderr
    assert (b"undefined reference" if label=="missing_provider" else b"multiple definition") in r.stderr
    neg.append({"label":label,"actual_exit":r.returncode,"no_output":True})
   wrongsource=d/"wrong_provider.S";wrongsource.write_text('.text\n.align 4\n.global '+ADD+'\n.type '+ADD+',#function\n'+ADD+':\nretl\nxor %o0,%o1,%o0\n.size '+ADD+', .-'+ADD+'\n.section .note.GNU-stack,"",@progbits\n')
   wrong=d/"wrong_provider.o";run(gcc,"-m64","-mcpu=v9","-c",wrongsource,"-o",wrong,env=env);inspect_provider(wrong,True)
   exe=d/"wrong_provider";link(caller,[target,wrong],exe);obs=inspect_linked(exe,True)
   r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==2;neg.append({"label":"wrong_ordinary_provider_value","actual_exit":2,"actual_relocation":obs})
 assert directions=={"positive","negative"} and len(runs)==36
 malformed=[];shoff=struct.unpack_from(">Q",outputs[0],40)[0]
 for label,off,val,fmt in [("reloc_delay_slot_offset",96,12,">Q"),("reloc_wrong_type",104,(2<<32)|0,">Q"),
  ("reloc_wrong_symbol",104,(1<<32)|7,">Q"),("reloc_addend_nonzero",112,4,">q"),("reloc_wrong_section_link",shoff+2*64+40,4,">I"),
  ("reloc_wrong_section_info",shoff+2*64+44,0,">I")]:
  bad=bytearray(outputs[0]);struct.pack_into(fmt,bad,off,val);p=d/f"bad_{label}.o";p.write_bytes(bad)
  try:inspect_consumer(p)
  except (AssertionError,ValueError,IndexError,struct.error):malformed.append(label)
  else:raise RuntimeError("bad reloc metadata accepted")
 reject=d/"wrong_x64.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(reject),str(target)],capture_output=True);assert r.returncode and not reject.exists()
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<12*1024*1024
 print(json.dumps({"schema":"hia-neutral-sparc64-call-object-v1","status":"PASS_FIXED_NEUTRAL_SPARC64_WDISP30_INTEROBJECT_CALL_ONLY",
  "scope":"Host x86-64 HIA fixed neutral SPARC64 BE ELF ordinary consumer, one WDISP30 relocation against prior exact neutral addition provider. Actual conventional GNU cross-linker binds pure ordinary call, QEMU user-mode C caller compares independent expected arithmetic. No general linker/backend, physical SPARC, actual kernel, original Linux or toolchain replacement.",
  "compiler_sha256":COMP,"source_sha256":SRC,"host_machine_object_sha256":OBJ,"host_cold_machine_objects_identical":True,
  "strict_static":stacks[0],"host_emitter_dsos":dsos,"stack_decoder_sha256":DEC,"actual_guard_profiles":guards,
  "actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "target_tools":tm,"qemu_sha256":QEMU,"start_source_sha256":START,"prior_neutral_hia_provider_receipt_sha256":PROVIDER_RECEIPT,
  "actual_valid_host_emitter_calls":2,"actual_invalid_lengths_no_write":invalid,"consumer_objects":cm,"provider_objects":pm,
  "exact_same_consumer_code_and_reloc_semantics":True,"default_asm_call_relocation_observation":default_observation,"actual_link_directions":sorted(directions),"actual_target_runs":runs,
  "actual_value_comparisons":sum(x["actual_values"] for x in runs),"actual_negative_link_or_value_controls":neg,
  "actual_malformed_relocations_not_linked_or_executed":malformed,"actual_wrong_x64_link_exit":r.returncode,
  "owned_stage_bytes":owned,"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"general_sparc_backend":"HOLD","target_native_linker":"external GNU ld, not HIA","physical_sparc":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
