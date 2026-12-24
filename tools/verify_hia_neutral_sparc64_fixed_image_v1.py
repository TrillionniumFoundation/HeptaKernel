#!/usr/bin/env python3
"""Two fixed neutral SPARC64 user-mode images; no loader or generic linker."""
import argparse,ctypes,hashlib,importlib.util,json,os,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/hia_neutral_sparc64_fixed_image_v1"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="9b7fda11c0511c04e9813048f83b6c8d1b3398e57065f85f4d0de904719c1389"
OBJ="eb0ecb5e5ef1f8a3077b741f7ad962e278d6cb0a4192fe7524e29887041cb7b3"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee","sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586"}
PROV="f45ba352ce320bc7a59f11d0fed9ab3c28099286d17bff54a4b1e1de547027f4";PROVR="2bf66c3f02aa66646a83edd8990c925102b2c42220fb6e42054bc366458c61c3"
CONS="3ae533e48194deca6e5a9d2c5620e0ab945048648da373ba796a227735226b31";CONSR="d08ccb479aef599b172ca1b65ffc6e4e6c34952b81541c2139c33108ecb94671"
NATIVE="native_hia_neutral_sparc64_fixed_image_v1";SIZE=512;BASE=0x100000;ENTRY=BASE+256;BAD=1<<63
START=bytes.fromhex("9010200740000000921020098210200191d0206d01000000")
CONSUMER=bytes.fromhex("9de3bf50921000194000000090100018b01a205a81cfe00801000000")
PROVIDER=bytes.fromhex("81c3e0089002000981c3e008901a0009")
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def parse(p):
 raw=p.read_bytes();assert raw[:7]==b"\x7fELF\x02\x02\x01"
 h=struct.unpack_from(">HHIQQQIHHHHHH",raw,16);assert h[1]==43 and h[7]==64
 return raw,h
def etrel_text(p,name,size,reloc=None):
 raw,h=parse(p);assert h[0]==1 and h[10]==64
 secs=[struct.unpack_from(">IIQQQQIIQQ",raw,h[5]+i*64) for i in range(h[11])]
 def body(s):return raw[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs];idx=names.index(".text");tx=secs[idx]
 assert tx[2]==6 and tx[5]==size
 sy=next(s for s in secs if s[1]==2);strings=body(secs[sy[6]]);symbols=[]
 for off in range(0,sy[5],24):
  no,info,other,ndx,val,n=struct.unpack_from(">IBBHQQ",body(sy),off);symbols.append((cstr(strings,no),info,ndx,val,n))
 assert (name,0x12,idx,0,size) in symbols or (name,0x12,idx,0,8) in symbols
 if reloc:
  rr=secs[names.index(".rela.text")];off,info,add=struct.unpack_from(">QQq",raw,rr[4])
  assert off==reloc[0] and info&0xffffffff==7 and symbols[info>>32][0]==reloc[1] and add==0
 else:assert ".rela.text" not in names
 return body(tx)
def decoded(word,P,S):
 assert word>>30==1
 disp=word&0x3fffffff
 if disp&(1<<29):disp-=1<<30
 assert P+disp*4==S
 return {"word":f"{word:08x}","P":P,"S":S,"signed_disp_words":disp,"decoded_target":P+disp*4}
def image(p,mode,neutral=True,wrong=False):
 raw,h=parse(p);assert h[0]==2 and h[3]==ENTRY and h[4]==64 and h[6]==2 and h[8]==56 and h[9]==2
 load,stack=[struct.unpack_from(">IIQQQQQQ",raw,64+i*56) for i in range(2)]
 assert load[:5]==(1,5,0,BASE,BASE) and load[5]==load[6] and load[5]<=len(raw) and load[-1]==4096
 assert stack[:7]==(0x6474e551,6,0,0,0,0,0)
 if neutral:
  assert len(raw)==SIZE and load[5]==SIZE and stack[-1]==16 and h[5]==h[10]==h[11]==h[12]==0
  assert raw[176:256]==bytes(80)
 c,pv=(288,320) if mode==0 else (320,288)
 sa=raw[256:280];ca=raw[c:c+28];pa=raw[pv:pv+16]
 assert sa[:4]==START[:4] and sa[8:]==START[8:] and ca[:8]==CONSUMER[:8] and ca[12:]==CONSUMER[12:] and pa==PROVIDER
 sr=decoded(struct.unpack_from(">I",sa,4)[0],BASE+260,BASE+c)
 cr=decoded(struct.unpack_from(">I",ca,8)[0],BASE+c+8,BASE+pv+(8 if wrong else 0))
 if neutral:
  covered=set(range(256,280))|set(range(c,c+28))|set(range(pv,pv+16))
  assert all(raw[i]==0 for i in range(256,SIZE) if i not in covered)
 else:
  assert load[5]>=max(c+28,pv+16)
 return {"image":ident(p),"elf_class":64,"byte_order":"big","machine":43,"entry":ENTRY,"load_rx_flags":load[1],"load_bytes":load[5],"stack_rw_nx_flags":stack[1],
   "mode":mode,"start_offset":256,"consumer_offset":c,"provider_offset":pv,
   "start_code":sa.hex(),"consumer_code":ca.hex(),"provider_code":pa.hex(),"call_start_to_consumer":sr,"call_consumer_to_provider":cr}
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","sparc-root","qemu-sparc64","provider","provider-receipt","consumer","consumer-receipt","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_sparc64.resolve();root=a.sparc_root.resolve();b=root/"usr/bin";provider=a.provider.resolve();consumer=a.consumer.resolve()
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(a.stack_decoder)["sha256"]==DEC
 assert ident(provider)["sha256"]==PROV and ident(a.provider_receipt)["sha256"]==PROVR and ident(consumer)["sha256"]==CONS and ident(a.consumer_receipt)["sha256"]==CONSR
 assert json.loads(a.provider_receipt.read_text())["actual_neutral_sparc64_object"]["object"]["sha256"]==PROV
 assert json.loads(a.consumer_receipt.read_text())["consumer_objects"]["HIA"]["object"]["sha256"]==CONS
 assert etrel_text(provider,"__ordinary_sparc_add",16)==PROVIDER and etrel_text(consumer,"__ordinary_sparc_call_add",28,(8,"__ordinary_sparc_add"))==CONSUMER
 tm={n:ident(b/n) for n in TOOLS};assert all(tm[n]["sha256"]==x for n,x in TOOLS.items())
 gcc=b/"sparc64-linux-gnu-gcc-14";ld=b/"sparc64-linux-gnu-ld";env=dict(os.environ,PATH=str(b)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 start=d/"start.o";run(gcc,"-m64","-mcpu=v9","-c",F/"start.S","-o",start,env=env)
 assert etrel_text(start,"_start",24,(4,"__ordinary_sparc_call_add"))==START
 # Tiny exact copies for matching script names, no tools or external library copied.
 (d/"provider.o").write_bytes(provider.read_bytes());(d/"consumer.o").write_bytes(consumer.read_bytes())
 decspec=importlib.util.spec_from_file_location("stack",a.stack_decoder);dec=importlib.util.module_from_spec(decspec);decspec.loader.exec_module(dec);dec.NAMES={NATIVE}
 src=R/"src/hia_neutral_sparc64_fixed_image_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_fixed_image_v1.py","--check").decode().strip()==SRC
 funcs=[];stacks=[];guards=[];dsos=[];invalid=0
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(dec.analyze(so,9));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so))
  lib=ctypes.CDLL(str(so));fn=getattr(lib,NATIVE);fn.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64;funcs.append((lib,fn))
  for mode,length in [(2,SIZE),((1<<64)-1,SIZE),(0,0),(0,SIZE-1),(1,SIZE+1)]:
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(mode,out,length)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  guard=d/f"guard{j}";run("cc","-std=gnu11","-O2","-pthread",F/"guard.c","-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":12,"guard_faults":5};guards.append(g)
 assert dsos[0]==dsos[1] and stacks[0]==stacks[1]
 rows=[];negative=[];malformed=[]
 for mode in (0,1):
  outputs=[]
  for _,fn in funcs:
   out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
   assert fn(mode,ctypes.addressof(out)+16,SIZE)==SIZE and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
   outputs.append(out.raw[16:-16])
  assert outputs[0]==outputs[1]
  direct=d/f"direct{mode}";direct.write_bytes(outputs[0]);direct.chmod(0o700);m=image(direct,mode)
  # Exact existing ET_REL consumer/provider, independent GNU ld explicit fixed layout.
  ref=d/f"ref{mode}";run(ld,"-m","elf64_sparc","-z","max-page-size=0x1000","-T",F/f"variant{mode}.ld","-o",ref.name,"start.o","consumer.o","provider.o",cwd=d,env=env);r=image(ref,mode,False)
  for key in ["start_code","consumer_code","provider_code","call_start_to_consumer","call_consumer_to_provider"]:assert m[key]==r[key]
  for p in (direct,ref):
   child=subprocess.run([str(qemu),str(p)],capture_output=True);assert child.returncode==74 and not child.stdout and not child.stderr
  rows.append({"mode":mode,"host_hia_image":m,"gnu_ld_reference":r,"exact_independent_code_ranges_compared_bytes":68,"actual_direct_exit":74,"actual_gnu_ld_exit":74,"cold_bytes_identical":True})
  # Mutate only the call displacement to the other prior neutral ordinary XOR leaf.
  wrong=bytearray(outputs[0]);c=m["consumer_offset"];pv=m["provider_offset"];P=c+8;S=pv+8
  assert (S-P)%4==0;struct.pack_into(">I",wrong,P,0x40000000|(((S-P)//4)&0x3fffffff))
  wp=d/f"wrong{mode}";wp.write_bytes(wrong);wp.chmod(0o700);wm=image(wp,mode,wrong=True)
  child=subprocess.run([str(qemu),str(wp)],capture_output=True);assert child.returncode==84 and not child.stdout and not child.stderr
  negative.append({"mode":mode,"only_changed_neutral_target":"prior XOR instead of ADD","actual_exit":84,"expected_correct_exit":74,"decoded_wrong_bounded_call":wm["call_consumer_to_provider"]})
  for label,off,val,fmt in [("wrong_machine",18,62,">H"),("wrong_entry",24,ENTRY+4,">Q"),("bad_RWX_load",68,7,">I"),("bad_filesz",96,SIZE+1,">Q")]:
   raw=bytearray(outputs[0]);struct.pack_into(fmt,raw,off,val);p=d/f"bad{mode}_{label}";p.write_bytes(raw)
   try:image(p,mode)
   except (AssertionError,ValueError,IndexError,struct.error):malformed.append({"mode":mode,"label":label})
   else:raise RuntimeError("bad image metadata admitted")
 assert rows[0]["host_hia_image"]["call_consumer_to_provider"]["signed_disp_words"]>0 and rows[1]["host_hia_image"]["call_consumer_to_provider"]["signed_disp_words"]<0
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<2*1024*1024
 print(json.dumps({"schema":"hia-neutral-sparc64-fixed-image-v1","status":"PASS_TWO_FIXED_NEUTRAL_SPARC64_USER_MODE_IMAGES_ONLY",
  "scope":"Host x86-64 HIA writes one of two fixed ordinary sectionless SPARC64 ELF64 BE ET_EXEC images. Prior exact neutral provider/consumer code ranges and a fixed test startup with normal process exit only. Bounded synthetic file offsets generate two WDISP30 words; external GNU ld is an independent reference, no general linker/loader, physical target, actual kernel, original symbols or toolchain replacement.",
  "compiler_sha256":COMP,"source_sha256":SRC,"host_machine_object_sha256":OBJ,"host_cold_machine_objects_identical":True,
  "strict_static":stacks[0],"host_emitter_dsos":dsos,"stack_decoder_sha256":DEC,"actual_guard_profiles":guards,
  "actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "target_tools":tm,"qemu_sha256":QEMU,"prior_neutral_provider_object_sha256":PROV,"prior_neutral_consumer_object_sha256":CONS,
  "prior_provider_receipt_sha256":PROVR,"prior_consumer_receipt_sha256":CONSR,"actual_start_object":ident(start),
  "actual_valid_host_emitter_calls":4,"actual_invalid_mode_or_length_no_write":invalid,"layouts":rows,"actual_direct_target_runs":2,
  "actual_gnu_ld_reference_target_runs":2,"actual_exact_code_range_bytes_compared":sum(x["exact_independent_code_ranges_compared_bytes"] for x in rows),
  "actual_wrong_valid_bounded_call_target_results":negative,"actual_malformed_image_static_refusals_not_executed":malformed,
  "owned_stage_bytes":owned,"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"general_linker_loader_or_sparc_backend":"HOLD","physical_sparc":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
