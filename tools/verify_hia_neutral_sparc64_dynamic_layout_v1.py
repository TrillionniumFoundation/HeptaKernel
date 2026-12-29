#!/usr/bin/env python3
"""Bounded dynamic nonoverlap offsets for three fixed neutral SPARC64 code ranges."""
import argparse,ctypes,hashlib,importlib.util,itertools,json,os,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="8d84743a829740efd7dcba720be4a55e4d369cf5e5d08248b14498c412b96b1f";OBJ="1138e900adf7ca8dbda335ac3e33a3e251c9ca8564e37e674eef15b7f3ef130c"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee","sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586"}
PROV="f45ba352ce320bc7a59f11d0fed9ab3c28099286d17bff54a4b1e1de547027f4";PROVR="2bf66c3f02aa66646a83edd8990c925102b2c42220fb6e42054bc366458c61c3"
CONS="3ae533e48194deca6e5a9d2c5620e0ab945048648da373ba796a227735226b31";CONSR="d08ccb479aef599b172ca1b65ffc6e4e6c34952b81541c2139c33108ecb94671"
FIXED="e178cc4cb3b22cdf07167c98a6397c1e6beed18c787e9862260ecaa3d7673bfe";STARTFILE="dc7b36b9d5bcfff6bec8938a7fa9696a84c8805291db746118abcca97687572d";FIXEDR="eb2df82c04f13cb90b446fd85a43be695bf72acd0f2ca1e590e754a0e898b532"
NATIVE="native_hia_neutral_sparc64_dynamic_layout_v1";SIZE=512;BASE=0x100000;BAD=1<<63;MASK=(1<<64)-1
LENS=(24,28,16);NAMES=("start","consumer","provider")
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def valid(layout):
 spans=[(x,x+n) for x,n in zip(layout,LENS)]
 return all(lo>=256 and hi<=512 and lo%4==0 for lo,hi in spans) and all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(spans) for b0,b1 in spans[i+1:])
def independent_bytes(layout,prior):
 assert valid(layout);s,c,p=layout;b=bytearray(SIZE);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,2,43,1,BASE+s,64,0,2,64,56,2,0,0,0)
 struct.pack_into(">IIQQQQQQ",b,64,1,5,0,BASE,BASE,SIZE,SIZE,4096)
 struct.pack_into(">IIQQQQQQ",b,120,0x6474e551,6,0,0,0,0,0,16)
 for off,code in zip(layout,(prior.START,prior.CONSUMER,prior.PROVIDER)):b[off:off+len(code)]=code
 for pos,target in ((s+4,c),(c+8,p)):
  delta=target-pos;assert delta%4==0
  struct.pack_into(">I",b,pos,0x40000000|(delta//4&0x3fffffff))
 return bytes(b)
def image(path,layout,prior,neutral=True,wrong=False):
 assert valid(layout);s,c,p=layout;b,h=prior.parse(path);assert h[0]==2 and h[3]==BASE+s and h[4]==64 and h[6]==2 and h[8]==56 and h[9]==2
 load,stack=[struct.unpack_from(">IIQQQQQQ",b,64+i*56) for i in range(2)]
 assert load[:5]==(1,5,0,BASE,BASE) and load[5]==load[6] and load[5]<=len(b) and load[-1]==4096
 assert stack[:7]==(0x6474e551,6,0,0,0,0,0)
 if neutral:
  assert len(b)==SIZE and load[5]==SIZE and stack[-1]==16 and h[5]==h[10]==h[11]==h[12]==0
  assert b[176:256]==bytes(80)
 sr=b[s:s+24];cr=b[c:c+28];pr=b[p:p+16]
 assert sr[:4]==prior.START[:4] and sr[8:]==prior.START[8:] and cr[:8]==prior.CONSUMER[:8] and cr[12:]==prior.CONSUMER[12:] and pr==prior.PROVIDER
 sd=prior.decoded(struct.unpack_from(">I",sr,4)[0],BASE+s+4,BASE+c)
 cd=prior.decoded(struct.unpack_from(">I",cr,8)[0],BASE+c+8,BASE+p+(8 if wrong else 0))
 if neutral:
  covered={x for lo,n in zip(layout,LENS) for x in range(lo,lo+n)}
  assert all(b[i]==0 for i in range(256,SIZE) if i not in covered)
 else:assert load[5]>=max(x+n for x,n in zip(layout,LENS))
 return {"image":ident(path),"elf_class":64,"byte_order":"big","machine":43,"entry":BASE+s,"load_rx_flags":5,"load_bytes":load[5],"stack_rw_nx_flags":6,"offsets":dict(zip(NAMES,layout)),"start_code":sr.hex(),"consumer_code":cr.hex(),"provider_code":pr.hex(),"start_call":sd,"consumer_call":cd}
def script(layout):
 seq=sorted(zip(layout,NAMES));base=seq[0][0]
 return "ENTRY(_start)\nPHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); stack PT_GNU_STACK FLAGS(6); }\nSECTIONS {\n . = "+hex(BASE+base)+";\n .text : {\n"+"\n".join(f"   . = {hex(off-base)}; {name}.o(.text)" for off,name in seq)+"\n } :text\n /DISCARD/ : { *(.note.GNU-stack) *(.comment) }\n}\n"
def layouts():
 out=[];rng=random.Random(20261224)
 for order in itertools.permutations(range(3)):
  for begin,gaps in [(256,(0,0)),(512-sum(LENS)-4,(0,4)),(260,(12,20))]:
   arr=[0]*3;pos=begin
   for i,j in enumerate(order):
    arr[j]=pos;pos+=LENS[j]+(gaps[i] if i<2 else 0)
   t=tuple(arr);assert valid(t);out.append(t)
 out += [(256,288,320),(256,320,288)]
 while len(out)<24:
  t=tuple(rng.randrange(64,129)*4 for _ in LENS)
  if valid(t) and t not in out:out.append(t)
 assert len(out)==len(set(out))==24
 return out
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","sparc-root","qemu-sparc64","provider","provider-receipt","consumer","consumer-receipt","fixed-verifier","fixed-receipt","start-source","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_sparc64.resolve();root=a.sparc_root.resolve();b=root/"usr/bin"
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(a.stack_decoder)["sha256"]==DEC
 assert ident(a.provider)["sha256"]==PROV and ident(a.provider_receipt)["sha256"]==PROVR and ident(a.consumer)["sha256"]==CONS and ident(a.consumer_receipt)["sha256"]==CONSR
 assert ident(a.fixed_verifier)["sha256"]==FIXED and ident(a.fixed_receipt)["sha256"]==FIXEDR and ident(a.start_source)["sha256"]==STARTFILE
 prior_spec=importlib.util.spec_from_file_location("prior",a.fixed_verifier);prior=importlib.util.module_from_spec(prior_spec);prior_spec.loader.exec_module(prior)
 assert json.loads(a.fixed_receipt.read_text())["prior_neutral_provider_object_sha256"]==PROV and json.loads(a.fixed_receipt.read_text())["prior_neutral_consumer_object_sha256"]==CONS
 assert prior.etrel_text(a.provider,"__ordinary_sparc_add",16)==prior.PROVIDER and prior.etrel_text(a.consumer,"__ordinary_sparc_call_add",28,(8,"__ordinary_sparc_add"))==prior.CONSUMER
 tm={n:ident(b/n) for n in TOOLS};assert all(tm[n]["sha256"]==x for n,x in TOOLS.items())
 gcc=b/"sparc64-linux-gnu-gcc-14";ld=b/"sparc64-linux-gnu-ld";env=dict(os.environ,PATH=str(b)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 start=d/"start.o";run(gcc,"-m64","-mcpu=v9","-c",a.start_source.resolve(),"-o",start,env=env)
 assert prior.etrel_text(start,"_start",24,(4,"__ordinary_sparc_call_add"))==prior.START
 (d/"provider.o").write_bytes(a.provider.read_bytes());(d/"consumer.o").write_bytes(a.consumer.read_bytes())
 decspec=importlib.util.spec_from_file_location("stack",a.stack_decoder);dec=importlib.util.module_from_spec(decspec);decspec.loader.exec_module(dec);dec.NAMES={NATIVE}
 src=R/"src/hia_neutral_sparc64_dynamic_layout_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_dynamic_layout_v1.py","--check").decode().strip()==SRC
 funcs=[];stacks=[];guards=[];dsos=[];invalid=0;grid_good=0;grid_bad=0
 grid=[252,256,260,280,284,320,352,480,484,488,496,500,512,MASK]
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(dec.analyze(so,11));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so))
  lib=ctypes.CDLL(str(so));fn=getattr(lib,NATIVE);fn.argtypes=[ctypes.c_uint64]*3+[ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64;funcs.append((lib,fn))
  for t in itertools.product(grid,repeat=3):
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE)
   if valid(t):assert fn(*t,out,SIZE)==SIZE and out.raw==independent_bytes(t,prior);grid_good+=1
   else:assert fn(*t,out,SIZE)==BAD and out.raw==b"\xa5"*SIZE;grid_bad+=1
  for t in [(258,288,320),(256,290,320),(256,288,322),(256,276,320),(256,288,272),(256,288,312),(280,256,320),(488,256,500),(256,484,488)]:
   assert not valid(t);out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(*t,out,SIZE)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  for ol in (0,SIZE-1,SIZE+1):
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(256,288,320,out,ol)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  guard=d/f"guard{j}";gp=R/"tests/fixtures/hia_neutral_sparc64_dynamic_layout_v1/guard.c"
  run("cc","-std=gnu11","-O2","-pthread",gp,"-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":12,"guard_faults":5};guards.append(g)
 assert dsos[0]==dsos[1] and stacks[0]==stacks[1] and grid_good+grid_bad==2*len(grid)**3
 rows=[];negative=[];malformed=[];targets=set();directions=set();orders=set()
 for idx,t in enumerate(layouts()):
  s,c,p=t;outputs=[]
  for _,fn in funcs:
   out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
   assert fn(*t,ctypes.addressof(out)+16,SIZE)==SIZE and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
   outputs.append(out.raw[16:-16])
  assert outputs[0]==outputs[1]==independent_bytes(t,prior)
  direct=d/f"direct{idx}";direct.write_bytes(outputs[0]);direct.chmod(0o700);m=image(direct,t,prior);targets.add(m["image"]["sha256"])
  lds=d/f"layout{idx}.ld";lds.write_text(script(t));ref=d/f"ref{idx}"
  run(ld,"-m","elf64_sparc","-z","max-page-size=0x1000","-T",lds.name,"-o",ref.name,"start.o","consumer.o","provider.o",cwd=d,env=env)
  r=image(ref,t,prior,False)
  for key in ["start_code","consumer_code","provider_code","start_call","consumer_call"]:assert m[key]==r[key]
  for path in (direct,ref):
   child=subprocess.run([str(qemu),str(path)],capture_output=True);assert child.returncode==74 and not child.stdout and not child.stderr
  order=tuple(name for _,name in sorted(zip(t,NAMES)));orders.add(order)
  pair=tuple("positive" if m[key]["signed_disp_words"]>0 else "negative" for key in ("start_call","consumer_call"));directions.add(pair)
  rows.append({"offsets":dict(zip(NAMES,t)),"layout_order":order,"host_hia_image":m,"gnu_ld_reference":r,"linker_script":ident(lds),"exact_code_range_bytes_compared":68,"direct_exit":74,"gnu_ld_exit":74,"cold_outputs_identical":True})
  # Both signs of the ordinary consumer call: mutate to the other known prior neutral XOR leaf only.
  sign=pair[1]
  if sign not in {x["consumer_call_sign"] for x in negative}:
   wrong=bytearray(outputs[0]);P=c+8;S=p+8;struct.pack_into(">I",wrong,P,0x40000000|(((S-P)//4)&0x3fffffff))
   wp=d/f"wrong{idx}";wp.write_bytes(wrong);wp.chmod(0o700);wm=image(wp,t,prior,wrong=True)
   child=subprocess.run([str(qemu),str(wp)],capture_output=True);assert child.returncode==84 and not child.stdout and not child.stderr
   negative.append({"layout":t,"consumer_call_sign":sign,"actual_exit":84,"decoded_bounded_wrong_target":wm["consumer_call"]})
  if idx==0:
   for label,off,val,fmt in [("wrong_entry",24,BASE+s+4,">Q"),("bad_RWX",68,7,">I"),("bad_filesz",96,SIZE+1,">Q"),("wrong_machine",18,62,">H")]:
    raw=bytearray(outputs[0]);struct.pack_into(fmt,raw,off,val);pbad=d/f"bad_{label}";pbad.write_bytes(raw)
    try:image(pbad,t,prior)
    except (AssertionError,ValueError,IndexError,struct.error):malformed.append(label)
    else:raise RuntimeError("bad image metadata")
 assert len(targets)==24 and len(orders)==6 and len(negative)==2
 assert {x[0] for x in directions}=={"+","-"} or {x[0] for x in directions}=={"positive","negative"}
 assert {x[1] for x in directions}=={"positive","negative"}
 assert all(any(t[i]+LENS[i]==512 for t in layouts()) for i in range(3)) and any(any(x%8==4 for x in t) for t in layouts())
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<2*1024*1024
 print(json.dumps({"schema":"hia-neutral-sparc64-dynamic-layout-v1","status":"PASS_BOUNDED_THREE_OFFSET_NEUTRAL_SPARC64_USER_IMAGE_ONLY",
  "scope":"Host x86-64 HIA writes fixed 512-byte neutral SPARC64 BE ELF64 userspace image. Only three supplied aligned, in-range, pairwise nonoverlapping offsets for exact prior start/consumer/provider code, two synthetic signed WDISP30 call fields. Dynamic entry; actual QEMU normal exit and exact independent GNU ld code ranges. No arbitrary code/runtime loader/linker, general backend, real kernel, original symbols or physical claim.",
  "compiler_sha256":COMP,"source_sha256":SRC,"host_machine_object_sha256":OBJ,"host_cold_machine_objects_identical":True,
  "strict_static":stacks[0],"host_emitter_dsos":dsos,"stack_decoder_sha256":DEC,"actual_guard_profiles":guards,
  "actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "target_tools":tm,"qemu_sha256":QEMU,"prior_provider_object_sha256":PROV,"prior_consumer_object_sha256":CONS,
  "prior_fixed_receipt_sha256":FIXEDR,"prior_fixed_verifier_sha256":FIXED,"prior_start_source_sha256":STARTFILE,"actual_start_object":ident(start),
  "alignment":4,"allowed_start_range":[256,488],"allowed_consumer_range":[256,484],"allowed_provider_range":[256,496],
  "host_grid_offsets":grid,"actual_grid_valid_emits_exact":grid_good,"actual_grid_invalid_no_write":grid_bad,"actual_additional_invalid_no_write":invalid,
  "actual_selected_host_emits":48,"distinct_direct_image_count":len(targets),"actual_all_orderings":sorted(orders),"actual_call_sign_pairs":sorted(directions),
  "layouts":rows,"actual_direct_qemu_runs":len(rows),"actual_gnu_ld_qemu_runs":len(rows),"actual_exact_code_range_bytes_compared":sum(x["exact_code_range_bytes_compared"] for x in rows),
  "actual_wrong_valid_bounded_target_results":negative,"actual_malformed_image_metadata_not_executed":malformed,
  "owned_stage_bytes":owned,"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"general_linker_loader_or_sparc_backend":"HOLD","physical_sparc":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
