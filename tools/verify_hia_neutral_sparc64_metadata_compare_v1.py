#!/usr/bin/env python3
"""Exact header/section-table byte comparison for two prior neutral artifacts only."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/hia_neutral_sparc64_metadata_compare_v1"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="113425c4a2ada2fde46bb67a14456e5ea37854a2ff8100de37f4b0c0a35d91da";OBJ="b0909b9cd3a1d77ad1bd515986000486a72ed7f22df8fcc2d911347474f940b2"
NAME="native_hia_neutral_sparc64_metadata_compare_v1"
PINS=[(632,248,384,"f45ba352ce320bc7a59f11d0fed9ab3c28099286d17bff54a4b1e1de547027f4","2bf66c3f02aa66646a83edd8990c925102b2c42220fb6e42054bc366458c61c3"),
 (752,304,448,"3ae533e48194deca6e5a9d2c5620e0ab945048648da373ba796a227735226b31","d08ccb479aef599b172ca1b65ffc6e4e6c34952b81541c2139c33108ecb94671")]
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","fixed-scalar-object","fixed-scalar-receipt","fixed-call-object","fixed-call-receipt","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve()
 assert ident(comp)["sha256"]==COMP and ident(a.stack_decoder)["sha256"]==DEC
 actual=[];prior=[]
 sources=[(a.fixed_scalar_object,a.fixed_scalar_receipt),(a.fixed_call_object,a.fixed_call_receipt)]
 fixture=(F/"shape_bytes.h").read_text()
 for m,(n,off,table,objhash,recsha) in enumerate(PINS):
  obj,rec=sources[m];assert ident(obj)["sha256"]==objhash and ident(rec)["sha256"]==recsha
  b=obj.read_bytes();assert len(b)==n;actual.append(b)
  for label,data in [("header",b[:64]),("table",b[off:off+table])]:
   q=re.search(r"static const unsigned char "+label+str(m)+r"\[\d+\]=\{([^}]+)\};",fixture)
   assert q and bytes(map(int,q[1].split(",")))==data
  prior.append({"mode":m,"actual_prior_object":ident(obj),"actual_prior_receipt":ident(rec),
    "checked_ranges":[[0,64],[off,off+table]],"checked_bytes":64+table,"unchecked_bytes":n-64-table})
 decspec=importlib.util.spec_from_file_location("stack",a.stack_decoder);dec=importlib.util.module_from_spec(decspec);decspec.loader.exec_module(dec);dec.NAMES={NAME}
 src=R/"src/hia_neutral_sparc64_metadata_compare_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_metadata_compare_v1.py","--check").decode().strip()==SRC
 funcs=[];stacks=[];guards=[];dsos=[]
 def wrap(p,name):
  l=ctypes.CDLL(str(p));f=getattr(l,name);f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;return l,f
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(dec.analyze(so,19));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so));funcs.append(wrap(so,NAME))
  guard=d/f"guard{j}";run("cc","-std=gnu11","-O2","-pthread",F/"guard.c","-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":16,"guard_faults":5};guards.append(g)
 assert dsos[0]==dsos[1] and stacks[0]==stacks[1]
 cmeta={}
 for profile,flags in [("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])]:
  so=d/f"c_{profile}.so";run("cc","-shared","-fPIC",*flags,F/"oracle.c","-o",so);cmeta[profile]=ident(so);funcs.append(wrap(so,"ordinary_shape_oracle"))
 counters={"actual_prior_and_zero_payload_shape_matches":0,"actual_checked_bit_mutation_mismatches":0,"actual_multi_checked_mutation_mismatches":0,
    "actual_unchecked_byte_mutation_shape_matches":0,"actual_bad_mode_or_length_refusals":0}
 def expect(mode,data,n):
  if mode not in (0,1) or n!=PINS[mode][0]:return 2
  size,off,table,*_=PINS[mode];b=actual[mode]
  return 0 if data[:64]==b[:64] and data[off:off+table]==b[off:off+table] else 1
 def check(mode,data,n,want,category):
  assert expect(mode,data,n)==want
  inp=None if data is None else ctypes.create_string_buffer(b"\x73"*16+data+b"\x8c"*16,len(data)+32)
  add=None if inp is None else ctypes.addressof(inp)+16
  for _,fn in funcs:assert fn(mode,add,n)==want,(mode,n,want,category)
  if inp is not None:assert inp.raw==b"\x73"*16+data+b"\x8c"*16
  counters[category]+=1
 rng=random.Random(20261224)
 for mode,b in enumerate(actual):
  n,off,table,*_=PINS[mode];selected=set(range(64))|set(range(off,off+table))
  check(mode,b,n,0,"actual_prior_and_zero_payload_shape_matches")
  structural=bytearray(n);structural[:64]=b[:64];structural[off:off+table]=b[off:off+table]
  check(mode,bytes(structural),n,0,"actual_prior_and_zero_payload_shape_matches")
  for i in sorted(selected):
   for bit in range(8):
    m=bytearray(b);m[i]^=1<<bit;check(mode,bytes(m),n,1,"actual_checked_bit_mutation_mismatches")
  for i in range(n):
   if i not in selected:
    m=bytearray(b);m[i]^=1;check(mode,bytes(m),n,0,"actual_unchecked_byte_mutation_shape_matches")
  for _ in range(32):
   m=bytearray(b)
   for i in rng.sample(sorted(selected),4):m[i]^=1
   check(mode,bytes(m),n,1,"actual_multi_checked_mutation_mismatches")
  for length in [0,1,63,64,n-1,n+1,(1<<64)-1]:
   check(mode,None,length,2,"actual_bad_mode_or_length_refusals")
  check(mode,None,PINS[1-mode][0],2,"actual_bad_mode_or_length_refusals")
 for mode in (2,3,(1<<64)-1):
  for length in (0,632,752):check(mode,None,length,2,"actual_bad_mode_or_length_refusals")
 assert counters["actual_checked_bit_mutation_mismatches"]==(448+512)*8
 assert counters["actual_unchecked_byte_mutation_shape_matches"]==184+240
 total=sum(counters.values())
 print(json.dumps({"schema":"hia-neutral-sparc64-metadata-compare-v1","status":"PASS_EXACT_TWO_NEUTRAL_HEADER_SECTION_TABLE_SHAPES_ONLY",
  "scope":"Read-only exact selected header and section-table bytes of two previously generated anonymous ordinary SPARC64 ELF64 BE ET_REL objects; no arbitrary offset from input, no generic ELF parser/loader/linker, no target object execution, no original Linux symbols or kernel.",
  "compiler_sha256":COMP,"source_sha256":SRC,"host_machine_object_sha256":OBJ,"two_cold_objects_exact":True,"host_emitter_dsos":dsos,
  "strict_static":stacks[0],"stack_decoder_sha256":DEC,"guard_profiles":guards,"actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "actual_prior_objects":prior,"shape_fixture_sha256":ident(F/"shape_bytes.h")["sha256"],"c_oracle_profiles":cmeta,
  "shape_result_semantics":{"0":"only selected bytes match","1":"selected byte mismatch","2":"invalid mode or length; no metadata read"},
  "actual_rows":counters,"rows_total":total,"actual_native_hia_comparisons":2*total,"actual_independent_c_comparisons":3*total,
  "actual_python_oracle_comparisons":total,"actual_immutable_input_canary_checks":total-counters["actual_bad_mode_or_length_refusals"],
  "intentionally_unchecked":"text, symbol/string table contents, relocation contents and unselected padding. Mutation accepted by this narrow checker is not valid ELF admission; never linked/executed and all previous rejection gates unchanged.",
  "actual_target_object_execution":0,"actual_original_linux_replacements":0,"actual_compiler_replacements":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
