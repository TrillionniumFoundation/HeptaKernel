#!/usr/bin/env python3
"""Read-only analysis of the exact already-qualified anonymous scalar objects.

The SSA model counts abstract named values, not backend slot assignments. Each
block has explicitly checked local uses and typed edge arguments. Branch
operands are conservatively unioned before a branch. Abstract coloring ignores
parallel-copy schedule, scratch, call ABI, spills and lowering; it is never a
machine-frame prescription. Existing strict decoder is used unchanged on exact
ordinary DSOs. No compilation, execution or mutation of any provider.
"""
import argparse,hashlib,importlib.util,itertools,json,re,subprocess
from pathlib import Path
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
PIN={
"le":{"head":"a615a4a4cac1d72f67e6182e975e29778adc0da4","receipt":"validation/native-linux-crc32-le-byte-basis-v2-20261224/receipt-cold1.json","receipt_blob":"7268c69e3a8b34124ec195339cfcc7dc160d7424","receipt_sha":"2edd0030a786ca4ea3c7e9c64a05a01df0e6873106b2778addb4d39c7fdbd84a","old":["src/linux_blk_crc32_le_byte_scalar_v1.hepta","b0f344c3d8df6a55280b976fb74d62fef462f762","8f7a3610827c5d93cb7dc2c8716be076479070448a96e0ecbfb6990369cfc20e","1b2c4f5ee1371b287f2c2ffad10d6e5bbf6ceda15106d31ac0f9b711d5680e53"],"new":["src/linux_crc32_le_byte_basis_v2.hepta","a0025b9ab0f423b4a60fc5bb975474d6d7448883","1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8","65552f5b112d00d92aea052159b9bc88b807ebabddb25c57548ca1851cce17f8"]},
"bec":{"head":"4fa330095219f36b28105475baf59ebf6c9cdbb9","receipt":"validation/native-linux-crc32-be-c-byte-basis-v2-20261224/receipt-cold1.json","receipt_blob":"fe449e7fe36c2357946afee5c0adc791206ea08d","receipt_sha":"6df33bb507c9ce06218a6442ec17dd4169ed5d0733376a7bde8d9770e307ed24","old":["src/linux_crc32_be_c_byte_values_v1.hepta","186471a1e6a7a863a354871e8baa240952ee92b9","b547a847a704a09c8fdb4675447080e72e2f4dba8eb228b29ac66db2dad15a49","886ed74a92d549299003f3dbff20ec8b414097150485d741ec4575bc6a9b42cc"],"new":["src/linux_crc32_be_c_byte_basis_v2.hepta","83bbec6f42662f950b243c37be6d63c25abeb62c","bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f","64a455a9d59a0f919bf1067a34c5fadbd37536b670132146958bba79a0aa0d46"]},
"clz":{"head":"f7e78d64cb513999735e6adf4625f73d9d4a6787","receipt":"validation/native-linux-libgcc-clz-tab-direct-v2-20261224/receipt-cold1.json","receipt_blob":"7aa0108234fe8b4fead759d6e093424ed7fa6d02","receipt_sha":"a272d3ce7669d5d87109be80f99e3609e77b604c60120c4f4615e17cbd1c5f85","old":["src/linux_libgcc_clz_ctz_values_v1.hepta","7277a408318a43925c7bf59ecd720daf1458f2e1","2d1f10b3d970d2a0e01268f461b1ca8eca41dda14bceed37066c26b21cb336b7","91be3b3908ee8fe4106dec4ad9e5d32b0939fe8bf01fa4325490c9c6b054bb95"],"new":["src/linux_libgcc_clz_tab_direct_v2.hepta","3eb57fa2ef0195255b5ba809fe42eefe1a9034b9","b5cba52187fc4aa607ffb80e560c47de0b5953c4e5e684152a7d4378a1807309","47372769c6bbb1948d2ac0a147e23d847c4b9aebd293297d9b22d9f25458dc84"],
"shared":["src/linux_bit_scan_v1.hepta","f64c03a973f19778d7dfe33166de4872fdf054fc","e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844","940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a"],"shared_head":"9f21a045f7edf197d29d37674004d01aa7546d84"}}
ID=r"[A-Za-z_][A-Za-z0-9_]*";TYPE=r"(?:u8|u16|u32|u64|i8|i16|i32|i64|bool|usize)"
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def run(*a):return subprocess.check_output(list(map(str,a))).decode()
def args(t):
 if not t:return []
 a=t.split(",");assert all(re.fullmatch(ID,x.strip()) for x in a),t;return [x.strip() for x in a]
def typed(t):
 if not t:return []
 a=[re.fullmatch(f"({ID}):({TYPE})",x.strip()) for x in t.split(",")];assert all(a),t;return [x.groups() for x in a]
def target(t):
 m=re.fullmatch(f"({ID})\\(([^()]*)\\)",t);assert m,t;return (m[1],args(m[2]))
def instruction(line):
 # Each line is a single supported scalar expression or terminator.
 m=re.fullmatch(f"({ID}):({TYPE}) = ([a-z][a-z0-9_.]*)\\(([^()]*)\\)(?: ({{.*}}))?",line)
 if m:
  op=m[3];assert op in {"const","int.cast","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shr.checked","int.shl.checked","bit.and","bit.or","bit.xor","compare.eq","compare.ne","compare.gt","compare.ge","compare.lt","compare.le","bool.and","bool.or","select","call"},op
  attrs=json.loads(m[5]) if m[5] else {}
  return {"def":(m[1],m[2]),"uses":args(m[4]),"op":op,"call":attrs.get("function"),"edges":[]}
 m=re.fullmatch(f"ret\\(([^()]*)\\)",line)
 if m:return {"def":None,"uses":args(m[1]),"op":"ret","edges":[]}
 m=re.fullmatch(f"jump (.*)",line)
 if m:
  ed=target(m[1]);return {"def":None,"uses":ed[1],"op":"jump","edges":[ed]}
 m=re.fullmatch(f"branch ({ID}) ({ID}\\([^()]*\\)) ({ID}\\([^()]*\\))",line)
 if m:
  ed=[target(m[2]),target(m[3])];return {"def":None,"uses":[m[1]]+ed[0][1]+ed[1][1],"op":"branch","edges":ed}
 raise AssertionError(("unsupported expression",line))
def parse(raw):
 lines=[x.strip() for x in raw.decode().splitlines() if x.strip()]
 assert lines[0]=="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
 assert lines[1].startswith("exports(");exports=args(lines[1][8:-1]);fn={};imports=[];f=b=None
 for line in lines[2:]:
  if line.startswith("import "):
   assert f is None;m=re.fullmatch(f"import ({ID})\\(([^()]*)\\) -> \\(({TYPE})\\) effects\\(trap\\)",line);assert m,line;imports.append(m[1]);continue
  m=re.fullmatch(f"fn ({ID})\\(([^()]*)\\) -> \\(({TYPE})\\) effects\\(trap\\) entry\\(({ID})\\)",line)
  if m:
   assert f is None and m[1] not in fn;f=fn[m[1]]={"params":typed(m[2]),"ret":m[3],"entry":m[4],"blocks":{}};continue
  m=re.fullmatch(f"block ({ID})\\(([^()]*)\\)",line)
  if m:
   assert f is not None and m[1] not in f["blocks"];b=f["blocks"][m[1]]={"params":typed(m[2]),"ins":[]};continue
  if line=="end":
   assert f is not None and b is not None;f=b=None;continue
  assert b is not None;b["ins"].append(instruction(line))
 assert f is None and set(exports)==set(fn)
 return fn,imports
def liveness(f):
 blocks=f["blocks"];assert blocks[f["entry"]]["params"]==f["params"]
 alltypes={};graphs={};call_counts={};blocksets=[];peak=0;defn=0;edge_count=0
 for name,b in blocks.items():
  types=dict(b["params"]);assert len(types)==len(b["params"]);assert not (types.keys()&alltypes.keys())
  assert b["ins"] and b["ins"][-1]["op"] in ("ret","jump","branch")
  for i,ins in enumerate(b["ins"]):
   assert set(ins["uses"])<=types.keys(),("nonlocal or forward reference",name,ins)
   if ins["def"]:
    var,typ=ins["def"];assert var not in types and var not in alltypes;types[var]=typ
   if ins["op"]=="call":
    assert ins["call"];call_counts[ins["call"]]=call_counts.get(ins["call"],0)+1
   elif ins["op"] in ("ret","branch","jump"):
    assert i==len(b["ins"])-1
   for dest,vs in ins["edges"]:
    assert dest in blocks and len(vs)==len(blocks[dest]["params"])
    assert [types[v] for v in vs]==[t for _,t in blocks[dest]["params"]];edge_count+=1
  alltypes.update(types);defn+=len(types)
  # Local liveness to block boundary; outgoing explicit edge args already used
  # by terminator. Branch arguments from both successors are unioned.
  live=set();samples=[set(v for v,_ in b["params"])]
  for ins in reversed(b["ins"]):
   samples.append(live.copy())
   if ins["def"]:live.discard(ins["def"][0])
   live.update(ins["uses"]);samples.append(live.copy())
  assert live<=set(v for v,_ in b["params"])
  maxlocal=max(map(len,samples));peak=max(peak,maxlocal);blocksets.extend(samples)
  graphs[name]={"block_named_values":len(types),"instructions":len(b["ins"]),"max_simultaneously_live":maxlocal,"live_in":sorted(live)}
 # Conservative abstract interference whenever named values overlap in a
 # sampled before/after point or entry arguments. No lowering/parallel copy claim.
 G={v:set() for v in alltypes}
 for s in blocksets:
  for u,v in itertools.combinations(sorted(s),2):G[u].add(v);G[v].add(u)
 colors={}
 for x in sorted(G,key=lambda v:(-len(G[v]),v)):
  unavailable={colors[y] for y in G[x] if y in colors};c=0
  while c in unavailable:c+=1
  colors[x]=c
 assert all(len({colors[v] for v in s})==len(s) for s in blocksets)
 ncolors=max(colors.values(),default=-1)+1
 return {"source_named_values":defn,"local_blocks":len(blocks),"edge_count":edge_count,"syntactic_calls":call_counts,"conservative_live_peak":peak,"abstract_interference_edges":sum(map(len,G.values()))//2,"abstract_greedy_colors":ncolors,"abstract_8byte_color_proxy":8*ncolors,"abstract_8byte_all_names_proxy":8*defn,"abstract_reusable_colors_vs_all_names":defn-ncolors,"color_assignment":colors,"blocks":graphs}
def check_source(root,p):
 rel,b,h,o=p;raw=(root/rel).read_bytes();assert sha(raw)==h and blob(raw)==b
 f,imports=parse(raw);return {k:liveness(v) for k,v in f.items()},imports
def frames(so,strict):
 # Only exact already-qualified ordinary DSO inspected by strict decoder.
 ins=[]
 for row in run("objdump","-d","-w","-z",so).splitlines():
  m=re.match(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$",row)
  if m:ins.append((int(m[1],16),m[3],(m[4] or "").strip()))
 starts=[i for i,x in enumerate(ins) if x[1:]==("push","%rbp")];assert len(starts)==strict["frames"];byaddr={ins[i][0]:n for n,i in enumerate(starts)}
 fs=[];graph=[]
 for n,i in enumerate(starts):
  end=starts[n+1] if n+1<len(starts) else len(ins);assert ins[i+1][1:]==("mov","%rsp,%rbp");k=i+2;chunks=[]
  while k<end:
   _,m,o=ins[k]
   if m=="sub" and re.fullmatch(r"\$0x[0-9a-f]+,%rsp",o):chunks.append(int(o.split(",")[0][1:],16))
   elif (m,o)==("mov","(%rsp),%rax"):pass
   else:break
   k+=1
  body=ins[k:end];calls=[byaddr[int(o.split()[0],16)] for _,m,o in body if m=="call"]
  off=[int(x,16) if x else 0 for _,m,o in body for x in re.findall(r"(-?0x[0-9a-f]+)?\(%rbp\)",o)]
  rec={"ordinal":n,"frame_bytes":sum(chunks),"allocation_chunks":chunks,"calls":calls,"return_sites":sum(m=="ret" for _,m,o in body)}
  graph.append(rec);fs.append({**rec,"negative_rbp_distinct_operands":len(set(off)),"negative_rbp_operand_occurrences":len(off),"maximum_negative_rbp_displacement":max([-x for x in off],default=0)})
 assert sha(json.dumps(graph,sort_keys=True).encode())==strict["frame_graph_sha256"]
 names={l.split()[2]:byaddr[int(l.split()[0],16)] for l in run("nm","-n",so).splitlines() if len(l.split())==3 and l.split()[1]=="T"}
 assert set(names)==set(strict["entries"])
 # Wrapper has exactly one direct call to the callee body; actual graph separately pinned.
 body={}
 for name,j in names.items():
  f=fs[j];assert len(f["calls"])==1;body[name]=f["calls"][0]
 out={}
 for name,w in names.items():
  q=strict["entries"][name];path=q["max_byte_path_frames"];assert path[0]==w and path[1]==body[name]
  assert sum(16+fs[i]["frame_bytes"] for i in path)==q["native_SP_excursion_bound"]
  out[name]={"actual_wrapper_frame":fs[w],"actual_body_frame":fs[body[name]],"actual_max_call_path":path,"conservative_native_SP_excursion":q["native_SP_excursion_bound"],"strict_engineering_formula_bytes":q["old_engineering_formula_bytes"]}
 return out,fs
def main():
 p=argparse.ArgumentParser()
 for k in ("workspace","tmp-root","decoder"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();assert sha(a.decoder.read_bytes())==DEC
 spec=importlib.util.spec_from_file_location("strict",a.decoder);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec)
 w=a.workspace;B=w/"hk_block_values_20261224";T=a.tmp_root
 setup={"le":("efi_crc","crc32basis_publish","hk_crc32_basis_probe"),"bec":("crc32extra","crc32becbasis_publish","hk_crc32_bec_basis_probe"),"clz":("clzctz_publish","clzbytebasis_publish","hk_clzbyte_basis_probe")}
 results={};source_models={};pairs=[]
 for group,(old,new,stage) in setup.items():
  p=PIN[group];raw=(B/new/p["receipt"]).read_bytes();assert sha(raw)==p["receipt_sha"] and blob(raw)==p["receipt_blob"];rec=json.loads(raw);r={}
  shared={}
  if group=="clz":
   shared,imp=check_source(w/"hk_bit_scan_20261224/repo",p["shared"]);assert not imp
   sharedobj=T/stage/"cold1/provider0.o";assert sha(sharedobj.read_bytes())==p["shared"][3];source_models["canonical_bit_scan_provider"]=shared
  for ver,root in (("old",old),("new",new)):
   f,imports=check_source(B/root,p[ver]);source_models[group+"_"+ver]=f;allfn={**f,**shared};assert len(allfn)==len(f)+len(shared)
   assert set(imports)<=set(shared)
   d=T/stage/"cold1"
   if group=="clz":
    obj=d/("caller0.o" if ver=="old" else "direct0.o");so=d/("forward.so" if ver=="old" else "direct-forward.so");original=rec["old_forward" if ver=="old" else "new_forward"]["sha256"]
    historical=next(x["static"] for x in rec["actual_stack_guards"] if x["order"]==("old-forward" if ver=="old" else "direct-forward"))
   else:
    tag="old" if ver=="old" else "basis";obj=d/(tag+"0.o");so=d/(tag+"0.so");original=rec["providers"][tag][0]["sha256"];historical=rec["actual_stack_reports"][tag]
   assert sha(obj.read_bytes())==p[ver][3] and sha(so.read_bytes())==original
   dec.NAMES=set(allfn);strict=dec.analyze(so,len(allfn));assert strict==historical
   mach,fs=frames(so,strict);r[ver]={"source_pin":p[ver],"object_sha256":sha(obj.read_bytes()),"dso_sha256":original,"strict_report_exact_prior":True,"strict_frame_graph_sha256":strict["frame_graph_sha256"],"actual_frames":fs,"machine_by_export":mach}
   for name,x in allfn.items():
    xmach=mach[name]
    pairs.append({"group":group,"variant":ver,"function":name,"shared_source":name in shared,"named_values":x["source_named_values"],"conservative_live_peak":x["conservative_live_peak"],"abstract_greedy_colors":x["abstract_greedy_colors"],"abstract_reusable_colors_vs_all_names":x["abstract_reusable_colors_vs_all_names"],"abstract_8byte_color_proxy":x["abstract_8byte_color_proxy"],"actual_body_frame_bytes":xmach["actual_body_frame"]["frame_bytes"],"actual_body_distinct_rbp_operands":xmach["actual_body_frame"]["negative_rbp_distinct_operands"],"actual_wrapper_frame_bytes":xmach["actual_wrapper_frame"]["frame_bytes"],"actual_conservative_native_SP_excursion":xmach["conservative_native_SP_excursion"],"actual_engineering_formula":xmach["strict_engineering_formula_bytes"]})
  results[group]=r
 # Descriptive relationship only for these fixed source/object pairs. Exclude
 # repeated observation of the same exact canonical provider in both CLZ links.
 unique={}
 for x in pairs:
  key=("canonical_provider",x["function"]) if x["shared_source"] else (x["group"],x["variant"],x["function"])
  residual=x["actual_body_frame_bytes"]-16*x["named_values"]
  x["observed_frame_minus_16_times_named_values"]=residual
  if key in unique:assert unique[key]==residual
  unique[key]=residual
 assert len(pairs)==26 and len(unique)==21 and set(unique.values())=={592}
 observation={"paired_entry_rows":len(pairs),"source_version_body_instances_excluding_repeated_canonical_provider":len(unique),"source_version_body_instances_not_independent_samples":True,"actual_frame_residuals":sorted(set(unique.values())),"exact_observed_sample_relation":"actual body frame bytes = 592 + 16 * named SSA values (including explicit block parameters)","relation_scope":"Describes only these exact fixed compiled bodies, including unchanged functions replicated across variants. No compiler implementation rule, source-to-slot assignment or reduced-frame prediction is proved.","maximum_abstract_named_minus_colors":max(x["abstract_reusable_colors_vs_all_names"] for x in pairs),"new_candidate_machine_code_generated":False}
 # Check abstract coexistence of values through source-level negative example;
 # a deliberately unmodeled cross-block implicit use must fail, not be guessed.
 example=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(probe)
fn probe(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  jump next(x)
block next(y:u64)
  ret(x)
end
'''
 try:liveness(parse(example)[0]["probe"])
 except AssertionError:pass
 else:raise AssertionError("non-local implicit use admitted")
 jsonreport={"schema":"ordinary-scalar-ssa-liveness-v1","status":"PASS_ABSTRACT_LIVENESS_AND_EXACT_EXISTING_MACHINE_FRAME_AUDIT_ONLY","scope":"Fixed six already-qualified ordinary linked ELF objects/DSOs and canonical numeric provider. Read-only source liveness and strict prior frame replay, no compiler/ELF change, no actual kernel/system/data/weak symbol replacement.","decoder_sha256":DEC,"pins":PIN,"source_models":source_models,"machine_groups":results,"paired_entry_rows":pairs,"observed_frame_relationship":observation,"abstract_source_negative_cross_block_use_refused":True,"model_limits":["Only scalar SSA block-local references and explicit typed block args accepted; branch union conservative.","Named SSA values per sampled before/after point and block-entry form interference graph; deterministic abstract greedy coloring separately checked no simultaneous collision.","8-byte proxies solely assume one uniform abstract storage unit per value; not actual slot or register estimate.","Parallel-copy schedule, temporaries, alignment, spills, cast lowering, calling convention, register allocation and machine mapping not modeled; no guarantee abstract coloring executable.","Machine frame bytes from actual strict checked prologues and exact direct call graph, negative RBP displacement counts not unique SSA identities; no source-to-slot correspondence proved.","Existing conservative 16KiB formula untouched; no compiler optimization, physical kernel/IRQ stack or actual runtime data proof."],"actual_linux_replacements":0,"actual_compiler_changes":0}
 print(json.dumps(jsonreport,indent=2,sort_keys=True))
if __name__=="__main__":main()
