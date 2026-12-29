#!/usr/bin/env python3
"""Static strict source-domain crosswalk, confined to approved anonymous scalar bodies.

No descriptor, code emitter, compiler invocation or machine execution. This is
a shape/semantics inventory only, not integration with another Hepta backend.
"""
import argparse,hashlib,json,re
from pathlib import Path
HK="27ff6679f9d406f68608ec815edecd8fa2b64aac"
HEPTA="02f75a9c7328aade4ba78a2a15871879d727b5ba"
DAG_DIR="experiments/hia_x64_native_pure_dag_liveness_20261224"
# Only these already-qualified ordinary modules, no generic repository discovery.
PINS=[
("libgccmul","linux_libgcc_muldi3_values_v1.hepta","fe30531e43c9d7ab3966fba07ed357af8640e07d","5209fde42d845c73994dac9f71201d86b1271dd6333841973db3f667ba9fa668"),
("libgccshift","linux_libgcc_shift_compare_values_v1.hepta","c8ad1656c6820935b395a955951e846e900b1082","1c1efbb4d47c680a0e4aca952eb526b1cc48b4d4ed29498e071a9be1fa90f266"),
("ucmpdi2_publish","linux_libgcc_ucmpdi2_values_v1.hepta","589a4ba2598dc2e754c7658389b2054f66dc3f31","58a8603a57d63fea6ef64ab6b7ced275b3074a96149937762147918de7fd532b"),
("six_pr_union_stage/440","linux_range_values_v1.hepta","f93789b3a775743cf18edc8062fdba939a1a306e","a2db21d61e8fb0b88e262d180fc22b039fb06f164a622c24b308e0073e43d0e2"),
("clzctz_publish","linux_libgcc_clz_ctz_values_v1.hepta","7277a408318a43925c7bf59ecd720daf1458f2e1","2d1f10b3d970d2a0e01268f461b1ca8eca41dda14bceed37066c26b21cb336b7"),
("clzbytebasis_publish","linux_libgcc_clz_tab_direct_v2.hepta","3eb57fa2ef0195255b5ba809fe42eefe1a9034b9","b5cba52187fc4aa607ffb80e560c47de0b5953c4e5e684152a7d4378a1807309"),
("efi_crc","linux_blk_crc32_le_byte_scalar_v1.hepta","b0f344c3d8df6a55280b976fb74d62fef462f762","8f7a3610827c5d93cb7dc2c8716be076479070448a96e0ecbfb6990369cfc20e"),
("crc32basis_publish","linux_crc32_le_byte_basis_v2.hepta","a0025b9ab0f423b4a60fc5bb975474d6d7448883","1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8"),
("crc32extra","linux_crc32_be_c_byte_values_v1.hepta","186471a1e6a7a863a354871e8baa240952ee92b9","b547a847a704a09c8fdb4675447080e72e2f4dba8eb228b29ac66db2dad15a49"),
("crc32becbasis_publish","linux_crc32_be_c_byte_basis_v2.hepta","83bbec6f42662f950b243c37be6d63c25abeb62c","bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f")]
# Fixed canonical source SHA (separate from any target-chain object).
BIT=("linux_bit_scan_v1.hepta","f64c03a973f19778d7dfe33166de4872fdf054fc","e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844")
OPS={"int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.or","bit.xor"};ID=r"[A-Za-z_][A-Za-z0-9_]*"
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(raw):return {"bytes":len(raw),"sha256":sha(raw),"blob":hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()}
def read(root,name,blob,digest):
 raw=(root/"src"/name).read_bytes();i=ident(raw);assert i["blob"]==blob and i["sha256"]==digest;return raw
def classify(raw):
 lines=raw.decode().splitlines();exports=lines[1][8:-1].split(",");seen=[];i=2
 assert lines[0]=="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
 while i<len(lines):
  line=lines[i];i+=1
  if not line or line.startswith("import "):continue
  m=re.fullmatch(r"fn (\w+)\(([^()]*)\) -> \(([^()]*)\) effects\(([^()]*)\) entry\((\w+)\)",line);assert m,line
  name,params,rtype,effects,entry=m.groups();body=[]
  while lines[i]!="end":body.append(lines[i].strip());i+=1
  i+=1
  if name not in exports:continue
  params=[x.split(":") for x in params.split(",")] if params else []
  types=[x[1] for x in params];names=[x[0] for x in params]
  blocks=[x for x in body if x.startswith("block ")];ops=[]
  for l in body:
   mm=re.match(r"\w+:\w+ = ([a-z][a-z0-9_.]*)\(",l)
   if mm:ops.append(mm[1])
  reasons=[]
  if types!=["u64","u64"] or rtype!="u64":reasons.append("not_two_u64_to_one_u64")
  if len(blocks)!=1:reasons.append("not_one_straightline_block")
  if any(l.startswith(("branch ","jump ")) for l in body):reasons.append("control_flow")
  if "call" in ops:reasons.append("call")
  if any(o.startswith("buffer.") for o in ops) or "read" in effects or "write" in effects:reasons.append("memory_or_declared_memory_effect")
  if "const" in ops:reasons.append("literal_not_in_two_input_six_binary_operation_domain")
  if any(o not in OPS|{"const"} for o in ops):reasons.append("non_domain_operation")
  if not 1<=len(ops)<=4:reasons.append("not_one_to_four_binary_ops")
  if not reasons:
   # All expression defs and operands have literal-free u64 shape.
   expected=f"block {entry}("+",".join(f"{a}:{t}" for a,t in params)+")"
   assert body[0]==expected;known=set(names)
   for l in body[1:-1]:
    q=re.fullmatch(f"({ID}):u64 = ([a-z.]+)\\(({ID}),({ID})\\)",l);assert q and q[2] in OPS and q[1] not in known and {q[3],q[4]}<=known
    known.add(q[1])
   q=re.fullmatch(f"ret\\(({ID})\\)",body[-1]);assert q and q[1] in known
  seen.append({"name":name,"parameter_types":types,"result_type":rtype,"declared_effects":effects,"block_count":len(blocks),"definition_ops":ops,"exact_whole_leaf_source_shape_match":not reasons,"reasons":reasons})
 assert {x["name"] for x in seen}==set(exports)
 return seen
def main():
 p=argparse.ArgumentParser();p.add_argument("--workspace",required=True,type=Path);a=p.parse_args();B=a.workspace/"hk_block_values_20261224";rows=[]
 for rel,name,blob,digest in PINS:
  raw=read(B/rel,name,blob,digest);rows.append({"repository":"TrillionniumFoundation/HeptaKernel","ref":HK,"path":"src/"+name,"identity":ident(raw),"exports":classify(raw)})
 name,blob,digest=BIT;raw=read(a.workspace/"hk_bit_scan_20261224/repo",name,blob,digest)
 rows.append({"repository":"TrillionniumFoundation/HeptaKernel","ref":"9f21a045f7edf197d29d37674004d01aa7546d84","path":"src/"+name,"identity":ident(raw),"exports":classify(raw)})
 matches=[(q["path"],x["name"]) for q in rows for x in q["exports"] if x["exact_whole_leaf_source_shape_match"]]
 assert matches==[("src/linux_libgcc_muldi3_values_v1.hepta","native_linux_libgcc_muldi3_v1")]
 receipt_path="validation/native-linux-libgcc-muldi3-values-v1-20261224/receipt.json";rp=(B/"libgccmul"/receipt_path).read_bytes();ri=ident(rp);assert ri["blob"]=="3421c4478371435b9c6704cf7ce6d5277996c786" and ri["sha256"]=="e5952ed8ddc3fd050b95cd1ea0392ba36b8991763693f363bd697ff3171827ee"
 r=json.loads(rp);assert r["witnesses"][0]==r["witnesses"][1] and r["witnesses"][0]["object_sha256"]=="b305df0fe140e60c3d2ec2dc0f454c7f509c016b8fd2f057177224b8f5a08514"
 x={"schema":"ordinary-pure-dag-source-crosswalk-v1","status":"ONE_STRICT_SOURCE_DOMAIN_OVERLAP_ONLY_BACKEND_HOLD","scope":"Read-only selected anonymous scalar sources, strict whole exported body matching, no generator/descriptor, compiler/ELF or original symbol change. Not full repository inventory or actual integration.","external_reference":{"repository":"TrillionniumFoundation/Hepta","ref":HEPTA,"readme":DAG_DIR+"/README.md","readme_blob":"07bfa0d78c0b3585d2e461d93d82469068f25a60","public_summary":DAG_DIR+"/PUBLIC_SUMMARY.json","public_summary_blob":"a52d3a7295eb3cb0df5ffda75444bee034837b4e","prior_reported_graphs":372,"prior_reported_actual_abi_calls":21204,"prior_reported_invalid_descriptors":1343,"prior_reported_generated_text_before_after":[7241,5525],"prior_reported_performance_mixed":True,"external_scope":"bounded ordinary pure scalar descriptor domain, no memory/call; comparison domain requested as two u64 inputs, one u64 output, 1..4 binary add/sub/mul/and/or/xor only, no literal/control flow. Prior other backend evidence is not fixed disjoint evidence."},"selected_modules":rows,"selected_module_count":len(rows),"selected_export_source_version_count":sum(len(q["exports"]) for q in rows),"strict_matches":matches,"one_match":{"meaning":"raw 64-bit product modulo 2^64, total on two supplied raw u64 arguments; one MUL; no memory, calls or control flow. HIA source declares effects(trap) but operation itself is wrap rather than checked. Preserve old effect ABI; this is source shape/semantics only.","prior_exact_kernel_candidate_receipt":{"ref":HK,"path":receipt_path,"identity":ri,"object":r["witnesses"][0],"original_rows":r["rows"],"boundary_crossproduct_rows":r["boundary_crossproduct_rows"],"random_rows":r["random_rows"],"wide_product_rows":r["wide_product_rows"],"upper_raw_sign_operand_rows":r["upper_raw_sign_operand_rows"],"native_calls":r["native_calls"],"original_lp64_calls":r["original_lp64_calls"],"original_lp64_profiles":r["original_lp64_profiles"],"original_i386_profile_rows":[q["rows"] for q in r["i386_target_profiles"] if q["exit"]==0],"original_transcript_sha256":r["transcript_sha256"]},"value_domain":"0 <= a,b <= 2^64-1; (a*b) & (2^64-1), not signed overflowing C multiplication. Raw high-bit values explicitly tested. Original C proof limited to documented LP64 and i386 little-endian profiles. Single op is not evidence of multi-op register-liveness benefit."},"near_miss_example":"Range length uses const 1, not two-input literal-free graph. At (0,0) it returns 1; any DAG composed solely of the six zero-preserving binary operations on two zero inputs remains zero by induction. No exact unguarded whole-body match in that domain.","future_formal_backend_evidence_needed":["Qualified current formal producer with fixed source identity and reviewed strict eligible-source frontend; unsupported source forms refuse without silently weakening guards.","Preserve exact disjoint export name, u64 parameter/return typed record and declared effect contract; independent ordinary machine result semantic proof across the full raw width, unchanged source selection/default.","Re-run pinned exact prior C/independent raw bit-pattern tests and negative cases under normal typed ordinary link and strict stack/ABI gate; report matched host cost separately, compare cold artifact identity. No claim regarding original weak/strong symbol or actual compiler/OS adoption."],"actual_raw_planner_runs":0,"actual_raw_planner_generated_descriptors":0,"actual_compiler_invocations":0,"actual_target_executions":0,"actual_linux_replacements":0,"actual_compiler_changes":0}
 print(json.dumps(x,indent=2,sort_keys=True))
if __name__=="__main__":main()
