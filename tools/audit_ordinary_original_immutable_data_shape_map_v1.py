#!/usr/bin/env python3
"""Read only existing original C object metadata and prior neutral producer receipts."""
import argparse,hashlib,json,math,struct
from pathlib import Path

def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):
 b=p.read_bytes();return {"sha256":sha(b),"bytes":len(b),"git_blob":hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def read(p,expected):
 assert ident(p)["sha256"]==expected
 return json.loads(p.read_text())
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def metadata(path,expected_sha,word,original_symbols):
 b=path.read_bytes();assert sha(b)==expected_sha;assert b[:4]==b"\x7fELF" and b[4]==(1 if word==32 else 2) and b[5]==1
 h=struct.unpack_from("<HHIIIIIHHHHHH" if word==32 else "<HHIQQQIHHHHHH",b,16)
 assert h[0]==1 and h[1]==(3 if word==32 else 62)
 shoff,shentsize,shn,ss=h[5],h[10],h[11],h[12]
 fmt="<IIIIIIIIII" if word==32 else "<IIQQQQIIQQ"
 secs=[struct.unpack_from(fmt,b,shoff+i*shentsize) for i in range(shn)]
 def payload(s):return b[s[4]:s[4]+s[5]]
 names=[cstr(payload(secs[ss]),s[0]) for s in secs]
 idx=names.index(".rodata");ro=secs[idx];assert ro[1]==1 and ro[2]==2
 sy=next(s for s in secs if s[1]==2);strings=payload(secs[sy[6]]);rows=[]
 for off in range(0,sy[5],sy[9]):
  if word==32:name,val,n,info,other,ndx=struct.unpack_from("<IIIBBH",payload(sy),off)
  else:name,info,other,ndx,val,n=struct.unpack_from("<IBBHQQ",payload(sy),off)
  name=cstr(strings,name)
  if name not in original_symbols:continue
  assert info==0x11 and other==0 and ndx==idx
  # Compare prior retained metadata only; no original data-byte re-emission or value-corpus replay.
  orig=original_symbols[name]
  assert val==orig["address"] and n==orig["size"] and orig["binding"]=="GLOBAL" and orig["type"]=="OBJECT"
  rows.append({"name":name,"symbol_offset":val,"size":n,"binding":"GLOBAL","type":"OBJECT",
    "visibility":"DEFAULT","section_index":ndx,"observed_min_alignment_from_section_and_offset":math.gcd(ro[8],val)})
 assert len(rows)==len(original_symbols)
 rows.sort(key=lambda x:x["symbol_offset"])
 cursor=0;gaps=[]
 for r in rows:
  assert r["symbol_offset"]>=cursor
  if r["symbol_offset"]>cursor:gaps.append({"start":cursor,"size":r["symbol_offset"]-cursor})
  cursor=r["symbol_offset"]+r["size"]
 if cursor<ro[5]:gaps.append({"start":cursor,"size":ro[5]-cursor})
 return {"actual_object_identity":ident(path),"elf_class":word,"machine":h[1],"elf_header_bytes":h[7],
   "section_header_bytes":h[10],"symbol_entry_bytes":sy[9],"section":{"name":".rodata","type":"PROGBITS",
   "flags":ro[2],"section_file_offset":ro[4],"section_size":ro[5],"section_alignment":ro[8]},
   "symbols":rows,"observed_non_symbol_padding_spans":gaps,"observed_non_symbol_padding_total":sum(x["size"] for x in gaps)}

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--retained-block-artifacts",type=Path,required=True);ap.add_argument("--retained-x64-neutral-receipts",type=Path,required=True);ap.add_argument("--a64-receipt",type=Path,required=True);a=ap.parse_args()
 base=a.retained_block_artifacts;rx=a.retained_x64_neutral_receipts
 paths={}
 def load(name,p,expected):
  paths[name]=ident(p);return read(p,expected)
 clz=load("original_clz",base/"clztababi_publish/validation/native-linux-libgcc-clz-table-data-abi-gap-v1-20261224/receipt.json","3df13fd5dacd0c499522cfeadc02bc4f5b1a870c3f965f17979ab984e108e775")
 four=load("original_four",base/"tableabigaps_publish/validation/native-linux-ordinary-immutable-table-data-abi-gaps-v1-20261224/receipt.json","97924559d330bb68fe9e24f4ac87c442bd662793e9f50759b7974390f7c03e9c")
 weak=load("original_weak_functions",base/"libgccabi_publish/validation/native-linux-libgcc-original-symbol-abi-gaps-v1-20261224/receipt.json","a70f945bfce6073000c70d06b79f19869a13c2a25cf54785df7e8ff91ea86fd9")
 i386=load("neutral_i386",base/"elf32data_publish/validation/hia-neutral-rodata-elf32-object-v1-20261224/receipt.json","cca93b1677178336e5706c2d41499387659e41aec77777dcea50fdf3c28094fa")
 forclz=clz["terminal_summary"];forfour=four["terminal_summary"]
 # Published terminal summaries bind exact raw receipts; not rerun.
 if isinstance(forclz,str):forclz=json.loads(forclz)
 if isinstance(forfour,str):forfour=json.loads(forfour)
 if "original_data_profiles" not in forclz:raise RuntimeError("unexpected prior clz receipt structure")
 fixed=load("neutral_x64_fixed",rx/"hia-neutral-rodata-object-v1-20261224/receipt.json","1e93c9352c72be73cd260e4e96bbb96b95f0c85909788025374ef72a0dd96c2d")
 bounded=load("neutral_x64_bounded",rx/"hia-neutral-rodata-bounded-v1-20261224/receipt.json","d3e6392672515538de61a867233f9cbea9fabbe496086b5b3fe2b4cfbeea596f")
 bind=load("neutral_x64_binding",rx/"hia-neutral-rodata-binding-v1-20261224/receipt.json","9f38c8f0dc3f8bd8fd9c4937a4c3e24d22a43edeee62c27fa11670f9544a34df")
 a64=load("neutral_a64",a.a64_receipt,"191ac57ddcaed7cdf26f2ae4a7bd855ac862845f5d8e8d7eab72cd81d6ef9bc7")
 test=rx.parent/"tests/hia_neutral_rodata_bounded_v1.py";paths["neutral_x64_bounded_shape_test"]=ident(test);assert paths["neutral_x64_bounded_shape_test"]["sha256"]=="8a791a9f92ebce18fb55b1a600ae227edb17245b4c98fea3a1ee663d6101c375"
 assert all(x in test.read_text() for x in ("<IBBHQQ","(1,0x11,0,1,0,n)","(1,1,2,0,64,n,0,0,16,0)"))
 a64_objects=[obj for dr in a64["actual_two_cold_results"]["drivers"].values() for obj in dr["captured_data_objects"]]
 assert len(a64_objects)==8 and all(x["machine"]==183 and x["alignment"]==16 and x["binding"]=="GLOBAL" and x["symbol"]=="__ordinary_rodata" and x["symbol_type"]=="OBJECT" and x["rodata_flags"]==2 for x in a64_objects)
 assert a64["actual_external_A64_C_runs"]==16 and a64["actual_external_A64_C_values_compared"]==4096
 orig=[]
 for cl in forclz["original_data_profiles"]:
  w=cl["width"];orig.append(metadata(base/f"clztababi_work/final/original-{w}.o",cl["object"]["sha256"],w,{"__clz_tab":cl["symbol"]}))
 for fr in forfour["original_object_profiles"]:
  w=fr["width"];orig.append(metadata(base/f"tableabigaps_work/final2/original-{w}.o",fr["object"]["sha256"],w,{x["name"]:x["original_symbol"] for x in fr["symbols"]}))
 assert len(orig)==4 and sum(len(x["symbols"]) for x in orig)==10
 for o in orig:assert o["section"]["section_alignment"]==32
 assert all(x["actual_hia_output_metadata"]["data_symbol"]["align"]==16 for x in fixed["actual_hia_data_object_profiles"])
 assert all(x["actual_hia_emitted_elf32"]["section_alignment"]==16 for x in i386["profiles"])
 linked_lengths=sorted(set(x["length"] for x in bounded["external_link_observations"]))
 assert linked_lengths==[1,2,7,8,15,16,31,63,64,127,128,255,256]
 length17=[x for x in bounded["all_length_pattern_rows"] if x["length"]==17];assert len(length17)==4
 rows=[]
 for o in orig:
  w=o["elf_class"]
  for s in o["symbols"]:
   supported=s["size"]==256 or w==64 and 0<=s["size"]<=256
   # Exact original input/content not supplied to neutral emitter.
   rows.append({"elf_class":w,"machine":o["machine"],"original_name":s["name"],"original_size":s["size"],
      "original_section_alignment":o["section"]["section_alignment"],
      "original_section_size":o["section"]["section_size"],"original_symbol_offset":s["symbol_offset"],
      "original_offset_alignment_observed":s["observed_min_alignment_from_section_and_offset"],
      "original_binding":"GLOBAL","neutral_binding_mode":"GLOBAL",
      "neutral_type":"OBJECT","neutral_name":"__ordinary_rodata","neutral_section_alignment":16,
      "neutral_symbol_offset":0,"neutral_single_symbol_only":True,"neutral_length_shape_supported":supported,
      "same_length_neutral_link_consumer_observed":s["size"]==256 or w==64 and s["size"] in linked_lengths,
      "exact_original_name_supported":False,"original_payload_emitted":False,
      "exact_original_multi_symbol_layout_supported":False,
      "status":"HOLD_ORIGINAL_DATA_ABI_REPLACEMENT"})
 weak_names=[x["original_symbol"] for x in weak["rows"] if x["original_lp64"]["symbol"]["binding"]=="WEAK"]
 assert len(weak_names)==4 and weak["actual_original_abi_replacements"]==0
 remote_anchors={
   "original_clz":["ac147f76c1a137e259bd75c274a093831da34346","validation/native-linux-libgcc-clz-table-data-abi-gap-v1-20261224/receipt.json","f460ef3e236cf4e0f9f4bdf387a0b5b6466cb2ce"],
   "original_four":["9816fae54c51f8fe889fbff7935e07603abd67fc","validation/native-linux-ordinary-immutable-table-data-abi-gaps-v1-20261224/receipt.json","08638b4dfa85bb5754051d57aeb557cf3dd2401c"],
   "original_weak_functions":["aacde0fdba5c90253fa1a2763591e9149ee51367","validation/native-linux-libgcc-original-symbol-abi-gaps-v1-20261224/receipt.json","fac0a92f1de2f19e72b11cf8f6f4fc5e4430b3a7"],
   "neutral_i386":["a67a289e51529127b4a032dc3190b9920a54cae9","validation/hia-neutral-rodata-elf32-object-v1-20261224/receipt.json","43bcc62e01f20c0c9ab143bd54760d3020fb651b"],
   "neutral_x64_fixed":["31e8dbda14482d8e4eb34494332fbc8e1e165bf7","validation/hia-neutral-rodata-object-v1-20261224/receipt.json","5339b5e717a0f1fed2453dbb2d116bc384cb5af3"],
   "neutral_x64_bounded":["c18dc117116d26107863db158cfffdda5fb1afe2","validation/hia-neutral-rodata-bounded-v1-20261224/receipt.json","bce8a5e885f30e4b5467b3a073da9c5672bc96ca"],
   "neutral_x64_bounded_shape_test":["c18dc117116d26107863db158cfffdda5fb1afe2","tests/hia_neutral_rodata_bounded_v1.py","cbdec86f7dbc6ac702492e7be36013cf56a887c9"],
   "neutral_x64_binding":["4c35fb07ff18c8f5a0ef0665e2606a2995c571bd","validation/hia-neutral-rodata-binding-v1-20261224/receipt.json","cdb894fb12fa39571280830bf1475dc6224f17c1"],
   "neutral_a64":["36c58b131715c6e22f915c5da66653cdc870adb0","compatibility/hepta-aarch64-neutral-rodata-emitter-v1-local-receipt.json","6de9409cfeedf9dd9445d52d722eb55462b5b98f"]}
 assert set(remote_anchors)==set(paths)
 for key,(commit,path,blob) in remote_anchors.items():
  assert paths[key]["git_blob"]==blob
  paths[key].update(remote_commit=commit,remote_path=path,remote_blob=blob)
 report={"schema":"ordinary-original-immutable-data-neutral-shape-map-v1","status":"HOLD_ORIGINAL_DATA_AND_WEAK_FUNCTION_ABI_REPLACEMENT",
   "scope":"Only metadata shapes from four retained exact original C object files and pinned neutral producer/weak-function receipts. No new original source expansion, data emission, execution, or toolchain/kernel adoption.",
   "receipt_identities":paths,"actual_original_metadata_objects":orig,
   "neutral_producer_capability":{"elf32":{"machine":3,"host_emitter":"ELF64 x86-64","only_size":256,"section_alignment":16,"only_binding":"GLOBAL","elf_header_bytes":52,"section_header_bytes":40,"symbol_entry_bytes":16},
   "elf64":{"machine":62,"host_emitter":"ELF64 x86-64","fixed_size":256,"bounded_lengths":[0,256],"section_alignment":16,
   "bounded_length17_structural_patterns":len(length17),"bounded_exact_external_link_lengths":linked_lengths,
   "fixed_binding_prototype":["GLOBAL","WEAK"],"binding_shape_scope":"256-byte data-only; not a weak function producer",
   "elf_header_bytes":64,"section_header_bytes":64,"symbol_entry_bytes":24},
   "aarch64":{"machine":183,"elf_class":64,"hosted_direct_target_execution":"AArch64 QEMU user-mode, not physical hardware","only_size":256,"section_alignment":16,"only_binding":"GLOBAL","captured_data_object_metadata_rows":len(a64_objects),"actual_hia_emits":a64["actual_HIA_emitter_calls"],"actual_external_target_C_runs":a64["actual_external_A64_C_runs"],"actual_external_target_C_values":a64["actual_external_A64_C_values_compared"],"original_aarch64_data_shapes_reviewed":0,"original_aarch64_symbol_replacements":0}},
   "original_per_profile_rows":rows,"original_unique_data_symbols":5,"rows":len(rows),"size_shape_supported_count":sum(x["neutral_length_shape_supported"] for x in rows),
   "matching_length_neutral_external_consumer_count":sum(x["same_length_neutral_link_consumer_observed"] for x in rows),
   "exact_original_name_replacements":0,"actual_original_payload_emissions":0,"actual_original_data_replacements":0,
   "unresolved_original_weak_function_names":weak_names,"actual_weak_function_replacements":0,"actual_compiler_replacements":0,"actual_linux_replacements":0,
   "interpretation":"Section addralign and symbol offset alignment are observed original C fixture metadata, not a universal required source ABI. Neutral one-symbol layout and 16-byte alignment do not reproduce observed 32-byte section alignment, original symbol names or combined section layout. File offsets/padding describe observed object layout, not proof that all such padding or offsets are requirements of external consumers. X64 length17 structurally emitted but not selected for direct external C linkage in prior bounded run. I386 fixed size lacks length17. Separately qualified AArch64 neutral fixed producer recorded; no original AArch64 C object metadata reviewed, therefore no original AArch64 shape comparison or coverage inference."}
 print(json.dumps(report,indent=2,sort_keys=True))
if __name__=="__main__":main()
