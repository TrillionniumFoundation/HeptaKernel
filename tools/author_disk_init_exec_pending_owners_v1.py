#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary first-exec pending-owners snapshot without physical access."""
from pathlib import Path
import argparse,hashlib,json,re
ROOT=Path(__file__).resolve().parents[1]
EXPORT="native_disk_init_exec_pending_owners_v1"
PROVIDER="native_disk_init_exec_terminal_tables_v1"
SOURCE="src/disk_init_exec_pending_owners_v1.hepta"
ABI="compatibility/disk-init-exec-pending-owners-v1-abi.json"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
PINS={
  "src/disk_init_current_mm_pending_v1.hepta": {
    "bytes": 13482,
    "sha256": "1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935",
    "git_blob": "ed1d1223f3d770d13807b252e5c2b56a90368354"
  },
  "src/disk_init_exec_terminal_tables_v1.hepta": {
    "bytes": 45972,
    "sha256": "cd200328ae3b9e3ba7975f6a8a1ad62aa539af7926ecac568c1669245ebc28fd",
    "git_blob": "03bf62d4354abc5f4897d9a9ae6f5cf04f7c63b7"
  },
  "compatibility/disk-init-exec-terminal-tables-v1-abi.json": {
    "bytes": 11519,
    "sha256": "2914ab1a2847223acdbe5c4c48f0de1669cc90cec807ac2c6258c6891c81fd71",
    "git_blob": "0372f3031d49b5c52b274e47bacd903e2f6156f2"
  }
}
MAIN=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_exec_pending_owners_v1)
import native_disk_init_exec_terminal_tables_v1(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_disk_init_exec_pending_owners_v1(current:u64,context:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(current:u64,context:readbuf,work:mutbuf)
  po_context_len:usize = buffer.len(context)
  po_work_len:usize = buffer.len(work)
  po_context_size:usize = const() {"value":122880}
  po_work_size:usize = const() {"value":588400}
  po_context_ok:bool = compare.eq(po_context_len,po_context_size)
  po_work_ok:bool = compare.eq(po_work_len,po_work_size)
  po_extents:bool = bool.and(po_context_ok,po_work_ok)
  branch po_extents classify(current,context,work) invalid()
block classify(class_status:u64,class_context:readbuf,class_work:mutbuf)
  po_output_at:usize = const() {"value":522800}
  po_output_size:usize = const() {"value":65600}
  po_empty:u8 = const() {"value":0}
  _ = buffer.fill_range(class_work,po_output_at,po_output_size,po_empty)
  po_zero:u64 = const() {"value":0}
  po_current_ok:bool = compare.eq(class_status,po_zero)
  branch po_current_ok prepare(class_status,class_context,class_work) forward(class_status)
block prepare(prepare_status:u64,prepare_context:readbuf,prepare_work:mutbuf)
  po_prefix_at:usize = const() {"value":0}
  po_prefix_size:usize = const() {"value":522800}
  po_prefix:mutbuf = borrow.mut_range(prepare_work,po_prefix_at,po_prefix_size)
  po_prepared:u64 = call(prepare_status,prepare_context,po_prefix) {"function":"native_disk_init_exec_terminal_tables_v1"}
  _ = loan.end(po_prefix)
  po_prepared_zero:u64 = const() {"value":0}
  po_prepare_ok:bool = compare.eq(po_prepared,po_prepared_zero)
  branch po_prepare_ok snapshot(prepare_context,prepare_work) forward(po_prepared)
block snapshot(snapshot_context:readbuf,snapshot_work:mutbuf)
  po_context_at:usize = const() {"value":0}
  po_owners_size:usize = const() {"value":65600}
  po_context_view:readbuf = borrow.read_range(snapshot_context,po_context_at,po_owners_size)
  po_owners_at:usize = const() {"value":522800}
  po_owners_out:mutbuf = borrow.mut_range(snapshot_work,po_owners_at,po_owners_size)
  po_copy_context:u64 = call(po_context_view,po_owners_out) {"function":"powns_copy"}
  _ = loan.end(po_owners_out)
  _ = loan.end(po_context_view)
  po_pending_at:usize = const() {"value":65600}
  po_state_size:usize = const() {"value":8192}
  po_pending_state:readbuf = borrow.read_range(snapshot_work,po_pending_at,po_state_size)
  po_state_at:usize = const() {"value":526896}
  po_state_out:mutbuf = borrow.mut_range(snapshot_work,po_state_at,po_state_size)
  po_copy_pending:u64 = call(po_pending_state,po_state_out) {"function":"powns_copy"}
  _ = loan.end(po_state_out)
  _ = loan.end(po_pending_state)
  po_success:u64 = const() {"value":0}
  ret(po_success)
block forward(forward_status:u64)
  ret(forward_status)
block invalid()
  po_invalid:u64 = const() {"value":18446744073709551594}
  ret(po_invalid)
end
'''

def functions(text):
 rows={}
 for match in re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n",text):
  assert match.group(1) not in rows
  rows[match.group(1)]=match.group(0)
 return rows

def graph(body):
 chunks=re.split(r"(?m)^block ",body)[1:]
 blocks={};parameters=[]
 for chunk in chunks:
  header,*lines=chunk.splitlines()
  match=re.fullmatch(r"(\w+)\(([^)]*)\)",header);assert match
  name,params=match.groups();assert name not in blocks
  parameters.extend(x.strip().split(":")[0] for x in params.split(",") if x.strip())
  terminal=next(x.strip() for x in reversed(lines) if x.strip() and x.strip()!="end")
  if terminal.startswith("branch "):
   edges=re.fullmatch(r"branch \S+ (\w+)\([^)]*\) (\w+)\([^)]*\)",terminal)
   assert edges;targets=list(edges.groups())
  elif terminal.startswith("jump "):
   edges=re.fullmatch(r"jump (\w+)\([^)]*\)",terminal);assert edges;targets=list(edges.groups())
  else:
   assert re.fullmatch(r"ret\([^)]*\)",terminal);targets=[]
  blocks[name]=targets
 assert len(parameters)==len(set(parameters))
 visited=set();pending=[re.search(r" entry\((\w+)\)",body).group(1)]
 while pending:
  name=pending.pop();assert name in blocks
  if name in visited:continue
  visited.add(name);pending.extend(blocks[name])
 assert visited==set(blocks)
 return {"blocks":len(blocks),"all_reachable":True,"unique_block_parameters":True}

def build():
 data={}
 for path,pin in PINS.items():
  raw=(ROOT/path).read_bytes()
  assert len(raw)==pin["bytes"] and sha(raw)==pin["sha256"],path
  data[path]=raw.decode()
 contract=json.loads(data["compatibility/disk-init-exec-terminal-tables-v1-abi.json"])
 assert contract["export"]==PROVIDER and contract["exact_root_bytes"]==[122880,522800]
 provider=functions(data["src/disk_init_exec_terminal_tables_v1.hepta"])[PROVIDER]
 assert "(current0:u64,context0:readbuf,work0:mutbuf) -> (u64)" in provider
 original=functions(data["src/disk_init_current_mm_pending_v1.hepta"])["cmp_copy"]
 assert len(original.encode())==699 and sha(original.encode())=="a54d344e3011edd9b9688f463716d6f672ce0a4dd750164701ec55d1f8e8891f"
 helper=re.sub(r"\bcmp_copy\b","powns_copy",original)
 assert re.sub(r"\bpowns_copy\b","cmp_copy",helper)==original
 result=MAIN+helper;parts=functions(result)
 assert set(parts)=={EXPORT,"powns_copy"}
 graph_info={name:graph(body) for name,body in parts.items()}

 abi={
  "schema":"heptakernel.exec-pending-owners-abi.v1","source":SOURCE,"source_bytes":len(result.encode()),"source_sha256":sha(result.encode()),
  "export":EXPORT,"parameters":["u64","readbuf","mutbuf"],"parameter_words":5,"result":"u64","effects":["read","write","trap"],"contract":1,
  "provider":{"name":PROVIDER,"parameters":["u64","readbuf","mutbuf"],"parameter_words":5,"result":"u64","calls":1,"effects":["read","write","trap"],"current_return_consumed":True},
  "exact_root_bytes":[122880,588400],
  "ranges":{"original_child_work":[0,522800],"pending_state_source":[65600,73792],"complete_owners_output":[522800,588400],"state_output":[526896,535088],"owners_relative_state":[4096,12288],"owners_relative_pool":[40960,53248],"owners_relative_claim":[53312,65600]},
  "composition":{"first":"Copy context[0:65600] exactly","second":"Overwrite only candidate[4096:12288] with current pending state[65600:73792]","padding_and_unselected_bytes":"Preserved from current context"},
  "source_pins":PINS,"source_graph":graph_info,
  "copy_helper":{"original":"cmp_copy","private":"powns_copy","original_bytes":699,"original_sha256":sha(original.encode()),"complete_inverse_equal":True},
  "failure":{"invalid_extents":-22,"invalid_extents_payload_access":False,"current_nonzero":"Forward all64 bits after clearing the complete owners output; no provider call","provider_nonzero":"Forward all64 bits after ending its loan; output remains entirely zero"},
  "caller_preconditions":[
   "The input status is the actual current admission return for these same context and work allocations.",
   "Context and work are resident stable disjoint roots under continuous exclusive nonreentrant ownership.",
   "The actual provider validates the full bound gate and original current-MM owner; copied snapshot bytes establish no new authority.",
   "Consume the snapshot only with this current exact zero return, and preserve the single original lease.",
   "A later consumer must revalidate relevant current roots under the same lifetime; this record is private comparison data.",
   "Only first exec from the original six-frame bootstrap image is supported; committed eight-frame replacement is separate."
  ],
  "source_only":True,"compiler_qualified":False,"source_data_qualified":False,"runtime_qualified":False,"complete_graph_stack":"UNQUALIFIED","default_runtime_adopted":False,
  "physical_allocations":0,"physical_releases":0,"hardware_publications":0,"new_native_subject_executions":0,"guest_executions":0
 }
 return result.encode(),(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode(),graph_info

def main():
 parser=argparse.ArgumentParser();parser.add_argument("--check",action="store_true");args=parser.parse_args()
 source,abi,graphs=build()
 for name,raw in [(SOURCE,source),(ABI,abi)]:
  path=ROOT/name
  if args.check:assert path.read_bytes()==raw,name
  else:path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
 print(json.dumps({"status":"PASS","operation":"author-check" if args.check else "author","source_bytes":len(source),"source_sha256":sha(source),"abi_bytes":len(abi),"abi_sha256":sha(abi),"source_graph":graphs,"compiler_invocations":0,"generated_subject_executions":0,"guest_executions":0,"source_only":True},sort_keys=True))
if __name__=="__main__":main()
