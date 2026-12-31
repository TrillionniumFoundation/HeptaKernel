from pathlib import Path
import hashlib,json,re
ROOT=Path("/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-static-proof-v1")
build=json.loads((ROOT/"attempt-01/build/report.json").read_bytes())
failed=ROOT/"stack-attempt-01/stack-65536"
report=json.loads((failed/"report.json").read_bytes())
raw=(failed/"linked-text.bin").read_bytes()
rows=[]
for line in (failed/"objdump.stdout.txt").read_text().splitlines():
 match=re.match(r"^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)(\S.*)$",line)
 if match:
  address=int(match[1],16);data=bytes.fromhex(match[2]);assembly=match[3].strip()
  rows.append(dict(address=address,bytes=len(data),raw_hex=data.hex(),assembly=assembly))
assert rows and rows[0]["address"]==4096
assert all(a["address"]+a["bytes"]==b["address"] for a,b in zip(rows,rows[1:]))
assembled=b"".join(bytes.fromhex(row["raw_hex"]) for row in rows)
assert assembled==raw
objects=build["graph"]["linked_text_and_metadata"]["objects"]
order=build["graph"]["object_order"]
spans=[dict(role=role,start=o["base"],end=o["base"]+o["bytes"]) for role,o in zip(order,objects,strict=True)]
padding=[]
for row in rows:
 inside=next((p for p in spans if p["start"]<=row["address"]<p["end"]),None)
 if inside:
  assert row["address"]+row["bytes"]<=inside["end"]
 else:
  assert all(row["address"]+row["bytes"]<=p["start"] or row["address"]>=p["end"] for p in spans)
  before=[p for p in spans if p["end"]<=row["address"]]
  after=[p for p in spans if p["start"]>=row["address"]+row["bytes"]]
  padding.append(dict(row,preceding=max(before,key=lambda p:p["end"]) if before else None,
                      following=min(after,key=lambda p:p["start"]) if after else None))
target=next(row for row in padding if row["address"]==0xa6999)
assert target["raw_hex"]=="0f1f8000000000" and target["bytes"]==7
assert target["preceding"]["end"]==target["address"] and target["following"]["start"]==target["address"]+7
data=dict(schema="heptakernel.exec-joint-path-padding-byte-review.v1",status="EXACT_GAP_IDENTIFIED",
 original_failure=report["error"],linked_text_bytes=len(raw),linked_text_sha256=hashlib.sha256(raw).hexdigest(),
 complete_decoder_bytes_equal=True,decoded_instructions=len(rows),object_count=len(spans),
 padding_instructions=len(padding),padding=padding,target=target,compiler_invocations=0,decoder_invocations=0,subject_executions=0)
(ROOT/"padding-review.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
source=failed/"inputs/tools/check_disk_init_exec_joint_path_reserve_stack_v1.py"
assert source.read_bytes()==(ROOT/"source/tools/check_disk_init_exec_joint_path_reserve_stack_v1.py").read_bytes()
print(json.dumps(data,sort_keys=True))
