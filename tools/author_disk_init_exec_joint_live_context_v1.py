#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize the canonical current-context check to the joint eight-frame layout."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_joint_live_context_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-joint-live-context-v1-abi.json'
PARENT=ROOT/'src/disk_init_exec_live_context_v1.hepta'
OLD_EXPORT='native_disk_init_exec_live_context_v1'
EXPORT='native_disk_init_exec_joint_live_context_v1'
PINS={
 'src/disk_init_exec_live_context_v1.hepta':'a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e',
 'compatibility/disk-init-exec-live-context-v1-abi.json':'40b2ab19ad5349bac6376b314c00cec0cb4d2e91ce69860b8ef84fffdcd66721',
 'src/disk_init_exec_joint_frames_v1.hepta':'eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5',
 'compatibility/disk-init-exec-joint-frames-v1-abi.json':'fbb9c1a8cbc569c661c7e4eab17519d499b23871ba4d0354ae9f5fee587abb7b',
 'src/disk_init_exec_joint_bind_v1.hepta':'0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f',
 'compatibility/disk-init-exec-joint-bind-v1-abi.json':'21a7f6517617592cdbf316769163b0af29878ed20f062774e1761764ee4b4955'}
CHANGES=[
 ('ecv_header','v3',3544386041162517320,3544386041028299592,'joint ownership magic'),
 ('ecv_header','v11',6,8,'joint lease frame count'),
 ('ecv_header','v23',3,4,'joint lease purpose'),
 ('ecv_header','v39',3544385967946746696,3544385968013855560,'joint binder magic'),
 ('ecv_header','v47',57344,65536,'complete joint bundle bytes'),
 ('ecv_header','v59',6,8,'joint bound page count'),
 *[('ecv_header','v'+str(81+4*i),57344+8*i,65536+8*i,'current caller observation offset') for i in range(8)],
 ('ecv_snapshots','v6',49152,57344,'bound before snapshot offset'),
 ('ecv_snapshots','v10',53248,61440,'bound after snapshot offset')]
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def function(raw,name):
 found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M);assert len(found)==1,name
 return found[0]
def replace_constant(raw,name,ssa,before,after):
 old=function(raw,name)
 left=f'  {ssa}:u64 = const() {{"value":{before}}}\n'.encode()
 right=f'  {ssa}:u64 = const() {{"value":{after}}}\n'.encode()
 assert old.count(left)==1,(name,ssa,before)
 return raw.replace(old,old.replace(left,right,1),1)
def compose():
 for path,expected in PINS.items():assert sha((ROOT/path).read_bytes())==expected,path
 joint=json.loads((ROOT/'compatibility/disk-init-exec-joint-bind-v1-abi.json').read_text())
 assert joint['exact_descriptor_bytes']==[390704,65536]
 assert joint['output_ready_magic']==3544385968013855560
 assert joint['regions']['bound_before_snapshot']==[57344,4096]
 assert joint['regions']['bound_after_snapshot']==[61440,4096]
 original=PARENT.read_bytes();changed=original
 for name,ssa,before,after,reason in CHANGES:changed=replace_constant(changed,name,ssa,before,after)
 source=changed.replace(OLD_EXPORT.encode(),EXPORT.encode()).replace(b'ecv_',b'ejv_').replace(b'kp_',b'ejk_')
 inverse=source.replace(EXPORT.encode(),OLD_EXPORT.encode()).replace(b'ejv_',b'ecv_').replace(b'ejk_',b'kp_')
 for name,ssa,before,after,reason in reversed(CHANGES):inverse=replace_constant(inverse,name,ssa,after,before)
 assert inverse==original and len(CHANGES)==16
 assert source.count(b'\nfn ')==7 and b'\nimport ' not in source and b'mutbuf' not in source
 assert b'buffer.store' not in source and b'buffer.fill' not in source and b'x86.' not in source
 helpers={}
 for name in ('kp_read','kp_match','kp_context_preserved','ecv_current'):
  new=name.replace('kp_','ejk_').replace('ecv_','ejv_')
  restored=function(source,new).replace(b'ejk_',b'kp_').replace(b'ejv_',b'ecv_')
  assert restored==function(original,name);helpers[name]=sha(restored)
 contract=dict(schema='heptakernel.disk-init-exec-joint-live-context-abi.v1',source=str(SOURCE.relative_to(ROOT)),
  source_sha256=sha(source),profile='hepta.hia.program.disjoint.v1',export=EXPORT,
  parameters=['u64','readbuf','readbuf'],result='u64',machine_argument_words=5,effects=['read','trap'],
  exact_root_bytes=[122880,522800],ordinary_imports=[],functions=7,original_sources=PINS,
  canonical_derivation=dict(source='src/disk_init_exec_live_context_v1.hepta',full_inverse_equal=True,
   full_inverse_sha256=sha(original),exact_constant_changes=[
    dict(function=name,ssa=ssa,before=before,after=after,reason=reason) for name,ssa,before,after,reason in CHANGES],
   exact_inverse_helpers=helpers),
  joint_lease=dict(magic='HKXJS001',count=8,purpose=4,phase=1),
  joint_binding=dict(magic='HKXJB001',bytes=65536,page_count=8,before_snapshot=57344,after_snapshot=61440),
  current_observation=dict(offset=65536,bytes=64,magic='HKXTC001',mask=7),
  current_caller='native_disk_init_exec_joint_path_reserve_v1',
  exact_status_semantics=dict(invalid_extent=-22,unexpected_positive=-71,non_private=-16,
    invalid_header_or_snapshot_or_preservation=-5,stale_context=-11,negative_current_forwarded_unchanged=True),
  context_comparison=[
   dict(live=[0,4096],workspace=[276416,4096]),
   dict(live=[4096,4096],workspace=[16384,4096]),
   dict(live=[8192,114688],workspace=[284608,114688])],
  guarantees=dict(invalid_extent_zero_payload_reads=True,nonzero_current_zero_payload_reads=True,
   all_paths_zero_writes=True,all_loans_end=True,full_context_compared=True,lease_preserved=True),
  preconditions=[
   'The scalar is the complete actual current joint caller result, not a saved observation or inferred READY state.',
   'The context and workspace are the same live allocations used by that caller; the workspace contains the sole authoritative eight-frame PRIVATE_READY lease.',
   'Both read roots are stable, resident and disjoint, under continuous exclusive nonreentrant ownership and no interfering CPU/DMA writers.',
   'Original allocator provenance, replay and handoff remain caller obligations; copied receipt bytes are not a separate authority.',
   'This gate checks current context/header/snapshots. A complete joint bound-context gate must additionally validate all packet, receipt, header, record, data-page and shadow-table bytes before terminal use.'],
  original_handoff_required=True,physical_provenance_proven=False,physical_frame_accesses=0,
  hardware_publications=0,subject_executions=0,guest_executions=0,
  default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
 return source,(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
 source,abi=compose()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),
  functions=7,exact_constant_changes=16,canonical_inverse_equal=True,imports=0,writes=0),sort_keys=True))
if __name__=='__main__':main()
