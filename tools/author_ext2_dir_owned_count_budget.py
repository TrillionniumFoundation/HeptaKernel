#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a bounded internal getdents64 count budget with complete raw capture."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE_COMMIT='c7cb22b8bfbcedb606a8cd6a15f4579599b3ba72'
BASE_SOURCE='src/ext2_dir_owned_copyout.hepta'
BASE_ABI='compatibility/native-ext2-dir-owned-copyout-abi.json'
BASE_AUTHOR='tools/author_ext2_dir_owned_copyout.py'
BASE_SUPPORT='tests/ext2_dir_owned_copyout_build_support.py'
BASE_REFERENCE='tests/ext2_dir_owned_copyout_reference.py'
SOURCE=ROOT/'src/ext2_dir_owned_count_budget.hepta'
ABI=ROOT/'compatibility/native-ext2-dir-owned-count-budget-abi.json'
SUPPORT=ROOT/'tests/ext2_dir_owned_count_budget_build_support.py'
REFERENCE=ROOT/'tests/ext2_dir_owned_count_budget_reference.py'
RENAMES={'native_ext2_dir_owned_begin':'native_ext2_dir_owned_count_budget_begin',
         'native_ext2_dir_owned_copy':'native_ext2_dir_owned_count_budget_copy'}
EXPORTS=list(RENAMES.values())
IMPORTS={
 'native_ext2_dir_owned_field_plan':([6,6,7],1,14,1),
 'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
 'native_disk_init_usercopy':([6,6,7],1,30,1)}
PINS={
 "tests/linux_reference/dirent64_locked/fs/readdir.c": [15649, "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f"],
 "tests/linux_reference/dirent64_locked/include/linux/fs.h": [122888, "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae"],

 "src/ext2_dir_owned_copyout.hepta": [
  114660,
  "6ad11c5ca806a4aa9fc23feb6d00c7e6905171cef80d5549775ff0bcaf976342"
 ],
 "compatibility/native-ext2-dir-owned-copyout-abi.json": [
  11257,
  "761cfd9c4ec1a15e098fd4d0f8d955e9d8dedc64dcd093e166569dbd4866b21c"
 ],
 "tools/author_ext2_dir_owned_copyout.py": [
  38271,
  "c102158d7cfa5e8a62c1e9612c35c51a83c132b22d76612eaf00750c9ba6b339"
 ],
 "tests/ext2_dir_owned_copyout_build_support.py": [
  10073,
  "add284643ae3d00adaa7cc94060aa1598dcedb909b7e4cb00944c20625b31c0a"
 ],
 "tests/ext2_dir_owned_copyout_reference.py": [
  45817,
  "ab8ebc118d0b718542f3372df6afa104ed04294dfd5769352bad3f8bf63515d5"
 ],
 "src/disk_init_usercopy_plan.hepta": [
  73856,
  "0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe"
 ],
 "src/disk_init_usercopy_transfer.hepta": [
  38195,
  "b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff"
 ],
 "src/ext2_dir_owned_enumeration.hepta": [
  50207,
  "30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc"
 ],
 "src/ext2_dir_owned_field_plan.hepta": [
  20514,
  "8d5032a42a1fe15492ce3d5992ce188a31529ddb12f35c1aa35c8d1d7e0d9f6d"
 ],
 "src/x86_vfs_syscall_frame.hepta": [
  16242,
  "4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326"
 ]
}
BEGIN_INSERT='''  budget_begin_at:u64 = const() {"value":40}
  budget_begin_width:u64 = const() {"value":8}
  budget_begin_raw:u64 = call(initialize_owner,budget_begin_at,budget_begin_width) {"function":"doc_enum_read"}
  budget_begin_mask:u64 = const() {"value":4294967295}
  budget_begin_u32:u64 = bit.and(budget_begin_raw,budget_begin_mask)
  budget_begin_signed_max:u64 = const() {"value":2147483647}
  budget_begin_nonnegative:bool = compare.le(budget_begin_u32,budget_begin_signed_max)
  budget_begin_limit:u64 = const() {"value":4096}
  budget_begin_fits:bool = compare.le(budget_begin_u32,budget_begin_limit)
  budget_begin_positive:u64 = select(budget_begin_fits,budget_begin_u32,budget_begin_limit)
  budget_begin_zero:u64 = const() {"value":0}
  budget_begin_value:u64 = select(budget_begin_nonnegative,budget_begin_positive,budget_begin_zero)
  budget_begin_written:u32 = call(initialize_owner,budget_begin_at,budget_begin_value) {"function":"doc_enum_write"}
'''
BEGIN_ANCHOR='  v77:u64 = const() {"value":1}\n  ret(v77)\n'
EQUAL_OLD='  v19:bool = compare.eq(v15,v18)\n'
EQUAL_NEW='''  budget_equal_owner_left:u64 = const() {"value":8}
  budget_equal_is_owner:bool = compare.eq(byte_left,budget_equal_owner_left)
  budget_equal_first:u64 = const() {"value":40}
  budget_equal_limit:u64 = const() {"value":48}
  budget_equal_after:bool = compare.ge(v13,budget_equal_first)
  budget_equal_before:bool = compare.lt(v13,budget_equal_limit)
  budget_equal_inside:bool = bool.and(budget_equal_after,budget_equal_before)
  budget_equal_selected:bool = bool.and(budget_equal_is_owner,budget_equal_inside)
  budget_equal_saved_at:u64 = const() {"value":79176}
  budget_equal_width:u64 = const() {"value":8}
  budget_equal_raw:u64 = call(byte_b,budget_equal_saved_at,budget_equal_width) {"function":"doc_enum_read"}
  budget_equal_mask:u64 = const() {"value":4294967295}
  budget_equal_u32:u64 = bit.and(budget_equal_raw,budget_equal_mask)
  budget_equal_signed_max:u64 = const() {"value":2147483647}
  budget_equal_nonnegative:bool = compare.le(budget_equal_u32,budget_equal_signed_max)
  budget_equal_stage:u64 = const() {"value":4096}
  budget_equal_fits:bool = compare.le(budget_equal_u32,budget_equal_stage)
  budget_equal_positive:u64 = select(budget_equal_fits,budget_equal_u32,budget_equal_stage)
  budget_equal_zero:u64 = const() {"value":0}
  budget_equal_value:u64 = select(budget_equal_nonnegative,budget_equal_positive,budget_equal_zero)
  budget_equal_offset:u64 = int.sub.wrap(v13,budget_equal_first)
  budget_equal_index:u64 = select(budget_equal_inside,budget_equal_offset,budget_equal_zero)
  budget_equal_bits:u64 = const() {"value":8}
  budget_equal_shift:u64 = int.mul.wrap(budget_equal_index,budget_equal_bits)
  budget_equal_shifted:u64 = int.shr.checked(budget_equal_value,budget_equal_shift)
  budget_equal_byte_mask:u64 = const() {"value":255}
  budget_equal_byte:u64 = bit.and(budget_equal_shifted,budget_equal_byte_mask)
  budget_equal_expected:u64 = select(budget_equal_selected,budget_equal_byte,v18)
  v19:bool = compare.eq(v15,budget_equal_expected)
'''
SUPPORT_EDITS=[
 ('import author_ext2_dir_owned_copyout as author','import author_ext2_dir_owned_count_budget as author',1),
 ('heptakernel.native-ext2-dir-owned-copyout-build.v1','heptakernel.native-ext2-dir-owned-count-budget-build.v1',1),
 ('heptakernel.owned-directory-copyout-compile.v1','heptakernel.owned-directory-count-budget-compile.v1',1),
 ('owned-copyout.o','owned-count-budget.o',2),
 ('Compile and reread the separate User-view directory copyout object.',
  'Compile and reread the count_budget User-view directory copyout object.',1)]
REFERENCE_EDITS=[
 ("BEGIN,COPY='native_ext2_dir_owned_begin','native_ext2_dir_owned_copy'",
  "BEGIN,COPY='native_ext2_dir_owned_count_budget_begin','native_ext2_dir_owned_count_budget_copy'",1),
 ('after_owner[:128]=captured;put(after_owner,0,217)',
  'after_owner[:128]=captured;put(after_owner,0,217);put(after_owner,40,effective_budget(get(raw,88)))',1),
 ('wanted=bytearray(saved_frame(raw));put(wanted,0,217)',
  'wanted=bytearray(saved_frame(raw));put(wanted,0,217);put(wanted,40,effective_budget(get(raw,88)))',1)]

REFERENCE_EDITS.extend([
 ('def unsigned(value):return value&MASK\n',
  'def unsigned(value):return value&MASK\n\ndef effective_budget(raw_count):\n signed=struct.unpack("<i",struct.pack("<I",raw_count&0xffffffff))[0]\n return max(0,min(4096,signed))\n',1),
 ('captured=bytearray(saved_frame(spec[\'frames\'][-1]));put(captured,0,217);assert',
  'captured=bytearray(saved_frame(spec[\'frames\'][-1]));put(captured,0,217);put(captured,40,effective_budget(get(spec[\'frames\'][-1],88)));assert',1),
 ('nonpositive-counts-before-pointer','count-boundaries-before-pointer',3),
 ("'count-boundaries-before-pointer':[(-22,12),(-22,12),(24,1036)]",
  "'count-boundaries-before-pointer':[(-22,12),(-14,12),(24,1036)]",1),
 ("'count-boundaries-before-pointer':(0,1)","'count-boundaries-before-pointer':(0,)",1),
 ("'negative-result-no-copy','leading-tombstone-commit','inherited-bounded-provider-count-limit'",
  "'zero-budget-no-copy','leading-tombstone-commit','large-positive-budget-reaches-field-plan'",1),
 (' The count4097 case exercises the inherited 4096-byte resident-provider bound;\n it is not a general Linux getdents64 limit or syscall-equivalence claim.',
  ' The count4097 case uses an internal 4096-byte budget and reaches field planning.\n Full raw/saved counts remain bound; this is a bounded stage profile, not a\n whole-call equivalence claim for every large directory and count.',1),
 ("count4097_scope='Inherited bounded original provider; not a general Linux getdents64 limit.'",
  "count4097_scope='Internal budget4096; valid large counts reach copying, while negative signed low32 counts use budget0. Large-directory whole-call equivalence is not claimed.'",1)])

def sha(raw):return hashlib.sha256(raw).hexdigest()
def originals():
 result={}
 for path,(length,digest) in PINS.items():
  raw=(ROOT/path).read_bytes()
  if len(raw)!=length or sha(raw)!=digest:raise ValueError('Pinned original changed: '+path)
  result[path]=raw
 return result
def functions(raw):
 matches=list(re.finditer(rb'^fn ([A-Za-z0-9_]+)\(.*?^end\n',raw,re.M|re.S))
 out={m[1].decode():m[0] for m in matches}
 if len(matches)!=len(out):raise ValueError('Duplicate function')
 return out
def replace_exact(text,old,new,count=1):
 if text.count(old)!=count:raise ValueError('Exact edit count differs: '+str(old[:100]))
 return text.replace(old,new)
def edit_function(raw,name,old,new):
 fs=functions(raw);before=fs[name];after=replace_exact(before,old,new)
 return replace_exact(raw,before,after)
def derive_source(original):
 raw=edit_function(original,'native_ext2_dir_owned_begin',BEGIN_ANCHOR.encode(),(BEGIN_INSERT+BEGIN_ANCHOR).encode())
 raw=edit_function(raw,'doc_equal',EQUAL_OLD.encode(),EQUAL_NEW.encode())
 for old,new in RENAMES.items():raw=replace_exact(raw,old.encode(),new.encode(),2)
 return raw
def inverse_source(raw):
 for old,new in RENAMES.items():raw=replace_exact(raw,new.encode(),old.encode(),2)
 raw=edit_function(raw,'native_ext2_dir_owned_begin',(BEGIN_INSERT+BEGIN_ANCHOR).encode(),BEGIN_ANCHOR.encode())
 return edit_function(raw,'doc_equal',EQUAL_NEW.encode(),EQUAL_OLD.encode())
def apply_edits(raw,edits,inverse=False):
 for old,new,count in (reversed(edits) if inverse else edits):
  if inverse:old,new=new,old
  raw=replace_exact(raw,old.encode(),new.encode(),count)
 return raw

def author():
 inputs=originals()
 namespace={'__file__':str(ROOT/BASE_AUTHOR),'__name__':'count_budget_pinned_original_author'}
 exec(compile(inputs[BASE_AUTHOR],namespace['__file__'],'exec'),namespace)
 base_abi=namespace['check']()
 if namespace['IMPORTS']!=IMPORTS:raise ValueError('Base import contract differs')
 raw=derive_source(inputs[BASE_SOURCE])
 if inverse_source(raw)!=inputs[BASE_SOURCE]:raise ValueError('Complete HIA inverse mismatch')
 support=apply_edits(inputs[BASE_SUPPORT],SUPPORT_EDITS)
 reference=apply_edits(inputs[BASE_REFERENCE],REFERENCE_EDITS)
 if apply_edits(support,SUPPORT_EDITS,True)!=inputs[BASE_SUPPORT]:raise ValueError('Complete support inverse mismatch')
 if apply_edits(reference,REFERENCE_EDITS,True)!=inputs[BASE_REFERENCE]:raise ValueError('Complete reference inverse mismatch')
 old_functions,new_functions=functions(inputs[BASE_SOURCE]),functions(raw)
 if len(old_functions)!=34 or len(new_functions)!=34:raise ValueError('Function inventory differs')
 records=[]
 for name,before in old_functions.items():
  after=new_functions[RENAMES.get(name,name)]
  changed=name in ('native_ext2_dir_owned_begin','native_ext2_dir_owned_copy','doc_equal')
  if not changed and before!=after:raise ValueError('Unrelated function changed: '+name)
  records.append(dict(original=name,candidate=RENAMES.get(name,name),original_bytes=len(before),
   original_sha256=sha(before),candidate_bytes=len(after),candidate_sha256=sha(after),
   unchanged=not changed))
 if len(records)!=34:raise ValueError('Expected 34 complete function records')
 for name,(_,_,_,calls) in IMPORTS.items():
  if raw.count(('"function":"'+name+'"').encode())!=calls:raise ValueError('External call inventory changed')
 if any(x in raw for x in (b'x86.',b'buffer.address',b'borrow.address')):raise ValueError('Unexpected machine/address intrinsic')
 abi=json.loads(json.dumps(base_abi))
 abi.update(schema='heptakernel.native-ext2-dir-owned-count-budget-abi.v1',exports=EXPORTS,
  source_bytes=len(raw),source_sha256=sha(raw),
  owner_request_normalization='copy complete saved128; request.nr becomes exact217; request.count at40 becomes max(0,min(4096,signed32(raw RDX low32))); raw160 and saved128 retain all original bits',
  count_budget=dict(syscall_count_bits=32,actor_count_bits=32,stage_limit=4096,
   raw_frame_offset=88,saved_system_offset=79176,owner_request_offset=40,
   enum_original_count_offset=18944,request_count_bytes_verified=[40,48],
   algorithm='u32=raw_RDX&0xffffffff; budget=min(u32,4096) if u32<=INT_MAX else 0',
   complete_expected_budget_recomputed=True,full_raw_and_saved_binding_retained=True,
   negative_signed_count_preserves_original_probe_and_cursor_order=True),
  original_count_meaning='DIRENUM1 original_count is the internal stage budget passed to owner; original CPU RDX64 remains intact in raw160 and saved128',
  bounded_profile='At most4096 staged bytes and64 records per candidate. General large-directory whole-call equality is not claimed.',
  derivation=dict(original_commit=BASE_COMMIT,source=BASE_SOURCE,bytes=len(inputs[BASE_SOURCE]),
   sha256=sha(inputs[BASE_SOURCE]),complete_inverse_byte_identical=True,
   functions=records,body_changes=['native_ext2_dir_owned_begin','doc_equal'],
   export_only_change='native_ext2_dir_owned_copy',
   support_complete_inverse_byte_identical=True,reference_complete_inverse_byte_identical=True),
  pinned_inputs={path:dict(bytes=n,sha256=digest) for path,(n,digest) in PINS.items()},
  base_pinned_inputs=base_abi['pinned_inputs'],control_layout_unchanged=True,
  owner_bytes_unchanged=True,workspace_327_tail_used=False,provider_sources_unchanged=True,
  count_budget_runtime_qualified=False)
 return raw,abi,support,reference

def rendered():
 raw,abi,support,reference=author()
 return {SOURCE:raw,ABI:(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode(),SUPPORT:support,REFERENCE:reference}

def check():
 outputs=rendered()
 for path,expected in outputs.items():
  if path.read_bytes()!=expected:raise ValueError('Complete candidate derivation differs: '+str(path))
 return json.loads(outputs[ABI])

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--write',action='store_true');parser.add_argument('--report',type=Path);args=parser.parse_args()
 outputs=rendered()
 if args.write:
  for path,raw in outputs.items():path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
 abi=check()
 report=dict(schema='heptakernel.dir-owned-count-budget-source.v1',status='SOURCE_BOUND',
  source_inputs={name:dict(bytes=n,sha256=digest) for name,(n,digest) in PINS.items()},
  outputs={str(path.relative_to(ROOT)):dict(bytes=len(raw),sha256=sha(raw)) for path,raw in outputs.items()},
  inverse=abi['derivation'],actual_compilations=0,actual_native_calls=0,actual_privileged_calls=0,guest_executions=0)
 if args.report:args.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps(dict(status=report['status'],outputs=report['outputs'],complete_inverse=True,
  functions=34,imports=3,compilations=0,native_calls=0,guest_executions=0),sort_keys=True))

if __name__=='__main__':main()
