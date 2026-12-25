#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI noncryptographic copied bytes XXH32 alternate; exact old differential and guard."""
import argparse,hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_xxh32_supplied_values_native_v1.py';REF=R/'validation/native-linux-xxh32-supplied-values-v1-20261224/report.json'
OLD='7618e66bc2605778adfcd8c3ff19ac074b3531e466888030f0c73d0da7e7e3d9';OLD_OBJ='d50848975f40d83056817937d225b6392d5e699177f3f942aaf9cbaa4b18ffe0'
NEW='89d8af00eff1ca491f1f0b96270f8b7fd9277be8925f325f5c4faf4ef989d699';NEW_OBJ='abf436b812516aabb0d55e006e5c470e4e8592c3b3ec05ee125dcd374d5f02e8'
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,b,a):assert s.count(b)==1;return s.replace(b,a)
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
 assert sha(BASE.read_bytes())=='a3c42d2ffdbf904e68ba61749caa3b34a23423736166634b0a6e877fb03217ed' and sha(REF.read_bytes())=='cad3b6b77a5dd44846256d0ee00dfd3046c944858b4590a7d2ffec1ea1ccc212'
 assert run(sys.executable,R/'tools/author_linux_xxh32_fused_lane_v1.py','--check').decode().strip()==NEW
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for name in ('src/linux_xxh32_supplied_values_v1.hepta','src/linux_xxh32_supplied_stack_alt_v1.hepta','src/linux_xxh32_fused_lane_v1.hepta','tools/author_linux_xxh32_fused_lane_v1.py','tests/linux_priority_arrays_stack_v1.py','tests/fixtures/linux_xxh32_values_v1/guard.c'):
   dest=d/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes((R/name).read_bytes())
  shutil.copytree(R/'tests/linux_reference/xxh32_values_locked',d/'tests/linux_reference/xxh32_values_locked')
  s=BASE.read_text();s=rep(s,OLD,NEW);s=rep(s,OLD_OBJ,NEW_OBJ);s=rep(s,'src/linux_xxh32_supplied_values_v1.hepta','src/linux_xxh32_fused_lane_v1.hepta');s=rep(s,'tools/author_linux_xxh32_supplied_values_v1.py','tools/author_linux_xxh32_fused_lane_v1.py')
  s=rep(s,"src.index(b'fn round32(')","src.index(b'fn lane_round(')");script=d/'tests/alternate.py';script.write_text(s);r=d/'new.json';run(sys.executable,script,'--compiler',comp,'--report',r)
  old=json.loads(REF.read_bytes());new=json.loads(r.read_bytes())
  for k in ('actual_native_calls','actual_original_C_calls','all_lengths_0_to_4096','generated_bytes','full_transcript_sha256','known_vectors','native_only_null_empty_pass','malformed_domain_no_write','actual_guard','exact_original_body_sha256'):assert old[k]==new[k],k
  assert old['compiled_wrong_round']['actual']==new['compiled_wrong_round']['actual'] and old['compiled_wrong_round']['expected']==new['compiled_wrong_round']['expected']
  name='native_linux_xxh32_supplied_values_v1';ob=old['static_stack']['entries'][name];nb=new['static_stack']['entries'][name];assert not ob['old_16KiB_engineering_bound_pass'] and nb['old_16KiB_engineering_bound_pass']
  out={'schema':'ordinary-xxh32-fused-lane-v1','status':'PASS','baseline_receipt_sha256':sha(REF.read_bytes()),'temporary_original_test_sha256':sha(script.read_bytes()),'alternate_receipt_sha256':sha(r.read_bytes()),'old_source_object':[OLD,OLD_OBJ],'new_source_object':[NEW,NEW_OBJ],'same_native_calls':new['actual_native_calls'],'same_original_C_calls':new['actual_original_C_calls'],'same_transcript_sha256':new['full_transcript_sha256'],'same_guard':new['actual_guard'],'old_stack':ob,'new_stack':nb,'wrong_round_executed':True,'scope':'Same ABI copied-data noncryptographic XXH32 alternate fuses each four-byte LE load and fixed round, other path unchanged. Original pinned source/corpus/adapter and exact guard unchanged; new actual native and original C all rows same. Mutually exclusive with old same-named export, no extra unique function, no streaming state, actual filesystem/network/kernel/security or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','old_bound':ob['old_engineering_formula_bytes'],'new_bound':nb['old_engineering_formula_bytes'],'rows':new['actual_native_calls']}))
if __name__=='__main__':main()
