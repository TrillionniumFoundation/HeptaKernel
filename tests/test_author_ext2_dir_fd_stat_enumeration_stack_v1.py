#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/inverse checks only; no compiler, native subject or guest execution."""
import json,re,shutil,sys,tempfile,unittest
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_dir_fd_stat_enumeration_stack_v1 as subject
class SourceChecks(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.original=(ROOT/subject.ORIGINAL_SOURCE).read_bytes();cls.candidate=subject.SOURCE.read_bytes()
  cls.prefix,cls.old=subject.functions(cls.original);_,cls.new=subject.functions(cls.candidate)
 def test_whole_original_inverse_and_inventory(self):
  proof=subject.check();self.assertEqual(proof,json.loads(json.dumps(proof)))
  self.assertEqual(subject.inverse(self.candidate,self.original),self.original)
  self.assertEqual(proof["functions"],29)
  self.assertEqual((proof["preserved_full_functions"],proof["reconstructed_full_exports"]),(19,2))
  self.assertEqual(proof["native_compilations"],0);self.assertFalse(proof["compiled_stack_bound_established"])
  for name in subject.HELPERS:self.assertEqual(self.old[name],self.new[name])
 def test_original_contract_fields_and_ordinary_surface(self):
  old=json.loads((ROOT/subject.ORIGINAL_ABI).read_bytes());new=json.loads(subject.ABI.read_bytes())
  for key,value in old.items():
   if key!="schema":self.assertEqual(new[key],value,key)
  self.assertEqual(new["parameters"],["image:readbuf","owner:mutbuf","system:mutbuf"])
  self.assertEqual(new["parameter_codes"],[6,7,7])
  self.assertEqual(new["imports"][0]["source_call_sites"],1)
  self.assertEqual(new["roots"]["owner_bytes"],1336192);self.assertEqual(new["roots"]["system_bytes"],122880)
  self.assertEqual(new["active_provider"]["source"],"src/ext2_dir_fd_stat_owner_v1.hepta")
  self.assertFalse(new["stack_decomposition"]["post_provider_protocol_reloads_replace_live_scalars"])
 def test_provider_only_in_small_outers(self):
  graph=subject.call_closure(self.candidate)
  self.assertEqual({name for name,calls in graph.items() if "doe_provider" in calls},set(subject.EXPORTS))
  self.assertEqual(graph["doe_provider"],["native_ext2_dir_fd_dispatch"])
  metrics=subject.metrics(self.candidate)
  self.assertEqual([subject.metrics(self.original)[n]["local_definitions"] for n in subject.EXPORTS],[130,145])
  for name in subject.EXPORTS:self.assertLess(metrics[name]["local_definitions"],20)
  for name in subject.PRIVATE:self.assertLessEqual(metrics[name]["parameter_machine_words"],6)
 def test_pre_provider_capture_and_no_post_provider_reload(self):
  for name in subject.EXPORTS:
   before,after=self.new[name].split(b'{"function":"doe_provider"}',1)
   self.assertNotIn(b'{"function":"doe_read"}',after)
   if name==subject.EXPORTS[0]:self.assertIn(b'{"function":"doe_read"}',before)
   else:
    for helper in subject.CAPTURE_FIELDS:
     token=('{"function":"'+helper+'"}').encode()
     self.assertEqual(before.count(token),1);self.assertNotIn(token,after)
  self.assertIn(b'call(prepared_owner,prepared_system,outer_index,outer_result)',self.new[subject.EXPORTS[0]])
  self.assertIn(b'call(prepared_owner,outer_cursor,outer_completed,outer_original_count,outer_result)',self.new[subject.EXPORTS[1]])
  self.assertIn(b'call(commit_owner,commit_system,commit_cursor,commit_completed)',self.new[subject.EXPORTS[1]])
 def test_original_prepare_capture_write_geometry(self):
  _,_,parts=subject.original_parts(self.original)
  def writes(block):
   constants={m[1].decode():int(m[2]) for m in re.finditer(rb'^  (\w+):u64 = const\(\) \{"value":([0-9]+)\}',block,re.M)}
   calls=[]
   for m in re.finditer(rb'^  \w+:u32 = call\(([^)]+)\) \{"function":"doe_write"\}',block,re.M):
    root,at,value=m[1].decode().split(",")
    if root in ("admit_owner","replay_owner"):calls.append((constants[at],value))
   return calls
  probe=writes(parts["probe_pre"].split(b"block admit(",1)[1])
  self.assertIn((18840,"v21"),probe);self.assertEqual(sum(at==18840 for at,_ in probe),1)
  replay=writes(parts["replay_pre"].split(b"block replay(",1)[1])
  self.assertEqual([at for at,_ in replay],[18880,18800,40]);self.assertEqual(replay[0],(18880,"replay_cursor"))
  self.assertTrue(all(at+8<=18864 or 18872<=at for at,_ in replay))
  self.assertTrue(all(at+8<=18944 or 18952<=at for at,_ in replay))

 def test_restore_and_fatal_order_preserved(self):
  self.assertEqual(self.new["doe_probe_finish_v1"].count(b'{"function":"doe_restore"}'),3)
  observed=self.new["doe_replay_observe_v1"]
  self.assertTrue(observed.startswith(subject.OBSERVE_HEADER+b'  v105:u64 = const() {"value":40}\n  v106:u32 = call(replay_owner,v105,v90) {"function":"doe_write"}\n'))
  self.assertNotIn(b'{"function":"doe_restore"}',observed)
  self.assertNotIn(b'{"function":"doe_restore"}',self.new["doe_replay_finish_v1"])
  self.assertIn(b'block fatal_request(',observed);self.assertIn(b'block fatal_result(',observed)
  self.assertIn(b'block fatal_authority(',self.new["doe_replay_finish_v1"])
 def test_source_faults_rejected(self):
  changes=[
   (b'outer_index_at:u64 = const() {"value":18840}',b'outer_index_at:u64 = const() {"value":18832}'),
   (b'call(prepared_owner,outer_cursor,outer_completed,outer_original_count,outer_result)',b'call(prepared_owner,outer_cursor,outer_completed,outer_completed,outer_result)'),
   (b'v106:u32 = call(replay_owner,v105,v90)',b'v106:u32 = call(replay_owner,v105,v87)'),
   (b'v113:u32 = call(replay_owner,v112,v104)',b'v113:u32 = call(replay_owner,v112,v90)'),
   (b'branch v123 provider_checked() fatal_result(observed_owner)',b'jump provider_checked()'),
   (b'v116:u32 = call(ready_owner,ready_system) {"function":"doe_restore"}\n',b''),
   (b'v127:u64 = const() {"value":18446744073709551594}',b'v127:u64 = const() {"value":0}'),
   (b'fn doe_shape(',b'fn changed_shape(')]
  for before,after in changes:
   with self.subTest(before=before):
    self.assertEqual(self.candidate.count(before),1)
    with self.assertRaises(ValueError):subject.inverse(self.candidate.replace(before,after,1),self.original)
 def test_original_pin_change_rejected(self):
  with tempfile.TemporaryDirectory() as name:
   root=Path(name)
   for path in subject.PINS:
    target=root/path;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/path,target)
   source=root/subject.ORIGINAL_SOURCE;source.write_bytes(source.read_bytes()+b"\n")
   with self.assertRaises(ValueError):subject.author(root)
 def test_abi_drift_rejected(self):
  with tempfile.TemporaryDirectory() as name:
   root=Path(name)
   for path in subject.PINS:
    target=root/path;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/path,target)
   (root/subject.SOURCE.relative_to(ROOT)).write_bytes(self.candidate)
   data=subject.abi_document(root);data["roots"]["owner_bytes"]+=8
   (root/subject.ABI.relative_to(ROOT)).write_text(json.dumps(data))
   with self.assertRaises(ValueError):subject.check(root)

 def test_saved_word_helpers_are_exact_read_only_captures(self):
  self.assertEqual(subject.CAPTURE_FIELDS,{"doe_saved_replay_cursor_v1":18880,
    "doe_saved_completed_v1":18864,"doe_saved_raw_count_v1":18944})
  for name,offset in subject.CAPTURE_FIELDS.items():
   body=self.new[name];self.assertEqual(body,subject.capture_helper(name,offset))
   self.assertIn(b"effects(read,trap)",body)
   self.assertEqual(body.count(b'{"function":"doe_read"}'),1)
   self.assertEqual(subject.metrics(self.candidate)[name]["parameter_machine_words"],2)
   bad=body.replace(b'saved_width:u64 = const() {"value":8}',b'saved_width:u64 = const() {"value":4}')
   self.assertNotEqual(body,bad)
   with self.assertRaises(ValueError):subject.inverse(self.candidate.replace(body,bad,1),self.original)
 def test_bounded_observe_success_predicate(self):
  outer=self.new[subject.EXPORTS[1]]
  expected=b'outer_observed_ok:bool = compare.le(outer_observed,outer_completed)'
  self.assertEqual(outer.count(expected),1)
  self.assertNotIn(b"outer_observed_zero",outer)
  self.assertEqual(subject.metrics(self.candidate)[subject.EXPORTS[1]]["local_definitions"],10)
  self.assertIn(b'{"value":18446744073709551611}',self.old["doe_fatal"])
  self.assertIn(b'{"value":4096}',self.old["doe_candidate"])
  for completed in range(4097):
   for observed in (0,18446744073709551611):
    self.assertEqual(observed<=completed,observed==0)
  self.assertNotEqual(18446744073709551611<=18446744073709551615,
                      18446744073709551611==0)
  proof=subject.check()["replay_observe_branch_equivalence"]
  self.assertEqual(proof["observed_values"],[0,18446744073709551611])
  self.assertEqual(proof["captured_completed_range"],[0,4096])
  with self.assertRaises(ValueError):
   subject.inverse(self.candidate.replace(expected,expected.replace(b"compare.le",b"compare.lt"),1),self.original)

if __name__=="__main__":unittest.main()
