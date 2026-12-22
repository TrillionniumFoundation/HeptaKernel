#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/refusal and independent-model controls for the bounded count perimeter.

These checks do not execute the HIA caller, privileged terminal or a guest.
Compiled-object and saved-build results are separate component receipts.
"""
from __future__ import annotations
import hashlib,importlib.util,json,struct,sys,tempfile,types,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_ext2_dir_owned_count_budget as author
import ext2_dir_owned_count_budget_reference as model

COUNTS=((0,0),(1,1),(23,23),(24,24),(4095,4095),(4096,4096),(4097,4096),
 (8192,4096),(2147483647,4096),(2147483648,0),(4294967295,0),(1<<32,0),
 ((1<<32)+24,24),((1<<32)+4096,4096),((1<<32)+4097,4096),((1<<64)-1,0))
MODEL_REPORT=None
OBSERVATIONS=[]

def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def owner_ready():
 owners=model.owner_fixture();system=model.system_fixture(owners)
 payload=model.enumeration.fd.coordinator.tombstone_payload()
 image=model.enumeration.fd.coordinator.with_payload(payload)
 owner=model.initial_directory_owner()
 for entry,nr,descriptor,argument,count in ((0,0,0,0,0),(1,0,2,524288,0)):
  owner=model.enumeration.fd.request(owner,nr,descriptor,argument,count)
  code,owner,stage=model.enumeration.fd.oracle(
   (model.enumeration.fd.INIT,model.enumeration.fd.OPEN)[entry],image,owner,
   system[model.STAGE:model.STAGE+4096],linear_return=len(payload),linear_payload=payload)
  assert code==0
  system=system[:model.STAGE]+stage+system[model.STAGE+4096:]
 return image,payload,owners,owner,system

def spec(name,frames):
 return dict(name=name,frames=list(frames),payload=model.enumeration.fd.coordinator.tombstone_payload(),
  setup=[(0,0,0,0,0),(1,0,2,524288,0)],classification='independent-count-model-control',coverage=[])

class CountBudgetTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.fixture=owner_ready()
  cls.originals=author.originals()
  cls.before={name:identity((ROOT/name).read_bytes()) for name in author.PINS}

 @classmethod
 def tearDownClass(cls):
  assert cls.before=={name:identity((ROOT/name).read_bytes()) for name in author.PINS}

 def isolated_refusal(self,relative,change):
  with tempfile.TemporaryDirectory(prefix='count-budget-source-control-') as name:
   root=Path(name)
   paths=set(author.PINS)|{str(path.relative_to(ROOT)) for path in author.rendered()}
   paths.add('tools/author_ext2_dir_owned_count_budget.py')
   for relative_path in sorted(paths):
    target=root/relative_path;target.parent.mkdir(parents=True,exist_ok=True)
    target.write_bytes((ROOT/relative_path).read_bytes())
   target=root/relative;before=target.read_bytes();after=change(before)
   self.assertNotEqual(before,after);target.write_bytes(after)
   module=types.ModuleType('isolated_count_budget_control')
   module.__file__=str(root/'tools/author_ext2_dir_owned_count_budget.py')
   code=Path(module.__file__).read_bytes()
   exec(compile(code,module.__file__,'exec'),module.__dict__)
   with self.assertRaises(ValueError) as error:module.check()
   OBSERVATIONS.append(dict(control=self.id(),path=relative,before=identity(before),after=identity(after),
    refusal=str(error.exception),mode='private-source-copy',actual_native_calls=0))

 def test_complete_hia_inverse(self):
  raw=author.SOURCE.read_bytes();original=self.originals[author.BASE_SOURCE]
  self.assertEqual(author.inverse_source(raw),original)
  self.assertEqual(len(author.functions(raw)),34)
  self.assertEqual(len(author.functions(original)),34)
  for name,before in author.functions(original).items():
   if name not in ('native_ext2_dir_owned_begin','native_ext2_dir_owned_copy','doc_equal'):
    self.assertEqual(author.functions(raw)[name],before)

 def test_complete_support_and_reference_inverse(self):
  self.assertEqual(author.apply_edits(author.SUPPORT.read_bytes(),author.SUPPORT_EDITS,True),self.originals[author.BASE_SUPPORT])
  self.assertEqual(author.apply_edits(author.REFERENCE.read_bytes(),author.REFERENCE_EDITS,True),self.originals[author.BASE_REFERENCE])

 def test_complete_candidate_source_gate(self):
  abi=author.check()
  self.assertEqual(abi['count_budget']['request_count_bytes_verified'],[40,48])
  self.assertFalse(abi['workspace_327_tail_used'])
  self.assertEqual(abi['exports'],['native_ext2_dir_owned_count_budget_begin','native_ext2_dir_owned_count_budget_copy'])

 def test_export_change_refused(self):
  self.isolated_refusal('src/ext2_dir_owned_count_budget.hepta',
   lambda raw:raw.replace(b'exports(native_ext2_dir_owned_count_budget_begin,',b'exports(other_begin,',1))

 def test_unrelated_body_change_refused(self):
  def change(raw):
   body=author.functions(raw)['doc_shape']
   new=body.replace(b'{"value":160}',b'{"value":161}',1)
   self.assertNotEqual(new,body)
   return raw.replace(body,new,1)
  self.isolated_refusal('src/ext2_dir_owned_count_budget.hepta',change)

 def test_original_pin_change_refused(self):
  self.isolated_refusal(author.BASE_SOURCE,lambda raw:raw+b'\n')

 def test_budget_formula_change_refused(self):
  self.isolated_refusal('src/ext2_dir_owned_count_budget.hepta',lambda raw:raw.replace(
   b'budget_begin_limit:u64 = const() {"value":4096}',b'budget_begin_limit:u64 = const() {"value":4095}',1))

 def test_independent_signed_count_vectors(self):
  for raw,budget in COUNTS:
   with self.subTest(count=raw):
    self.assertEqual(model.effective_budget(raw),budget)
    OBSERVATIONS.append(dict(control='signed-count-vector',raw_count=raw,budget=budget,mode='model-only'))

 def test_capture_keeps_all_raw_and_saved_bits(self):
  image,payload,owners,owner,system=self.fixture
  for count,budget in COUNTS:
   with self.subTest(count=count):
    raw=model.raw_frame(number=(0xfeed<<32)|217,descriptor=(0x1234<<32),count=count)
    action,after_raw,after_system,after_owner=model.begin(raw,system,owner)
    self.assertEqual(action,model.NEED_PROBE);self.assertEqual(after_raw,raw)
    self.assertEqual(after_system[model.RAW_SNAPSHOT:model.RAW_SNAPSHOT+160],raw)
    self.assertEqual(after_system[model.SAVED:model.SAVED+128],model.saved_frame(raw))
    expected=bytearray(model.saved_frame(raw));model.put(expected,0,217);model.put(expected,40,budget)
    self.assertEqual(after_owner[:128],expected);self.assertEqual(after_owner[128:],owner[128:])
    self.assertEqual(model.get(after_system,model.SAVED+40),count)

 def test_valid_large_counts_use_same_small_directory_batch(self):
  owners=self.fixture[2]
  baseline=model.scenario(spec('baseline',[model.raw_frame(count=4096)]),owners=owners)
  for count in (4097,8192,2147483647,(1<<32)+4096,(1<<32)+4097):
   with self.subTest(count=count):
    row=model.scenario(spec('large',[model.raw_frame(count=count)]),owners=owners)
    self.assertEqual(row['pages'],baseline['pages'])
    self.assertEqual(row['transactions'][0]['raw_result'],80)
    self.assertEqual(row['transactions'][0]['cursor'],2048)
    self.assertEqual(model.get(row['owner'],40),4096)
    self.assertEqual(model.enumeration.pget(row['owner'],'raw_original_count'),4096)
    self.assertEqual(model.get(row['system'],model.SAVED+40),count)
    OBSERVATIONS.append(dict(control='small-directory-valid-large-count',raw_count=count,budget=4096,
     result=80,cursor=2048,mode='model-only'))

 def test_zero_negative_budget_eof_and_invalid_descriptor_order(self):
  owners=self.fixture[2]
  for count in (0,2147483648,4294967295,1<<32,(1<<64)-1):
   with self.subTest(count=count):
    row=model.scenario(spec('zero',[model.raw_frame(address=model.MASK,count=count)]),owners=owners)
    tx=row['transactions'][0]
    self.assertEqual((tx['action'],tx['raw_result'],tx['cursor']),(model.COMPLETE,model.unsigned(-22),12))
    self.assertEqual([event['operation'] for event in tx['events']],['publication'])
    self.assertEqual(row['pages'],row['initial_pages'])
    eof=model.scenario(spec('eof',[model.raw_frame(),model.raw_frame(address=0,count=count)]),owners=owners)
    self.assertEqual((eof['transactions'][1]['raw_result'],eof['transactions'][1]['cursor']),(0,2048))
    self.assertEqual([event['operation'] for event in eof['transactions'][1]['events']],['publication'])
    bad=model.scenario(spec('badfd',[model.raw_frame(descriptor=7,address=0,count=count)]),owners=owners)
    self.assertEqual((bad['transactions'][0]['raw_result'],bad['transactions'][0]['cursor']),(model.unsigned(-9),0))
    self.assertEqual([event['operation'] for event in bad['transactions'][0]['events']],['publication'])
    OBSERVATIONS.append(dict(control='zero-negative-eof-badfd-order',raw_count=count,budget=0,
     first_live_cursor=12,eof_cursor=2048,mode='model-only'))

 def test_full_request_count_and_snapshots_cannot_be_rebound(self):
  image,payload,owners,owner,system=self.fixture
  original=model.raw_frame(count=(1<<32)+4097)
  action,raw,system,owner=model.begin(original,system,owner);self.assertEqual(action,model.NEED_PROBE)
  action,owner,system=model.enumeration.probe(image,owner,system,linear_return=len(payload),linear_payload=payload)
  self.assertEqual(action,1);self.assertTrue(model._binding(raw,system,owner))
  cases=[]
  for label,target,offset in (
   ('raw-high-count','raw',92),('saved-high-count','system',model.SAVED+44),
   ('snapshot-high-count','system',model.RAW_SNAPSHOT+92),
   ('owner-high-count','owner',44),('owner-low-budget','owner',40),
   ('enum-request-count','owner',model.enumeration.PROTOCOL+192+40),
   ('enum-original-budget','owner',model.enumeration.PROTOCOL+160)):
   roots={'raw':bytearray(raw),'system':bytearray(system),'owner':bytearray(owner)}
   roots[target][offset]^=1
   memory=model.physical_pages(owners);before=(bytes(roots['raw']),bytes(roots['system']),bytes(roots['owner']),memory)
   result=model.copy(*before)
   self.assertEqual(result[0],model.unsigned(-22),label)
   self.assertEqual(result[1:5],before,label);self.assertEqual(result[5],[],label)
   OBSERVATIONS.append(dict(control=label,mode='model-binding-refusal',result=result[0],all_roots_unchanged=True))

 def test_positive_budget_fault_replay_preserves_original_count(self):
  count=(1<<32)+4097;owners=self.fixture[2]
  row=model.scenario(spec('large-NUL-fault',[model.raw_frame(address=0x40008000-20,count=count)]),owners=owners)
  tx=row['transactions'][0]
  self.assertEqual((tx['raw_result'],tx['cursor']),(model.unsigned(-14),12))
  self.assertEqual(model.get(row['owner'],40),4096)
  self.assertEqual(model.enumeration.pget(row['owner'],'raw_original_count'),4096)
  self.assertEqual(model.get(row['system'],model.SAVED+40),count)
  self.assertEqual(model.get(row['system'],model.RAW_SNAPSHOT+88),count)

 def test_complete_inherited_independent_model(self):
  global MODEL_REPORT
  MODEL_REPORT=model.self_check()
  self.assertEqual(MODEL_REPORT['status'],'PASS')
  self.assertEqual(MODEL_REPORT['actual_compiler_invocations'],0)
  self.assertEqual(MODEL_REPORT['actual_native_calls'],0)
  self.assertEqual(MODEL_REPORT['actual_guest_executions'],0)

if __name__=='__main__':
 import argparse
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path);args=parser.parse_args()
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CountBudgetTests))
 report=dict(schema='heptakernel.ext2-dir-owned-count-budget-controls.v1',status='PASS' if result.wasSuccessful() else 'FAIL',
  tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),counts=list(COUNTS),
  observations=OBSERVATIONS,inherited_model=MODEL_REPORT,actual_compilations=0,actual_native_calls=0,
  actual_privileged_calls=0,guest_executions=0)
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open('x') as stream:json.dump(report,stream,indent=2,sort_keys=True);stream.write('\n')
 raise SystemExit(0 if result.wasSuccessful() else 1)
