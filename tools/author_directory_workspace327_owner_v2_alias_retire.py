#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the separate owner-v2 five-alias retirement transition."""
from __future__ import annotations
import argparse,hashlib,json,re,sys,textwrap
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/directory_workspace327_owner_v2_alias_retire.hepta'
ABI=ROOT/'compatibility/directory-workspace327-owner-v2-alias-retire-abi.json'
ACTIVATION=ROOT/'src/directory_workspace327_activation.hepta'
PINS={'src/directory_workspace327_activation.hepta': (13896, 'ea79ca4c776880703d83c3788b8998c6df4801639e3b7c20cdffadccab497983', 'f2421745ac00c651d8d457da2669a4890431575f'), 'compatibility/directory-workspace327-activation-abi.json': (12238, '9bdcc8da8e2afdb7d54baa470ac20cae1076b3a5acbc6f8455e233f96e49f147', '46eb7bfefb911c117a8f97459871eea5c6d227bf'), 'src/default_task_domain_owner_v2.hepta': (71384, '393f2ec0923032c30679b03d4ed69e4aff86f5eeab73721b116f532066d4b18a', '270784cd01bd101c4e956a35be3cba081d08eb11'), 'compatibility/default-task-domain-owner-v2-abi.json': (4611, '8d70a02b18e9a5b53288d94de9fe867960b551b298c66336cb322be838dcefdb', 'a574a9cfcbed106bb37ad19deb2877a665d88de3'), 'src/default_task_domain_paging.hepta': (26424, '4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f', '0575901916937f1d00ed86f060ea5652095412a1'), 'compatibility/default-task-domain-paging-abi.json': (25625, '1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854', 'a9259a2e9dc7020c66acae3e3c9b7afe0255b3ba'), 'src/directory_workspace327_retirement.hepta': (31621, '551d9b3dedf0aa4c4fc5ac272ca5cb67cd0fa6a114e6f600621d14c2c7e66b55', 'b4ec6bfc8c6a164b11154f320586475fa7ba99b1'), 'compatibility/directory-workspace327-retirement-abi.json': (17060, 'b12f5458248a60f5db6ce855b2302a0afdce824b99efeabf53784be4fc3dbe77', '960801ddb78fbc0987544b229b9a201290230298')}
BASE_NAMES=('f0','dwa327_extent','dwa327_disjoint','dwa327_geometry','dwa327_mode',
 'dwa327_load','dwa327_parent','dwa327_parents','dwa327_leaf','dwa327_same_current',
 'dwa327_workspace_word','dwa327_fixed_absent','dwa327_tables','dwa327_reload',
 'dwa327_rollback','dwa327_install')
KEPT=('extent','disjoint','geometry','mode','load','parent','parents','leaf','same_current','reload')
READ='privilege,read,trap'
ATOMIC='privilege,atomic,read,write,trap'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def require(ok,message):
 if not ok:raise ValueError(message)
def functions(source):
 rows=list(re.finditer(r'(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n',source))
 names=[m.group(1) for m in rows]
 require(names==re.findall(r'(?m)^fn ([A-Za-z0-9_]+)\(',source) and len(names)==len(set(names)),'Function inventory')
 return {m.group(1):m.group(0) for m in rows}
def rename(source,inverse=False):
 old,new=('d327ar_','dwa327_') if inverse else ('dwa327_','d327ar_')
 return re.sub(r'\b'+old+r'([A-Za-z0-9_]+)',lambda match:new+match.group(1),source)
def inputs():
 result=[]
 for path,(size,digest,blob) in PINS.items():
  raw=(ROOT/path).read_bytes()
  require((len(raw),sha(raw))==(size,digest),'Pinned source differs: '+path)
  require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob,'Published Git blob differs: '+path)
  result.append(dict(path=path,bytes=size,sha256=digest,git_blob=blob))
 return result
def fn(name,params,result,effects,body):
 return 'fn '+name+'('+params+') -> ('+result+') effects('+effects+') entry(start)\n'+textwrap.dedent(body).strip()+'\nend\n'
def replacement(source,old,new):
 require(source.count(old)==1 and old!=new,'Unique complete replacement')
 return source.replace(old,new,1)

ENTRY_OLD='''  branch admitted install(tr) refused(checked)
block install(ir:u64)
  installed:u64 = call(ir) {"function":"dwa327_install"}
'''
ENTRY_NEW='''  branch admitted current(tr,tb,tc) refused(checked)
block current(cr:u64,cb:u64,cc:u64)
  commit_root:u64 = x86.cr3.read()
  still_current:bool = compare.eq(commit_root,cr)
  branch still_current install(cr,cb,cc) stale()
block install(ir:u64,ib:u64,ic:u64)
  installed:u64 = call(ir,ib,ic) {"function":"dwa327_install"}
'''
TARGET_OLD='''  empty:u64 = const() {"value":0}
  was_absent:bool = compare.eq(to,empty)
  wanted:u64 = call(ti) {"function":"dwa327_workspace_word"}
  is_mapping:bool = compare.eq(tn,wanted)
  target_ok:bool = bool.and(was_absent,is_mapping)
'''
TARGET_NEW='''  empty:u64 = const() {"value":0}
  was_alias:bool = call(to) {"function":"dwa327_alias_word"}
  is_absent:bool = compare.eq(tn,empty)
  target_ok:bool = bool.and(was_alias,is_absent)
'''
TABLE_EDITS=(
 ('  first:u64 = const() {"value":1568}\n','  first:u64 = const() {"value":1552}\n'),
 ('  after:u64 = const() {"value":1895}\n','  after:u64 = const() {"value":1557}\n'),
 (TARGET_OLD,TARGET_NEW),
 ('  is_absent:bool = compare.eq(ko,z)\n','  retained_absent:bool = compare.eq(ko,z)\n'),
 ('  retired:bool = bool.or(not_required,is_absent)\n','  retired:bool = bool.or(not_required,retained_absent)\n'))

def inherited():
 inputs();raw=ACTIVATION.read_text();bodies=functions(raw)
 require(tuple(bodies)==BASE_NAMES,'Complete original activation inventory')
 result=[];proof=[]
 for name in KEPT:
  original=bodies['dwa327_'+name];derived=rename(original)
  require(rename(derived,True)==original,'Whole helper inverse')
  result.append(derived);proof.append(dict(original='dwa327_'+name,derived='d327ar_'+name,
   original_sha256=sha(original.encode()),derived_sha256=sha(derived.encode()),complete_inverse_equal=True))
 entry=rename(replacement(bodies['f0'],ENTRY_OLD,ENTRY_NEW))
 require(replacement(rename(entry,True),ENTRY_NEW,ENTRY_OLD)==bodies['f0'],'Complete entry inverse')
 table=bodies['dwa327_tables']
 for old,new in TABLE_EDITS:table=replacement(table,old,new)
 table=rename(table);restored=rename(table,True)
 for old,new in reversed(TABLE_EDITS):restored=replacement(restored,new,old)
 require(restored==bodies['dwa327_tables'],'Complete table preflight inverse')
 changes=dict(entry=dict(complete_inverse_equal=True,original_sha256=sha(bodies['f0'].encode()),
  derived_sha256=sha(entry.encode()),changes=['Carry both protected references into install','Recheck actual CR3 immediately before entering commit']),
  table=dict(complete_inverse_equal=True,original_sha256=sha(bodies['dwa327_tables'].encode()),
   derived_sha256=sha(table.encode()),changes=['Target words 1552..1556','Require an admitted supervisor loader leaf before and zero candidate','Rename retained-branch result and its sole use to keep SSA definitions unique']))
 return entry,result,table,proof,changes

def fresh_functions():
 result=[]
 result.append(fn('d327ar_alias_word','value:u64','bool','',r'''
 block start(value:u64)
   frame_mask:u64 = const() {"value":4503599627366400}
   without_ad:u64 = const() {"value":18446744073709551519}
   flags:u64 = const() {"value":9223372036854775811}
   pool_first:u64 = const() {"value":12587008}
   pool_after:u64 = const() {"value":67108864}
   frame:u64 = bit.and(value,frame_mask)
   clean:u64 = bit.and(value,without_ad)
   wanted:u64 = bit.or(frame,flags)
   exact_flags:bool = compare.eq(clean,wanted)
   low:bool = compare.ge(frame,pool_first)
   high:bool = compare.lt(frame,pool_after)
   bounded:bool = bool.and(low,high)
   valid:bool = bool.and(exact_flags,bounded)
   ret(valid)
 '''))
 result.append(fn('d327ar_fixed_absent','index:u64','bool','',r'''
 block start(index:u64)
   first:u64 = const() {"value":1567}
   after:u64 = const() {"value":1896}
   low:bool = compare.ge(index,first)
   high:bool = compare.lt(index,after)
   absent:bool = bool.and(low,high)
   ret(absent)
 '''))
 result.append(fn('d327ar_post','root:u64,candidate:u64','bool',READ,r'''
 block start(root:u64,candidate:u64)
   zero:u64 = const() {"value":0}
   jump loop(root,candidate,zero)
 block loop(lr:u64,lc:u64,index:u64)
   total:u64 = const() {"value":3072}
   more:bool = compare.lt(index,total)
   branch more inspect(lr,lc,index) active(lr)
 block inspect(ir:u64,ic:u64,ii:u64)
   actual:u64 = call(ir,ii) {"function":"d327ar_load"}
   expected:u64 = call(ic,ii) {"function":"d327ar_load"}
   same:bool = call(actual,expected,ii) {"function":"d327ar_same_current"}
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ii,one)
   branch same loop(ir,ic,next) no()
 block active(ar:u64)
   observed:u64 = x86.cr3.read()
   current:bool = compare.eq(observed,ar)
   ret(current)
 block no()
   refused:bool = const() {"value":false}
   ret(refused)
 '''))
 result.append(fn('d327ar_install','root:u64,before:u64,candidate:u64','u64',ATOMIC,r'''
 block start(root:u64,before:u64,candidate:u64)
   first:u64 = const() {"value":1552}
   jump loop(root,before,candidate,first)
 block loop(lr:u64,lb:u64,lc:u64,index:u64)
   after:u64 = const() {"value":1557}
   more:bool = compare.lt(index,after)
   branch more observe(lr,lb,lc,index) flush(lr,lc)
 block observe(oroot:u64,ob:u64,oc:u64,oi:u64)
   actual:u64 = call(oroot,oi) {"function":"d327ar_load"}
   reference:u64 = call(ob,oi) {"function":"d327ar_load"}
   monotone:bool = call(actual,reference,oi) {"function":"d327ar_same_current"}
   reference_valid:bool = call(reference) {"function":"d327ar_alias_word"}
   ready:bool = bool.and(monotone,reference_valid)
   branch ready exchange(oroot,ob,oc,oi,actual) poison(oroot)
 block exchange(er:u64,eb:u64,ec:u64,ei:u64,expected:u64)
   eight:u64 = const() {"value":8}
   offset:u64 = int.mul.wrap(ei,eight)
   address:u64 = int.add.wrap(er,offset)
   zero:u64 = const() {"value":0}
   observed:u64 = x86.atomic.cmpxchg64(address,expected,zero)
   committed:bool = compare.eq(observed,expected)
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ei,one)
   branch committed loop(er,eb,ec,next) poison(er)
 block flush(fr:u64,fc:u64)
   reloaded:bool = call(fr) {"function":"d327ar_reload"}
   branch reloaded verify(fr,fc) failed()
 block verify(vr:u64,vc:u64)
   complete:bool = call(vr,vc) {"function":"d327ar_post"}
   branch complete done() poison(vr)
 block poison(pr:u64)
   ignored_reload:bool = call(pr) {"function":"d327ar_reload"}
   jump failed()
 block failed()
   poisoned:u64 = const() {"value":13}
   ret(poisoned)
 block done()
   success:u64 = const() {"value":0}
   ret(success)
 '''))
 return result

def render():
 entry,kept,table,proof,changes=inherited()
 source='hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
 source+=''.join([entry,*kept,table,*fresh_functions()])
 bodies=functions(source);calls=set(re.findall(r'\{"function":"([^"]+)"\}',source))
 require(len(bodies)==16 and calls<=set(bodies),'Complete closed 16-function graph')
 require(source.count('x86.atomic.cmpxchg64(')==1,'One audited CAS site')
 require('rollback' not in source and 'x86.mmio.write' not in source,'No unsafe alias restoration or unrelated writes')
 return source,proof,changes

def contract(source,proof,changes):
 return dict(schema='heptakernel.directory-workspace327-owner-v2-alias-retire-abi.v1',
  source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source.encode()),source_sha256=sha(source.encode()),
  profile='hepta.hia.program.kernel-tlb.v1',export='f0',imports=[],
  parameters=['root:u64','protected_before:u64','protected_candidate:u64','resident_end:u64'],
  result='u64 status',effects=ATOMIC.split(','),
  statuses={'success':0,'invalid_geometry_or_mode':6,'stale_active_root_or_current_table':9,
   'candidate_or_reference_mismatch':10,'poisoned_commit':13,'interrupts_enabled':16},
  geometry=dict(each_table_bytes=24576,table_words=3072,alignment=4096,
   resident_minimum=4194304,resident_end_maximum=6152192,
   all_three_extents_pairwise_disjoint=True,loader_alias_words=[1552,1557],
   workspace_and_guards_must_be_absent_words=[1567,1896],workspace_pages=327,
   workspace_bytes=1339392,logical_owner_bytes=1336192,tail_bytes=3200,
   loader_frame_pool=[12587008,67108864]),
  admission=dict(if_clear=True,original_mode_check=True,actual_cr3_equals_root=True,
   six_actual_parent_links=True,all3072_actual_before_candidate_words=True,
   monotone_accessed_dirty_relation=True,candidate_changes_exactly_five_aliases_to_zero=True,
   alias_flags_exact_supervisor_rw_nx_except_ad=True,final_cr3_check_before_commit=True),
  commit=dict(expected_cas_value='actual word loaded immediately before CAS and revalidated against protected before',
   replacement=0,cas_targets_exactly_five_aligned_alias_words=True,successful_prefix_may_remain_retired_on_failure=True,
   no_rollback_or_reinstallation_of_aliases=True,cr3_reload_on_commit_and_poison=True,
   complete3072_word_candidate_postcheck=True,postcheck_cr3_equals_root=True,
   statuses6_9_10_16_before_commit_do_not_write=True,
   status13_requires_fail_stop_and_forbids_phase_advance_activation_or_lease=True,
   payload_writes=0,workspace_mapping_installations=0,owner_or_claim_record_writes=0),
  provenance=dict(unchanged_activation_helpers=proof,complete_derived_function_inverses=changes,
   frozen_inputs=inputs(),whole_function_inventory=16,complete_retained_helpers=10,
   owner_v2_format='HKDDOM01',legacy_HKUSR001_claim_synthesized=False,
   owner_v2_record_revalidated_inside_this_entry=False,
   reference_qualification_inferred_from_numeric_pointer=False),
  caller_preconditions=[
   'Both domain-owner v2 records, the paired claim, original paging references and the 327 mapping/retirement input are completely qualified by the bound ordinary graph.',
   'The protected before image is the exact admitted pre-retirement table for this root and domain slot; the candidate changes only its five loader aliases to zero.',
   'All three numeric ranges denote real owned resident storage, remain identity mapped, and are disjoint from executable text, all live stacks and other protected state.',
   'The before and candidate images are immutable throughout the call and cannot be selected or rewritten by an untrusted caller.',
   'Exclusive BSP authority excludes SMP, NMI and other mutation of page tables, references and CR3; IF clear alone is insufficient.',
   'Each root is made actually active before its own call; both roots must independently succeed before the ordinary phase-1 proposal or either workspace activation is adopted.',
   'Status 13 is terminal for this candidate: an arbitrary successful prefix can already be absent; no rollback or retry is treated as full retirement.',
   'A complete new guest/caller stack and executable binding are required; earlier 63808 or 65200 standalone bounds do not qualify this privileged caller.',
   'The initial claim alone zeros the complete workspace. This transition preserves all payload and tail bytes and does not establish default system/image lifetimes.'],
  scope=dict(actual_privileged_execution_qualified=False,guest_executions=0,
   default_runtime_adopted=False,full_linux_acceptance='HOLD'))
def expected():
 source,proof,changes=render()
 return source,contract(source,proof,changes)
def verify_bytes(source,abi):
 wanted,contract_value=expected()
 require(source==wanted,'Alias-retire source differs')
 require(abi==contract_value,'Alias-retire ABI differs')
 return contract_value
def check():return verify_bytes(SOURCE.read_text(),json.loads(ABI.read_bytes()))
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true')
 args=parser.parse_args()
 if args.check:result=check()
 else:
  source,result=expected();SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
  SOURCE.write_text(source);ABI.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');check()
 print(json.dumps(dict(status='PASS',source_bytes=result['source_bytes'],source_sha256=result['source_sha256'],
  complete_retained_helpers=10,complete_derived_function_inverses=2,
  new_hia_compiler_processes=0,new_privileged_calls=0,new_guest_executions=0),sort_keys=True))
if __name__=='__main__':main()
