#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add one independently supplied anonymous literal value interface to the prior ordinary local object graph."""
import argparse,hashlib,json,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,a,b):assert s.count(a)==1,(a,s.count(a));return s.replace(a,b)
LITERAL='''   # Separate independently supplied literal rows only; never feed a template/writer or codec result to this function.
   literal=f('native_linux_842_literal_data_supplied_v1',[p,u,p,u,p,u]);lg=random.Random(20261224);lr=[]
   for b0 in range(8):
    for il in range(9):
     for ol in range(9):
      for n0 in list(range(1,11))+[127,255]:lr.append((n0,b0,il,ol,lg.randbytes(16),lg.randbytes(8)))
   for n0 in range(1,256):
    for b0,il,ol in [(0,0,0),(7,8,8)]:lr.append((n0,b0,il,ol,lg.randbytes(16),lg.randbytes(8)))
   lrecord=bytearray();lin=bytearray();lcounts={}
   for n0,b0,il,ol,data,initial in lr:
    want,output,scratch,cls,_=lit.expected(data,n0,b0,il,ol,initial);meta=n0|(b0<<8)|(il<<16)|(ol<<24);ip=ctypes.create_string_buffer(data,16);op=ctypes.create_string_buffer(initial,8);sc=ctypes.create_string_buffer(meta.to_bytes(8,'little'),8)
    got=literal(ip,16,op,8,sc,8);assert got==want and ip.raw==data and op.raw==output and sc.raw==scratch
    lin+=struct.pack('<I16s8sQ8s',meta,data,initial,want,output);lrecord+=struct.pack('<Q',got)+op.raw+sc.raw;lcounts[cls]=lcounts.get(cls,0)+1
   assert len(lr)==8286 and sha(lin)=='23c392efcf4cc0cda3299f42b09ee43602bdc82bf6450695e85567e7760261f0'
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();runner=R/'tests/linux_842_joint_values_native_v1.py';prior=R/'validation/native-linux-842-joint-values-v1-20261224/receipt.json';assert sha(runner.read_bytes())=='9318193bfd50c3dc50bc0c04a5c60790a2cc583ed380ccc32cf0da7108243e3e' and sha(prior.read_bytes())=='43e605ed89fdac74a1017ece89d0ec69a4114121b05ac3838de58d79cd842566';old=json.loads(prior.read_bytes());assert old['selected_objects']==old['unique_exports']==4 and old['actual_entry_calls_total']==55836
 cr=R/'validation/native-linux-842-literal-data-siblings-v2-20261225/a.json';assert sha(cr.read_bytes())=='aa39927b939ee402b93ff44414a4646127309dfc85d9a174445af2481990aeba';literal=json.loads(cr.read_bytes());assert literal['source_sha256']=='fbc4508c52e77dea2d41126628d538a3b8dac591b54923b1ee3e3c5f8ff607e8' and literal['object_sha256']=='34426a884168d1bb748db0f662cff6cb3489e12f3f8d88b20005fe196448c074'
 s=runner.read_text();s=rep(s,'import linux_842_next_bits_supplied_native_v1 as nxt','import linux_842_next_bits_supplied_native_v1 as nxt\nimport linux_842_literal_data_supplied_compact_native_v1 as lit');s=rep(s,"sha=base.sha;run=base.run","PINS['linux_842_literal_data_siblings_v2']=('"+literal['source_sha256']+"','"+literal['object_sha256']+"','native-linux-842-literal-data-siblings-v2-20261225/a.json')\nsha=base.sha;run=base.run");s=rep(s,'assert len(symbols)==4','assert len(symbols)==5');s=rep(s,'   # The zero-width writer',LITERAL+'   # The zero-width writer');s=rep(s,"('next_guard.c',24,7)]","('next_guard.c',24,7),('literal_guard.c',18,10)]");s=rep(s,"stack=sm.analyze(so,4);assert stack['engineering_pass']==4","stack=sm.analyze(so,9);assert stack['engineering_pass']==5 and stack['engineering_hold']==0");s=rep(s,"'actual_entry_calls':callcount,","'actual_entry_calls':callcount,'independent_literal_calls':len(lr),'independent_literal_value_transcript_sha256':sha(lrecord),'independent_literal_result_classes':lcounts,");s=rep(s,"'schema':'ordinary-842-joint-values-v1'","'schema':'ordinary-842-joint-independent-literal-v1'");s=rep(s,"'selected_objects':4,'unique_exports':4","'selected_objects':5,'unique_exports':5")
 with tempfile.TemporaryDirectory() as td:
  tmp=Path(td)/'augmented.json';save=sys.argv;sys.argv=[str(runner),'--compiler',str(a.compiler.resolve()),'--report',str(tmp)];exec(compile(s,str(runner),'exec'),{'__name__':'__main__','__file__':str(runner)});sys.argv=save;new=json.loads(tmp.read_bytes())
 assert new['source_roster'][:4]==old['source_roster'] and new['actual_entry_calls_total']==old['actual_entry_calls_total'] and new['selected_objects']==5 and new['unique_exports']==5 and new['selected_typed_imports']==0
 for x,y in zip(old['actual_joint_profiles'],new['actual_joint_profiles']):
  assert x['order']==y['order'] and x['input_output_transcript_sha256']==y['input_output_transcript_sha256'] and x['actual_entry_calls']==y['actual_entry_calls'] and x['actual_guard_profiles']==y['actual_guard_profiles'][:3];assert y['independent_literal_result_classes']==literal['result_classes'] and y['independent_literal_calls']==8286 and y['static_stack']['engineering_pass']==5;assert all(y['static_stack']['entries'][k]['native_SP_excursion_bound']==x['static_stack']['entries'][k]['native_SP_excursion_bound'] for k in x['static_stack']['entries'])
 assert len({x['independent_literal_value_transcript_sha256'] for x in new['actual_joint_profiles']})==1
 new.update({'original_joint_receipt_sha256':sha(prior.read_bytes()),'literal_independent_receipt_sha256':sha(cr.read_bytes()),'original_runner_sha256':sha(runner.read_bytes()),'patched_runner_sha256':sha(s.encode()),'independent_literal_calls_total':sum(x['independent_literal_calls'] for x in new['actual_joint_profiles']),'all_actual_entry_calls_including_independent_literal':sum(x['actual_entry_calls']+x['independent_literal_calls'] for x in new['actual_joint_profiles']),'scope':'Exactly the prior four approved anonymous copied numerical value interfaces plus a separately supplied independent literal projection. No literal input derived from any writer/template or actual compressed stream; the original four-object transcript remains exact and the literal corpus has its own separate transcript. Only known local ordinary object metadata/link and anonymous copied value host guards, no codec/decompressor/dictionary/index, state, files/network/device, security, kernel or production. Original C receipts remain separate.'});a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(new,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':new['status'],'original_calls':new['actual_entry_calls_total'],'independent_literal_calls':new['independent_literal_calls_total'],'guards':new['actual_guard_calls_total'],'exports':5}))
if __name__=='__main__':main()
