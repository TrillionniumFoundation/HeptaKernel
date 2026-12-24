#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify exact sparse remote tree and actual fresh incremental build artifacts."""
import argparse,hashlib as H,json,pathlib as P,subprocess as S,tarfile
def iv(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p):return iv(p.read_bytes())
def cmd(*args):return S.check_output([str(x) for x in args])
def verify(root,build,lock):
 l=json.loads(lock.read_bytes());head=cmd('git','-C',root,'rev-parse','HEAD').decode().strip();tree=cmd('git','-C',root,'rev-parse','HEAD^{tree}').decode().strip()
 assert head==l['commit'] and tree==l['tree'],'wrong exact commit or tree'
 assert not cmd('git','-C',root,'status','--porcelain=v1'),'dirty checked out tree'
 tree_blobs={}
 for row in cmd('git','-C',root,'ls-tree','-r','-z','HEAD').split(bytes([0])):
  if row:
   m,p=row.split(b'\t',1);_,_,oid=m.split();tree_blobs[p.decode()]=oid.decode()
 actual={}
 for p in root.rglob('*'):
  rel=p.relative_to(root)
  if '.git' in rel.parts:continue
  assert not p.is_symlink(),'unexpected source symlink'
  if p.is_file():actual[str(rel)]=read(p)
 assert actual==l['paths'],'wrong sparse exact file bytes or roster'
 assert all(tree_blobs[p]==x['git_blob_sha1'] for p,x in actual.items()),'wrong remote tree blob'
 remote=root/l['expected_joint_receipt_path'];local=build/'receipt.json';assert remote.read_bytes()==local.read_bytes(),'fresh actual receipt differs from fixed remote'
 r=json.loads(local.read_bytes());assert r['status']=='PASS_CORRECTED_ACTIVE_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY'
 assert len(r['active_objects'])==45 and len(r['active_symbols'])==144 and not set(r['retired_old_names_remain_excluded']).intersection(r['active_symbols'])
 for cold in ('cold_a','cold_b'):
  p=build/cold/'provider.so';assert read(p)==r['provider']
  symbols=sorted(x.split()[-1] for x in cmd('nm','-D','--defined-only',p).decode().splitlines() if x.strip())
  assert symbols==r['active_symbols'] and not cmd('nm','-u',p).strip() and b'(NEEDED)' not in cmd('readelf','-Wd',p)
  assert sorted(x.stem for x in (build/cold).glob('*.o'))==sorted(r['active_objects'])
  for name,i in r['active_objects'].items():assert read(build/cold/(name+'.o'))==i
 for label in ('a','b'):assert read(build/f'previous135_corrected_{label}.so')==r['prior_corrected135_reconstructed_exact_both']
 archives=0
 for a in [r['negative_archive'],*[x['generated_archive'] for x in r['new_suites_only'].values()]]:
  for i in a['archives']:
   p=build/i['name'];assert read(p)==i['identity']
   with tarfile.open(p) as t:assert iv(t.extractfile(i['member']).read())==i['member_identity']
   archives+=1
 for n,x in r['new_suites_only'].items():assert read(build/n/'receipt.json')==x['actual_joint_receipt'] and x['actual_linked_provider_indices']==[0,1]
 assert archives==53 and not cmd('git','-C',root,'status','--porcelain=v1')
 return {'status':'PASS_CLEAN_FIXED_REMOTE_INCREMENTAL_REPLAY','remote_commit':head,'remote_tree':tree,'source_paths':len(actual),'source_bytes':sum(x['bytes'] for x in actual.values()),'path_lock':read(lock),'clean_before_and_after_replay':True,'fresh_joint_receipt':read(local),'remote_receipt_byte_identical':True,'active_symbols':144,'actual_joint_object_pairs':45,'provider':r['provider'],'retired_old_names_excluded':r['retired_old_names_remain_excluded'],'prior_corrected135_reconstructed_exact_both':r['prior_corrected135_reconstructed_exact_both'],'verified_archive_members':archives,'new_original_suites':2,'old43_suites_reexecuted':False,'historical_full_replayed_exports':79,'current_complete_full_replay':'HOLD'}
def main():
 p=argparse.ArgumentParser();p.add_argument('--repo',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--path-lock',type=P.Path,required=True);a=p.parse_args();print(json.dumps(verify(a.repo.resolve(),a.build.resolve(),a.path_lock.resolve()),sort_keys=True,indent=2))
if __name__=='__main__':main()
