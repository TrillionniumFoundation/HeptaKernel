#!/usr/bin/env python3
"""Read only the exact 91 selected Git source blobs and one fixed external ordinary provider."""
import argparse,hashlib,json,os,pathlib,subprocess,tempfile,shutil
P=pathlib.Path;here=P(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def main():
 a=argparse.ArgumentParser();a.add_argument('--checkout',required=True,type=P);a.add_argument('--external-source',required=True,type=P);a.add_argument('--out',required=True,type=P);x=a.parse_args()
 raw=(here/'source-lock.json').read_bytes();assert blob(raw)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42';lock=json.loads(raw)
 out=x.out.resolve();assert not out.exists() and out.parent.is_dir()
 git=['git','-C',str(x.checkout.resolve())]
 head=lock['remote_commit'];assert subprocess.check_output([*git,'rev-parse',head+'^{tree}'],text=True).strip()==lock['remote_tree']
 rows=lock['source_objects'];paths=[r['source'] for r in rows if not r['external']]
 tree=subprocess.check_output([*git,'ls-tree','-r',head,'--',*paths],text=True)
 ids={l.split('\t')[1]:l.split()[2] for l in tree.splitlines()};assert len(ids)==91
 for r in rows:
  if not r['external']:assert ids[r['source']]==r['source_blob']
 # Read Git objects, never working-tree content. The external provider
 # is independently pinned by original closure. No whole-history checkout.
 stage=P(tempfile.mkdtemp(prefix='.ordinary-sources-',dir=out.parent))
 try:
  for r in rows:
   raw=x.external_source.read_bytes() if r['external'] else subprocess.check_output([*git,'cat-file','blob',r['source_blob']])
   assert blob(raw)==r['source_blob'] and sha(raw)==r['source_sha256'],r['source']
   p=stage/r['source'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
  assert not out.exists();os.rename(stage,out)
  print(json.dumps({'remote_commit':head,'remote_tree':lock['remote_tree'],'remote_selected_blobs_read':91,'external_exact_blob':next(r['source_blob'] for r in rows if r['external']),'source_lock_blob':blob((here/'source-lock.json').read_bytes()),'all_source_sha256_exact':True},sort_keys=True))
 finally:
  if stage.exists():shutil.rmtree(stage)
if __name__=='__main__':main()
