#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary exact blob materializer controls; only own disposable local object stores."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'));sys.dont_write_bytecode=True
from materialize_native_linux_sched_supplied_optin_bundle_v1 import materialize,check
M=ROOT/'compatibility/native-linux-sched-supplied-statistical-generator-optin-v1.json'
def run(cmd):return subprocess.run([str(x) for x in cmd],check=True,capture_output=True).stdout
def main():
 p=argparse.ArgumentParser();p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
 m=json.loads(M.read_text());rows=m['rows'];stores={}
 for r in rows:
  repo=r['repository']
  if repo not in stores:
   d=b/('store-'+str(len(stores)));run(['git','init','--bare',d]);stores[repo]=d
  src=(a.source_bundle/r['bundle_path']).resolve();check(r,src.read_bytes())
  assert run(['git','-C',stores[repo],'hash-object','-w',src]).decode().strip()==r['git_blob']
 out=b/'materialized-git';n=materialize(M,[],stores,out);assert n==6
 for r in rows:assert (out/r['bundle_path']).read_bytes()==(a.source_bundle/r['bundle_path']).read_bytes()
 out2=b/'materialized-copy';assert materialize(M,[out],{},out2)==n
 def bad(name,manifest,bundles,git_stores):
  d=b/('bad-'+name)
  try:materialize(manifest,bundles,git_stores,d)
  except ValueError:assert not d.exists();return
  raise AssertionError(name+' accepted')
 first=rows[0];p0=first['bundle_path'];z=(a.source_bundle/p0).read_bytes()
 one=b/'one';(one/p0).parent.mkdir(parents=True);(one/p0).write_bytes(z);bad('missing',M,[one],{})
 altered=b/'altered';(altered/p0).parent.mkdir(parents=True);(altered/p0).write_bytes(z+b'x');bad('altered-duplicate',M,[out,altered],{})
 extra=b/'extra';extra.mkdir();(extra/'unlisted').write_bytes(b'ordinary');bad('extra',M,[out,extra],{})
 symlink=b/'symlink';(symlink/p0).parent.mkdir(parents=True);(symlink/p0).symlink_to(out/p0);bad('symlink',M,[out,symlink],{})
 evil=dict(m,rows=[dict(first,bundle_path='../escape')]);ep=b/'evil.json';ep.write_text(json.dumps(evil));bad('traversal',ep,[],{})
 dup=dict(m,rows=rows+[first]);dp=b/'duplicate.json';dp.write_text(json.dumps(dup));bad('duplicate-manifest',dp,[],{})
 empty=b/'empty-store';run(['git','init','--bare',empty]);bad('missing-git-blob',M,[],{r['repository']:empty for r in rows})
 before={r['bundle_path']:(out/r['bundle_path']).read_bytes() for r in rows}
 try:materialize(M,[out],{},out)
 except ValueError:pass
 else:raise AssertionError('existing output accepted')
 assert all((out/k).read_bytes()==v for k,v in before.items())
 result=dict(status='PASS',scope='offline ordinary exact blob bundle materializer; only local disposable stores',manifest_sha256=hashlib.sha256(M.read_bytes()).hexdigest(),git_blob_paths=n,source_bundle_paths=n,local_object_stores=len(stores),negative_controls=['missing','altered-duplicate','extra','symlink','traversal','duplicate-manifest','missing-git-blob','existing-output-preserved'],deployment=False)
 (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
