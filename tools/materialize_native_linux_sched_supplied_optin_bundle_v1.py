#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline exact-blob materializer for ordinary supplied-value opt-in manifests."""
import argparse,hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path,PurePosixPath
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def check(r,data):
    if (len(data),sha(data),blob(data))!=(r['bytes'],r['sha256'],r['git_blob']):raise ValueError('identity mismatch: '+r['bundle_path'])
def key(x):
    if not isinstance(x,str) or not x or '\\' in x or x.startswith('/') or any(c in ('.','..','') for c in x.split('/')):raise ValueError('invalid bundle path')
    if str(PurePosixPath(x))!=x:raise ValueError('noncanonical bundle path')
    return x
def bundle_files(root):
    if root.is_symlink() or not root.is_dir():raise ValueError('source bundle must be a real directory')
    found={}
    for d,dirs,names in os.walk(root,followlinks=False):
        for n in dirs:
            if (Path(d)/n).is_symlink():raise ValueError('symlink bundle directory')
        for n in names:
            p=Path(d)/n
            if p.is_symlink() or not p.is_file():raise ValueError('nonregular bundle file')
            found[key(str(p.relative_to(root)))]=p
    return found
def materialize(manifest,source_bundles,git_stores,out):
    m=json.loads(manifest.read_text());assert m['deployment'] is False
    rows={}
    for r in m['rows']:
        k=key(r['bundle_path'])
        if k in rows:raise ValueError('duplicate manifest path')
        rows[k]=r
    if not rows:raise ValueError('empty manifest')
    if out.exists() or out.is_symlink():raise ValueError('destination already exists')
    data={}
    for root in source_bundles:
        for k,p in bundle_files(root).items():
            if k not in rows:raise ValueError('unlisted input: '+k)
            z=p.read_bytes();check(rows[k],z)
            if k in data and data[k]!=z:raise ValueError('conflicting verified source bytes')
            data[k]=z
    for k,r in rows.items():
        if k in data:continue
        refs=r.get('provenance',[r])
        found=[]
        for ref in refs:
            store=git_stores.get(ref['repository'])
            if store is None:continue
            if len(r['git_blob'])!=40 or any(c not in '0123456789abcdef' for c in r['git_blob']):raise ValueError('invalid blob identity')
            cmd=['git','-C',str(store),'cat-file','-t',r['git_blob']]
            proc=subprocess.run(cmd,capture_output=True)
            if proc.returncode!=0:continue
            if proc.stdout.strip()!=b'blob':raise ValueError('expected blob object')
            z=subprocess.run(['git','-C',str(store),'cat-file','blob',r['git_blob']],check=True,capture_output=True).stdout
            check(r,z);found.append(z)
        if not found:raise ValueError('missing input: '+k)
        if any(z!=found[0] for z in found):raise ValueError('conflicting object stores')
        data[k]=found[0]
    if set(data)!=set(rows):raise ValueError('incomplete source bundle')
    out.parent.mkdir(parents=True,exist_ok=True)
    staging=Path(tempfile.mkdtemp(prefix='.ordinary-optin-',dir=out.parent))
    try:
        for k,z in data.items():
            p=staging/k;p.parent.mkdir(parents=True,exist_ok=True)
            with p.open('xb') as f:f.write(z)
        assert set(bundle_files(staging))==set(rows)
        for k,r in rows.items():check(r,(staging/k).read_bytes())
        if out.exists() or out.is_symlink():raise ValueError('destination appeared')
        staging.rename(out)
    except BaseException:
        if staging.exists():shutil.rmtree(staging)
        raise
    return len(rows)
def main():
    p=argparse.ArgumentParser();p.add_argument('--manifest',type=Path,required=True);p.add_argument('--from-bundle',type=Path,action='append',default=[]);p.add_argument('--git-store',action='append',default=[],metavar='OWNER/REPO=PATH');p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    stores={}
    for value in a.git_store:
        r,path=value.split('=',1)
        if r in stores:raise ValueError('duplicate object store')
        stores[r]=Path(path)
    n=materialize(a.manifest,a.from_bundle,stores,a.out)
    print(f'PASS: {n} exact source paths; fresh verified destination.')
if __name__=='__main__':main()
