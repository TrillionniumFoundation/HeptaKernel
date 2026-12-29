#!/usr/bin/env python3
"""Confirm actual fresh sparse checkout identity, then replay original archived evidence."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
def raw_git(root,*args):return subprocess.check_output(['git','-C',str(root),*args],env={**os.environ,'GIT_NO_LAZY_FETCH':'1'})
def verify(root,lock):
    if raw_git(root,'rev-parse','HEAD').decode().strip()!=lock['remote_commit'] or raw_git(root,'rev-parse','HEAD^{tree}').decode().strip()!=lock['remote_tree']:raise ValueError('fixed remote commit/tree mismatch')
    if raw_git(root,'status','--porcelain=v1'):raise ValueError('checkout is not clean')
    allrows={}
    for x in raw_git(root,'ls-tree','-rz','HEAD').split(b'\0'):
        if not x:continue
        meta,p=x.split(b'\t',1);mode,typ,oid=meta.decode().split();allrows[p.decode()]=(mode,typ,oid)
    files=[]
    for directory in ('tools','validation'):
        for p in sorted((root/directory).rglob('*')):
            if not p.is_file():continue
            data=p.read_bytes();name=p.relative_to(root).as_posix();entry=allrows[name]
            oid=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            if entry[1]!='blob' or entry[2]!=oid:raise ValueError('physical source blob mismatch: '+name)
            files.append({'path':name,'git_blob':oid,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
    if files!=lock['paths'] or len(files)!=lock['actual_files'] or sum(x['bytes'] for x in files)!=lock['actual_file_bytes']:raise ValueError('remote exact path lock mismatch')
    for args in (['tools/linux_kconfig_evaluated_inventory_r7.py','--validation-root','validation','--expect','validation/linux-kconfig-evaluated-inventory-r7-20261224/report.json'],['validation/linux-kconfig-lexical-residual-classification-20261224/replay.py']):
        subprocess.run(['python3',*args],cwd=root,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},check=True)
    if raw_git(root,'status','--porcelain=v1'):raise ValueError('replay mutated checkout')
    print('PASS clean fixed remote sparse tree:',len(files),'files',lock['actual_file_bytes'],'bytes')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--checkout',type=Path,required=True);p.add_argument('--lock',type=Path,required=True);a=p.parse_args()
    verify(a.checkout.resolve(strict=True),json.loads(a.lock.read_bytes()))
