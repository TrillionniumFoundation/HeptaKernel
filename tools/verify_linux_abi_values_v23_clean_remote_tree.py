#!/usr/bin/env python3
"""Actual fixed clean remote 160-object identity replay, no target C execution."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args],env={**os.environ,'GIT_NO_LAZY_FETCH':'1'})
def paths(root,lock):
    if git(root,'rev-parse','HEAD').decode().strip()!=lock['commit'] or git(root,'rev-parse','HEAD^{tree}').decode().strip()!=lock['tree'] or git(root,'status','--porcelain'):raise ValueError('wrong or unclean fixed candidate')
    tree={}
    for x in git(root,'ls-tree','-rz','HEAD').split(b'\0'):
        if not x:continue
        meta,p=x.split(b'\t',1);mode,typ,oid=meta.decode().split();tree[p.decode()]=(mode,typ,oid)
    actual={}
    for p in sorted(root.rglob('*')):
        if not p.is_file() or '.git' in p.relative_to(root).parts:continue
        n=p.relative_to(root).as_posix();i=ident(p.read_bytes())
        if tree[n][1]!='blob' or tree[n][2]!=i['git_blob_sha1']:raise ValueError('actual remote blob differs')
        actual[n]=i
    if actual!=lock['paths'] or len(actual)!=lock['actual_files'] or sum(x['bytes'] for x in actual.values())!=lock['actual_bytes']:raise ValueError('remote path-lock mismatch')
def run(root,build,compiler,path_lock):
    root=root.resolve(strict=True);compiler=compiler.resolve(strict=True);lock=json.loads(path_lock.read_bytes())
    paths(root,lock)
    sys.path.insert(0,str(root/'tests'))
    import test_linux_abi_values_linked_v1_native as core
    import test_linux_abi_values_linked_v18_light_native as scoped
    import test_linux_abi_values_linked_v17_light_native as bounded
    if core.ROOT!=root:raise ValueError('not importing actual remote source modules')
    l=json.loads((root/'compatibility/linux-abi-values-linked-v23-light-source-lock.json').read_bytes())
    r=json.loads((root/'compatibility/linux-abi-values-linked-v23-light-local-receipt.json').read_bytes())
    if ident((root/'compatibility/linux-abi-values-linked-v23-light-source-lock.json').read_bytes())!=r['source_lock']:raise ValueError('remote joint source lock differs')
    cursor=l
    for v in (22,21,20,19,18,17,16,15,14):
        core.need(ident((root/cursor['previous_lock']).read_bytes())==cursor['previous_lock_identity'] and ident((root/cursor['previous_receipt']).read_bytes())==cursor['previous_receipt_identity'],'historical source/receipt mismatch')
        cursor=json.loads((root/cursor['previous_lock']).read_bytes())
        for n,i in cursor.get('new_input_identities',{}).items():core.need(ident((root/n).read_bytes())==i,'historical new source differs')
    core.repo_verify(root,cursor)
    for n,i in l['new_input_identities'].items():core.need(ident((root/n).read_bytes())==i,'new source differs')
    core.tool(compiler,l['compiler_sha256']);build.mkdir();bounded.guard(build)
    if os.statvfs(build).f_bavail*os.statvfs(build).f_frsize<5.3*1024**3:raise ValueError('incremental resource floor')
    ps=[scoped.provider(build/n,compiler,l) for n in ('cold_a','cold_b')];core.same_provider(*ps)
    for i,pp in enumerate(ps):
        actual={k:ident(v.read_bytes()) for k,v in pp['objects'].items()}
        if actual!=r['active_objects'] or ident(pp['file'].read_bytes())!=r['provider'] or pp['exact_imports']!=r['exact_internal_import_bindings']:raise ValueError('remote physical joint identities differ')
        prior=build/f'previous144_{i}.so';core.link([pp['objects'][u] for u in l['previous_units']],prior);core.check_roster(prior,l['previous_exports'])
        if ident(prior.read_bytes())!=l['previous_provider_identity']:raise ValueError('actual prior144 reconstruction differs')
    bounded.guard(build)
    archives=('native-linux-m68k-compact-time-be-values-v1-20261224','native-linux-padded32-time-le-values-v1-20261224','linux-abi-values-linked-v23-light-20261224','linux-padded32-arm-eabi-reuse-v1-20261224','linux-padded32-riscv32-reuse-v1-20261224')
    observed={}
    for name in archives:
        path=root/'validation'/name/'replay.py'
        stdout=subprocess.check_output(['python3',str(path)],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
        observed[name]=stdout.decode().strip()
    paths(root,lock)
    result={'status':'PASS_CLEAN_REMOTE_PHYSICAL_160_PROVIDER_AND_PRIOR144_PLUS_ARCHIVES','remote_commit':lock['commit'],'remote_tree':lock['tree'],'path_lock':ident(path_lock.read_bytes()),'path_count':lock['actual_files'],'path_bytes':lock['actual_bytes'],'actual_provider':r['provider'],'actual_object_count':len(r['active_objects']),'actual_joint_exports':len(r['active_symbols']),'actual_prior144':l['previous_provider_identity'],'actual_archives_replayed':observed,'two_cold_actual_compiles':True,'clean_after':True,'new_original_target_C_reexecuted':False,'historical_full_current160':'HOLD','physical_target_HIA':'HOLD'}
    (build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--checkout',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--lock',type=Path,required=True);a=p.parse_args()
    run(a.checkout,a.build,a.compiler,a.lock)
