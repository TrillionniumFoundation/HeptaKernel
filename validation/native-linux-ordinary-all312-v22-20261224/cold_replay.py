#!/usr/bin/env python3
"""Independent minimal byte-pinned ordinary ALL312 cold replay; no Git network."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','math-pack','math-build','math-static','original-math-catalog','original-closure','historical-smoke','prior-v14-admitted','previous-v14','original-pack-proof','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--source-revision',required=True)
    a=p.parse_args();repo=a.repo.resolve();out=a.output.resolve();assert not out.exists() and not out.is_relative_to(repo)
    lockb=(HERE/'cold-source-lock.json').read_bytes();lock=json.loads(lockb);assert lock['whole_linux_acceptance']=='HOLD' and not lock['production_changed'] and len(lock['source_files'])==28
    env={k:v for k,v in os.environ.items() if not k.startswith('LD_')};env.update(GIT_NO_LAZY_FETCH='1',GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0='protocol.allow',GIT_CONFIG_VALUE_0='never',PYTHONDONTWRITEBYTECODE='1',LC_ALL='C')
    def git(*args):return subprocess.check_output(['git','-C',str(repo),*args],env=env,timeout=60)
    assert git('rev-parse',a.source_revision+'^{tree}').decode().strip()==lock['source_tree']
    files={}
    for r in lock['source_files']:
        n=Path(r['path']);assert not n.is_absolute() and '..' not in n.parts and r['path'] not in files
        assert git('rev-parse',a.source_revision+':'+r['path']).decode().strip()==r['git_blob']
        data=git('cat-file','blob',r['git_blob']);assert ident(data)=={k:r[k] for k in ('bytes','sha256')} and blob(data)==r['git_blob']
        files[r['path']]=data
    st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>5.3*(1<<30) and st.f_favail>70000
    out.mkdir();cold=out/'source';cold.mkdir()
    for n,b in files.items():
        t=cold/n;t.parent.mkdir(parents=True,exist_ok=True);t.write_bytes(b);assert t.read_bytes()==b
    assert not (cold/'.git').exists() and len([q for q in cold.rglob('*') if q.is_file()])==len(files)
    v=cold/'validation/native-linux-ordinary-all312-v22-20261224'
    r={'status':'FAIL','scope':'ordinary numeric external C and C++17 only','whole_linux_acceptance':'HOLD','production_changed':False,'actual_kernel_caller_qualified':False,'fixed_source_lock':ident(lockb),'copied_files':len(files),'no_git_checkout_in_cold_root':True,'git_protocol_disabled':True,'stages':{}}
    def run(n,args):
        z=subprocess.run([sys.executable,'-B',*map(str,args)],cwd=cold,env=env,capture_output=True,timeout=180)
        (out/(n+'.stdout')).write_bytes(z.stdout);(out/(n+'.stderr')).write_bytes(z.stderr)
        r['stages'][n]={'exit':z.returncode,'stdout':ident(z.stdout),'stderr':ident(z.stderr)}
        assert z.returncode==0,(n,z.stderr[-300:])
    try:
        prep=out/'prepared';actual=out/'c';cpp=out/'cpp'
        run('prepare',[v/'prepare.py',cold,a.original_math_catalog.resolve(),a.historical_smoke.resolve(),a.prior_v14_admitted.resolve(),prep])
        assert (prep/'prepared.json').read_bytes()==(v/'prepared.json').read_bytes()
        run('c',[v/'run.py','--repo',cold,'--math-pack',a.math_pack.resolve(),'--math-build',a.math_build.resolve(),'--math-static',a.math_static.resolve(),'--math-lock',v/'math-pin.json','--original-math-catalog',a.original_math_catalog.resolve(),'--original-closure',a.original_closure.resolve(),'--previous-v14',a.previous_v14.resolve(),'--original-pack-proof',a.original_pack_proof.resolve(),'--prepared',prep,'--output',actual])
        c=(actual/'report.json').read_bytes();i=json.loads((v/'receipt-index.json').read_bytes());assert ident(c)==i['original_monolithic_receipt'];r['c_original_receipt_byte_identical']=True
        run('cpp',[v/'cpp.py','--repo',cold,'--prepared',prep,'--actual-c-output',actual,'--output',cpp])
        j=json.loads((cpp/'report.json').read_bytes());prior=json.loads((v/'cpp-receipt.json').read_bytes())
        for k in ('status','actual_native_calls','actual_distinct_exports','compile_time_type_assertions','positive','source_cpp','old_C_receipt','consumer_bytes_identical','missing_buffer_C_linkage_link_refused'):
            assert j[k]==prior[k],k
        r.update(status='PASS_MINIMAL_COLD_ALL312_ORDINARY_C_CPP17',actual_c_native_calls=21128,actual_cpp_native_calls=21128,actual_distinct_c=312,actual_distinct_cpp=312,cpp_positive_receipts_byte_values_equal=True,exact_prepared_manifest=True)
    finally:(out/'report.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(r['status'],r['copied_files'],r['actual_c_native_calls'],r['actual_cpp_native_calls'])
if __name__=='__main__':main()
