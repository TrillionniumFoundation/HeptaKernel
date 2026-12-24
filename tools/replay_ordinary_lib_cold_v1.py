#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in, isolated exact ordinary graph replay; does not select any production route."""
import argparse,hashlib,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path,PurePosixPath
assert __debug__
HERE=Path(__file__).resolve().parents[1]
MANIFEST=HERE/'compatibility/native-linux-ordinary-optin-cold-v1.json'
REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
COMPILER='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
REF='eecd942a8d6788465b00af479fce656693ca0a1d'
CAP=20*(1<<20)
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def verify(root,manifest):
    assert root.is_dir() and not root.is_symlink()
    expect={}
    for row in manifest['files']:
        p=PurePosixPath(row['path']);assert not p.is_absolute() and str(p)==row['path'] and '..' not in p.parts and p.parts[0] in ('src','tests','compatibility','validation')
        assert str(p) not in expect;expect[str(p)]=row
    actual={}
    for x in root.rglob('*'):
        assert not x.is_symlink(),x
        if x.is_file():actual[x.relative_to(root).as_posix()]=x
        else:assert x.is_dir(),x
    assert set(expect)==set(actual),(set(expect)-set(actual),set(actual)-set(expect))
    for name,p in actual.items():
        raw=p.read_bytes();r=expect[name];assert (len(raw),sha(raw),blob(raw))==(r['bytes'],r['sha256'],r['git_blob']),name
    return sum(row['bytes'] for row in expect.values())
def main():
    p=argparse.ArgumentParser();p.add_argument('--opt-in-ordinary-only',action='store_true',required=True);p.add_argument('--materialized',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    root=a.materialized.absolute();linux=a.linux.resolve();compiler=a.compiler.resolve();assert root.resolve()==root and root!=HERE and HERE not in root.parents and root not in HERE.parents
    receipt=a.receipt.resolve();assert root not in receipt.parents and receipt!=root
    manifest=json.loads(MANIFEST.read_text());assert manifest['remote_commit']==REF and manifest['repository']=='TrillionniumFoundation/HeptaKernel';assert len(manifest['files'])==29
    assert sha(compiler.read_bytes())==COMPILER;assert subprocess.check_output(['git','-C',str(linux),'rev-parse','HEAD']).decode().strip()==REV
    assert shutil.disk_usage(root).free>=5*(1<<30)+CAP and os.statvfs(root).f_favail>=70000+300
    size=verify(root,manifest);assert size==346142
    runs=[];negatives=[]
    def expect_reject(path,reason):
        try:verify(path,manifest)
        except AssertionError:negatives.append(reason)
        else:raise AssertionError(reason)
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp);negative=work/'negative';shutil.copytree(root,negative)
        example=negative/manifest['files'][0]['path'];old=example.read_bytes();example.write_bytes(old+b'\n');expect_reject(negative,'changed source bytes');example.write_bytes(old)
        example.unlink();expect_reject(negative,'missing allowlisted source');example.write_bytes(old)
        extra=negative/'unexpected.txt';extra.write_bytes(b'x');expect_reject(negative,'unexpected extra source');extra.unlink()
        example.unlink();example.symlink_to(root/manifest['files'][0]['path']);expect_reject(negative,'symlink to valid source');example.unlink();example.write_bytes(old);verify(negative,manifest);shutil.rmtree(negative)
        # Exact original ordinary shared runner entries, never dynamically choose command/route.
        for tag,script,old,special in (
            ('count_argc','tests/linux_count_argc_values_native_v1.py','validation/native-linux-count-argc-values-v1-20261224/report.json',('valid_rows','adapter_unterminated_or_oversized_refusals','wrong_space_transition_compiled_negative')),
            ('euc_jp_finite','tests/linux_nls_euc_jp_finite_native_v1.py','validation/native-linux-nls-euc-jp-finite-values-v1-20261224/report.json',('valid_rows','unsupported_refusals','missing_view_refusals','kana_bound1_partial_writes','compiled_wrong_ss2_negative','cp932_original_tu_sha256')),
        ):
            output=work/(tag+'.json');env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME','PYTHONSTARTUP')};env['PYTHONNOUSERSITE']='1';env['PYTHONDONTWRITEBYTECODE']='1'
            proc=subprocess.run([sys.executable,'-B',str(root/script),'--linux',str(linux),'--compiler',str(compiler),'--report',str(output)],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
            assert proc.returncode==0,(tag,proc.returncode,proc.stderr.decode())
            current=json.loads(output.read_text());historical=json.loads((root/old).read_text())
            keys=('status','scope','linux_revision','compiler_sha256','original_git_blob','original_source_sha256','original_tu_sha256','original_C_comparisons','result_stream_sha256','graph','production_symbols_replaced','full_linux')+special
            for key in keys:assert current[key]==historical[key],(tag,key)
            runs.append(dict(profile=tag,ordinary_runner=script,stable_fields=list(keys),stable_fields_exact=True,original_C_comparisons=current['original_C_comparisons'],result_stream_sha256=current['result_stream_sha256'],linked_sha256=current['graph']['linked_sha256'],native_modules=current['graph']['modules'],historical_original_C_binary_sha256=[x['sha256'] for x in historical['original_builds']],cold_original_C_binary_sha256=[x['sha256'] for x in current['original_builds']],original_C_TU_exact=True,output_sha256=sha(output.read_bytes()),temporary_test_allocated_bytes=current['temporary_allocated_bytes']))
            assert verify(root,manifest)==size and shutil.disk_usage(root).free>=5*(1<<30) and os.statvfs(root).f_favail>=70000
    report=dict(status='PASS',scope='explicit opt-in ordinary exact remote-only supplied-text candidate replay using existing shared ordinary runner and qualified compiler; no production path selected',fixed_remote_commit=REF,manifest_sha256=sha(MANIFEST.read_bytes()),materialized_file_count=len(manifest['files']),materialized_bytes=size,compiler_sha256=COMPILER,linux_revision=REV,negative_controls=negatives,runs=runs,original_C_comparisons=sum(x['original_C_comparisons'] for x in runs),original_candidate_inputs_unchanged=True,production_symbols_replaced=0,full_linux='HOLD')
    receipt.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print([(x['profile'],x['original_C_comparisons']) for x in runs],negatives)
if __name__=='__main__':main()
