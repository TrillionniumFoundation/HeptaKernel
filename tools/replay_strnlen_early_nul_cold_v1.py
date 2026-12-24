#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed remote strnlen ordinary-only candidate replay using shared cold verification."""
from replay_ordinary_lib_cold_v1 import verify,sha,HERE,REV,COMPILER,CAP
import argparse,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
assert __debug__
MANIFEST=HERE/'compatibility/native-linux-strnlen-early-nul-optin-cold-v1.json';REF='0cff7135cb868ea0f26b96e56873b2a77f6b304d'
SCRIPT='tests/linux_strnlen_early_nul_native_v1.py';OLD='validation/native-linux-strnlen-early-nul-v1-20261224/report.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--opt-in-ordinary-only',action='store_true',required=True);p.add_argument('--materialized',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    root=a.materialized.absolute();linux=a.linux.resolve();compiler=a.compiler.resolve();output=a.receipt.resolve()
    assert root.resolve()==root and root!=HERE and HERE not in root.parents and root not in HERE.parents and root not in output.parents and output!=root
    m=json.loads(MANIFEST.read_text());assert m['remote_commit']==REF and m['repository']=='TrillionniumFoundation/HeptaKernel' and len(m['files'])==11
    assert sha(compiler.read_bytes())==COMPILER and subprocess.check_output(['git','-C',str(linux),'rev-parse','HEAD']).decode().strip()==REV
    assert shutil.disk_usage(root).free>=5*(1<<30)+CAP and os.statvfs(root).f_favail>=70000+300
    size=verify(root,m);assert size==196545
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp);report=work/'result.json'
        env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME','PYTHONSTARTUP')};env['PYTHONNOUSERSITE']='1';env['PYTHONDONTWRITEBYTECODE']='1'
        proc=subprocess.run([sys.executable,'-B',str(root/SCRIPT),'--linux',str(linux),'--compiler',str(compiler),'--report',str(report)],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
        assert proc.returncode==0,proc.stderr.decode();r=json.loads(report.read_text());old=json.loads((root/OLD).read_text())
        keys=('status','scope','linux_revision','original_source_sha256','original_git_blob','original_kunit_source_sha256','original_kunit_git_blob','original_kunit_excerpt_sha256','original_kunit_shape','original_tu_sha256','compiler_sha256','graph','counts','original_C_comparisons','minimal_witness','result_stream_sha256','old_extent_gap_stream_sha256','compiled_wrong_nul_negative','old_abi_unchanged','original_KUnit_runtime','production_symbols_replaced','full_linux')
        for k in keys:assert r[k]==old[k],k
        assert verify(root,m)==size and shutil.disk_usage(root).free>=5*(1<<30) and os.statvfs(root).f_favail>=70000
        out=dict(status='PASS',scope='fixed remote isolated strnlen candidate replay only, original KUnit shape is host guard projection not runtime KUnit',remote_commit=REF,manifest_sha256=sha(MANIFEST.read_bytes()),files=len(m['files']),materialized_bytes=size,prior_exact_file_reuse_count=sum(x['previous_exact_remote_file_reused'] for x in m['files']),stable_fields=list(keys),all_stable_fields_exact=True,original_C_comparisons=r['original_C_comparisons'],counts=r['counts'],minimal_witness=r['minimal_witness'],result_stream_sha256=r['result_stream_sha256'],old_extent_gap_stream_sha256=r['old_extent_gap_stream_sha256'],native_graph=r['graph'],original_C_binary_historical=[x['sha256'] for x in old['original_builds']],original_C_binary_cold=[x['sha256'] for x in r['original_builds']],original_KUnit_runtime='NOT_RUN',temporary_test_allocated_bytes=r['temporary_allocated_bytes'],original_candidate_inputs_unchanged=True,production_symbols_replaced=0,full_linux='HOLD')
        output.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(out['counts'],out['minimal_witness'])
if __name__=='__main__':main()
