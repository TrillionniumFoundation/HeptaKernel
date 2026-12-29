#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh remote-only replay of the small historical-plus copied-value trial."""
import argparse,hashlib as H,json,os,subprocess as S,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-remote-union-v9-v11-plus-inputs.json';TEST='tests/test_linux_blk_provider_union_v9_v11_plus_native.py';HIST='validation/native-linux-blk-provider-union-v9-v11-plus-v1-20261224/receipt.json'
def sha(b):return H.sha256(b).hexdigest()
def blob(b):return H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def check(p,msg):
    if not p:raise ValueError(msg)
def validate(stage,m,overrides=None):
    overrides=overrides or {}
    roster={str(p.relative_to(stage)) for p in stage.rglob('*') if p.is_file()}
    check(len(m['files'])==112 and roster=={r['path'] for r in m['files']},'exact fresh input roster')
    for r in m['files']:
        p=stage/r['path'];check(not p.is_symlink() and p.resolve().is_relative_to(stage),'stage path')
        raw=overrides.get(r['path'],p.read_bytes());check(len(raw)==r['bytes'] and sha(raw)==r['sha256'] and blob(raw)==r['git_blob'],'remote input drift '+r['path'])
    return {r['path']:r['sha256'] for r in m['files']}
def main():
    p=argparse.ArgumentParser()
    for k in ('stage','compiler','build','output'):p.add_argument('--'+k,required=True,type=Path)
    a=p.parse_args();stage=a.stage.resolve();compiler=a.compiler.resolve();build=a.build.resolve();out=a.output.resolve()
    check(not build.is_relative_to(stage) and not out.is_relative_to(stage),'build/output must be outside input stage')
    m=json.loads(LOCK.read_text());check(sha(compiler.read_bytes())==m['compiler_sha256'],'compiler identity')
    before=validate(stage,m);controls=[]
    for label,name in [('fast-provider','external/linux_unaligned_fixed_le64_unrolled_v2.hepta'),('verifier',TEST),('model','tests/test_linux_blk_histogram_rank_values_v1_native.py')]:
        raw=(stage/name).read_bytes()
        try:validate(stage,m,{name:bytes([raw[0]^1])+raw[1:]})
        except ValueError as er:check(str(er)=='remote input drift '+name,'drift rejection cause');controls.append(label)
        else:raise AssertionError(label)
    providers={'div':'linux_div_u64_scalar_v1.hepta','div64':'linux_math64_div_scalar_v1.hepta','wide':'linux_wide_mul_div_scalar_v1.hepta','load':'linux_sched_calc_load_scalar_lp64_v1.hepta','log':'linux_log2_values_scalar_v1.hepta','bit':'linux_bit_scan_v1.hepta','unaligned':'linux_unaligned_fixed_v1.hepta','ctype':'linux_ctype_v1.hepta','fast':'linux_unaligned_fixed_le64_unrolled_v2.hepta'}
    cmd=[sys.executable,'-B',str(stage/TEST),'--compiler',str(compiler),'--build',str(build)]
    for arg,name in providers.items():cmd.extend(['--'+arg,str(stage/'external'/name)])
    env=dict(os.environ);env.pop('PYTHONPATH',None);env['PYTHONDONTWRITEBYTECODE']='1'
    out.mkdir(parents=True,exist_ok=True);r=S.run(cmd,cwd=stage,env=env,capture_output=True,timeout=90)
    (out/'terminal_stdout.txt').write_bytes(r.stdout);(out/'terminal_stderr.txt').write_bytes(r.stderr)
    check(r.returncode==0 and not r.stderr,'actual remote-only verifier terminal')
    actual=(build/'receipt.json').read_bytes();historical=(stage/HIST).read_bytes()
    check(actual==historical,'historical exact replay');j=json.loads(actual)
    check(j['exact_selected_objects']==57 and j['exact_selected_exports']==125 and j['actual_relocations']==109 and len(j['typed_edges'])==61 and j['total_smoke_entry_calls']==976 and j['new_no_write_or_invalid_refusals']==10,'trial replay counters')
    check(validate(stage,m)==before,'stage unchanged')
    receipt={'status':'PASS','scope':'fresh exact remote-only replay of selected copied-value union; no historical full corpus','block_commit':m['block_commit'],'remote_input_files':len(m['files']),'block_files':sum(r['origin']=='block' for r in m['files']),'canonical_source_files':sum(r['origin']=='canonical_provider' for r in m['files']),'external_exact_commits':{r['path']:r['commit'] for r in m['files'] if r['origin']=='canonical_provider'},'input_manifest_sha256':sha(LOCK.read_bytes()),'compiler_sha256':m['compiler_sha256'],'remote_verifier_sha256':before[TEST],'unchanged_remote_verifier':True,'local_source_inputs_used':False,'input_roster_immutable':True,'prebuild_drift_controls':controls,'actual_exit_code':r.returncode,'actual_stderr_bytes':len(r.stderr),'stdout_sha256':sha(r.stdout),'historical_trial_receipt_sha256':sha(historical),'replayed_trial_receipt_sha256':sha(actual),'byte_exact_receipt':True,'objects':57,'exports':125,'typed_edges':61,'actual_relocations':109,'internal_export_smoke_entries':61,'actual_entry_calls':976,'new_no_write_or_invalid_refusals':10,'linked_image_sha256':j['linked_image_sha256'],'production_integration':False,'historical_full_corpora_replayed':False,'live_block_devices_accessed':0,'full_linux':'HOLD'}
    (out/'replayed_receipt.json').write_bytes(actual);(out/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
