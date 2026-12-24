#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fair small ABBA host copied-value comparison, no production throughput claim."""
import argparse,hashlib as H,json,os,statistics as T,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
OLD='e976a6a5936489d3d9ad430a91dd329d7aa73919';NEW='3a81464637c2956c107c6e1e3adaaa6dfbebeec4';DIV='ef8a05240f1408792324d1036584e69fb1ed2fb1';ACCESS='e92c01b757c0419a53a4604a61487a661a639cce'
PINS=[
('oldstat','src/linux_blk_stat_mean_shared_values_v1.hepta','146d7eb52f3691662db0da9bb2089268ab87f3ef19c17270af2d6b814e343b61','75b000d208af487293f0109183ca7bc61047e2b8bbb021cb1954a71510d2dcc1'),
('oldlat','src/linux_blk_iolatency_mean_shared_values_v1.hepta','e4bd4c618c2f8405563f2ac51c9a64219bd78c633b4fc276d164bbab62802389','1e379be09fd6e8b267b5e252b853d329c97d6a796e3f68854ba91431c825d160'),
('newstat','src/linux_blk_stat_access_shared_values_v1.hepta','691cf1a1c70f82e55b176f1fc37e6c75ec3d9ee5f4b2da040e5241d7a6b0123f','5c72e6c9023b5098dc37c15159d998fe67e16f3748ecf392581a006d903ed003'),
('newlat','src/linux_blk_iolatency_access_shared_values_v1.hepta','178d9568ed1db5a581fe0f3077f3f8250facfea50249e1e4e1f92b2248a70585','025c9f584404f7f83e6eeca3bd24cf9d56b73f4b8655b700a4d1477d45d28441'),
('mean','src/linux_blk_stat_mean_scalar_v1.hepta','a581df0e3c39bb5056244b10e3a7097e0ff8d8210a455e10ea24b6839fda01a4','24b39cef6ded12b0def793558d40e017dd5915862378fa8a53b081881ffdad0f'),
('div','external/div','726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'),
('access','external/access','5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d','541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b')]
FAST='0825c43ff5a7b589aefee87d17642a377e22d609'
PINS.append(('fast','external/fast','9e1cf7a64d2be4bbd1111db986f64d418ef4693f01b27ff3cf24d305199e1529','6297fda1e2dad940cc54cc64f9d2135ef32ca8255c375d17d83cb24f07d9865a'))
def sha(b):return H.sha256(b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout

def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','div-provider','unaligned-provider','fast-provider','source-root','old-harness'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);paths={}
        ext={'div':a.div_provider,'access':a.unaligned_provider,'fast':a.fast_provider}
        for key,path,s,o in PINS:
            source=ext.get(key,a.source_root/path).read_bytes()
            assert sha(source)==s;obj=b/(key+'.o');obj.write_bytes(run([comp],input=source,env={'PATH':''}));assert sha(obj.read_bytes())==o;paths[key]=obj
        def symbols(obj):
            return sorted(line.split()[-1] for line in run(['nm','-g','--defined-only',obj]).decode().splitlines() if line.strip())
        assert symbols(paths['access'])==symbols(paths['fast']) and len(symbols(paths['fast']))==20
        old=b/'old.so';new=b/'new.so';fast=b/'fast.so'
        for so,keys in ((old,['oldstat','oldlat','mean','div']),(new,['newstat','newlat','mean','div','access']),(fast,['newstat','newlat','mean','div','fast'])):
            run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[paths[k] for k in keys]])
            assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
        harness=ROOT/'tests/linux_blk_stat_access_host_cost_threeway_v1.c';exe=b/'bench'
        assert harness.read_bytes().split(b'int main(')[0]==a.old_harness.read_bytes().split(b'int main(')[0]
        run(['gcc','-O2','-Wall','-Wextra','-Werror',harness,'-ldl','-o',exe])
        orders=['ABCCBABCAACBCABBAC','BACCABACBBCACBAABC']
        results=[];calls=65536
        for k,order in enumerate(orders):
            assert sorted(order[i:i+3] for i in range(0,18,3))==['ABC','ACB','BAC','BCA','CAB','CBA']
            res=S.run([str(exe),str(old),str(new),str(fast),order],check=True,capture_output=True,timeout=60);assert not res.stderr
            records=[]
            for line in res.stdout.decode().splitlines():
                i,kind,ns,digest=line.split(',');records.append({'index':int(i),'variant':kind,'elapsed_ns':int(ns),'checksum':digest})
            assert ''.join(r['variant'] for r in records)==order and {r['checksum'] for r in records}=={'a2564243566c7465'}
            med={v:T.median(r['elapsed_ns'] for r in records if r['variant']==v)/calls for v in 'ABC'}
            groups=[]
            for i in range(0,len(records),3):
                g={r['variant']:r['elapsed_ns'] for r in records[i:i+3]}
                groups.append({'B/A':g['B']/g['A'],'C/A':g['C']/g['A'],'C/B':g['C']/g['B']})
            results.append({'process':k+1,'order':order,'measurements':records,'median_ns_per_entry':med,'median_ratios':{'B/A':med['B']/med['A'],'C/A':med['C']/med['A'],'C/B':med['C']/med['B']},'paired_triplet_ratios':groups,'terminal_stdout_sha256':sha(res.stdout)})
            (a.build/f'terminal_stdout_{k+1}.txt').write_bytes(res.stdout)
        receipt={'status':'PASS','scope':'host copied-value microbenchmark only','old_commit':OLD,'new_commit':NEW,'external_div_commit':DIV,'external_unaligned_commit':ACCESS,'fast_provider_commit':FAST,'fast_provider_git_blob':'995d45693b43b8eebd0e59bb6ad3e1ea093a9e7e','objects':[{'role':k,'source_sha256':s,'object_sha256':o} for k,_,s,o in PINS],'provider_export_roster':symbols(paths['fast']),'compiler_sha256':PIN,'harness_source_sha256':sha(harness.read_bytes()),'old_harness_source_sha256':sha(a.old_harness.read_bytes()),'harness_binary_sha256':sha(exe.read_bytes()),'link_sha256':{k:sha(v.read_bytes()) for k,v in zip('ABC',(old,new,fast))},'host_architecture':os.uname().machine,'host_cc':run(['gcc','--version']).decode().splitlines()[0],'fixed_rows_per_adapter':2048,'same_original_generator_model_preflight_and_timed_loop':True,'exact_all_model_preflight':True,'canary_and_shape_refusal_preflight':True,'warmup_each_variant':1,'entry_calls_per_timed_round':calls,'total_timed_native_calls':calls*36,'results':results,'kernel_performance_claim':False,'production_integration':False,'live_block_devices_accessed':0}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps([{k:p[k] for k in ('process','median_ns_per_entry','median_ratios','paired_triplet_ratios')} for p in results]))
if __name__=='__main__':main()
