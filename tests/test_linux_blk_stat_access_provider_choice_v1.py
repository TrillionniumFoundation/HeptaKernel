#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two mutually exclusive ordinary copied-value providers; no device access."""
import argparse,ctypes as C,hashlib as H,json,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_stat_access_host_cost_threeway_v1 as pins
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','source-root','div-provider','unaligned-provider','fast-provider'):p.add_argument('--'+k,required=True,type=Path)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve()
    assert pins.sha(comp.read_bytes())==pins.PIN
    ext={'div':a.div_provider,'access':a.unaligned_provider,'fast':a.fast_provider}
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);obj={};abi={};roster={}
        for key,path,sh,oh in pins.PINS:
            if key.startswith('old'):continue
            source=ext.get(key,a.source_root/path).read_bytes();assert pins.sha(source)==sh
            obj[key]=b/(key+'.o');obj[key].write_bytes(pins.run([comp],input=source,env={'PATH':''}))
            assert pins.sha(obj[key].read_bytes())==oh
            roster[key]=sorted(q.split()[-1] for q in pins.run(['nm','-g','--defined-only',obj[key]]).decode().splitlines() if q.strip())
            if key in ('access','fast'):
                abi[key]={q.split('(')[0]:q.split(' entry(')[0] for q in source.decode().splitlines() if q.startswith('fn native_linux_')}
        assert roster['access']==roster['fast'] and len(roster['fast'])==20
        assert abi['access']==abi['fast'] and len(abi['fast'])==20
        common=['newstat','newlat','mean','div']
        def attempt(label,roles):
            return S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/(label+'.so'),*[obj[k] for k in roles]],capture_output=True)
        good={};refused={}
        for variant in ('access','fast'):
            for suffix,roles in (('forward',common+[variant]),('reverse',(common+[variant])[::-1])):
                key=variant+'_'+suffix;r=attempt(key,roles);assert r.returncode==0 and not r.stderr
                f=b/(key+'.so');assert '(NEEDED)' not in pins.run(['readelf','-Wd',f]).decode()
                good[key]=pins.sha(f.read_bytes())
        for name,roles,expected in [('none',common,b'undefined reference'),('both',common+['access','fast'],b'multiple definition'),('both_reverse',(common+['access','fast'])[::-1],b'multiple definition')]:
            r=attempt(name,roles);assert r.returncode!=0 and expected in r.stderr
            assert b'native_linux_get_unaligned_le64_v1' in r.stderr and b'native_linux_put_unaligned_le64_v1' in r.stderr
            refused[name]={'returncode':r.returncode,'diagnostic':expected.decode(),'GET_and_PUT_mentioned':True}
            if name!='none':assert all(sym.encode() in r.stderr for sym in roster['fast'])
        actual={k:pins.run(['readelf','-Wr',obj[k]]).decode().count('R_X86_64_PLT32') for k in obj}
        assert actual=={'newstat':18,'newlat':17,'mean':1,'div':0,'access':0,'fast':0},actual
        receipt={'status':'PASS','scope':'ordinary copied-value candidate provider-choice proof only','compiler_sha256':pins.PIN,'parent_caller_receipt_commit':'136bfaa88ddd7b85996aac3fc29ff6f691e20b6a','provider_roles':{'regular':pins.ACCESS,'optional_fixed_width':pins.FAST},'objects':[{ 'role':k,'source_sha256':s,'object_sha256':o} for k,_,s,o in pins.PINS if k in obj],'exact_twenty_export_declarations':sorted(abi['fast'].values()),'actual_relocations':actual,'valid_links':good,'invalid_links':refused,'exactly_one_provider_required':True,'no_runtime_switch_or_deployment':True,'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
