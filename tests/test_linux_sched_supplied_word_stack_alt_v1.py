#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One output-only same-ABI alternative; compare all retained numerical profiles."""
import argparse,json,subprocess,re,struct,importlib.util
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR,MAX
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_word_value_stack_v1 import HOST,make_rows,emit
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
import test_linux_sched_supplied_word_zero_masks_v1_native as word
import test_linux_sched_supplied_zero_bytemask_v1_native as zero
import test_linux_sched_supplied_word_byte_count_mask_v1_native as count
ROOT=Path(__file__).resolve().parents[1];SCAN='src/linux_bit_scan_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
OLD_GUARD=ROOT/'validation/native-linux-sched-supplied-word-value-stack-v1-20261224/receipt.json'
GROUPS=[(0,'word-zero-masks','word_zero_masks',word),(1,'zero-bytemask','zero_bytemask',zero),(3,'word-byte-count-mask','word_byte_count_mask',count)]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_word_stack_alt_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
    oldguard=json.loads(OLD_GUARD.read_text());results=[]
    for group,slug,stem,mod in GROUPS:
        base=b/str(group);base.mkdir();n='linux_sched_supplied_'+stem
        prior=ROOT/f'validation/native-linux-sched-supplied-{slug}-v1-20261224/receipt.json';r=json.loads(prior.read_text());lock=json.loads((ROOT/f'compatibility/native-linux-sched-supplied-{slug}-v1-lock.json').read_text())
        assert all(not x['old_engineering_gate_pass'] for x in oldguard['results'] if x['group']==slug)
        s=(ROOT/'src'/(n+'_v1.hepta')).read_bytes();alt=(ROOT/'src'/(n+'_stack_alt_v1.hepta')).read_bytes();assert sha(s)==r['source_sha256'] and alt==author.generate(s,group==0)
        oa=[compile_hia(co,s,base,'old-'+k,mod.IMP) for k in ('a','b')];assert oa[0].read_bytes()==oa[1].read_bytes() and sha(oa[0].read_bytes())==r['native_object_sha256']
        altimp={k:v for k,v in mod.IMP.items() if k!='native_linux_put_unaligned_le64_v1'}
        aa=[compile_hia(co,alt,base,'alt-'+k,altimp) for k in ('a','b')];assert aa[0].read_bytes()==aa[1].read_bytes()
        deps={};raw={}
        for path in ([SCAN,UA] if group==1 else [UA]):
            data=(root/path).read_bytes();d=lock['paths'][path];assert(len(data),sha(data),blob(data))==(d['bytes'],d['sha256'],d['blob'])
            pinfo=lock['providers'][path] if 'providers' in lock else lock['provider'];pp=[compile_hia(co,data,base,Path(path).stem+'-'+k,{}) for k in ('a','b')];assert pp[0].read_bytes()==pp[1].read_bytes() and sha(pp[0].read_bytes())==pinfo['object_sha256'];deps[path]=pp;raw[path]=data
        oldfs=[mod.native(linked([oa[0],*[p[0] for p in deps.values()]],base,'old-a')),mod.native(linked([*[p[1] for p in list(deps.values())[::-1]],oa[1]],base,'old-b'))]
        altdeps=[SCAN] if group==1 else []
        altfs=[mod.native(linked([aa[0],*[deps[d][0] for d in altdeps]],base,'alt-a')),mod.native(linked([*[deps[d][1] for d in altdeps[::-1]],aa[1]],base,'alt-b'))]
        rows=0;digests={}
        for width in (32,64):
            for be in (False,True):
                mode=int(width==64)+2*be;key=f'{"BE" if be else "LE"}-{width}'
                rr=mod.cases(width) if group!=3 else list(range(width//8));rr=[x for x in rr if not(group==1 and be and x==0)]
                vals=[mod.model(x,mode) for x in rr];rows+=len(rr)
                if group==0:
                    transcript=struct.pack('<'+'Q'*(5*len(rr)),*(z for v in vals for z in v));historical=r['groups'][key]['transcript_sha256']
                else:
                    transcript=struct.pack('<'+'Q'*len(rr),*vals);historical=(r['groups'][key]['transcript_sha256'] if group==1 else r['original_profiles'][key+'-O0']['output_sha256'])
                assert sha(transcript)==historical;digests[key]=historical
                for i,(x,v) in enumerate(zip(rr,vals)):assert all(mod.call(f,x,mode,i%8)==(0,v) for f in oldfs+altfs)
        # Same guard rows as prior exact standalone graph (including invalid).
        guardrows=make_rows(group);header=emit(base,guardrows)
        for f in oldfs+altfs:
            for x,m,l,rc,v in guardrows:
                expect=(rc,None) if rc else (0,tuple(v) if group==0 else v[0])
                assert mod.call(f,x,m,length=l)==expect
        # Same ABI alternatives are mutually exclusive, and remaining provider must link.
        altdup=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(base/'both.so'),str(oa[0]),str(aa[0]),*[str(p[0]) for p in deps.values()]],capture_output=True)
        assert altdup.returncode and b'multiple definition' in altdup.stderr
        if group==1:
            neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(base/'missing.so'),str(aa[0])],capture_output=True);assert neg.returncode and b'native_linux_fls64_nonzero_v1' in neg.stderr
        if group==0:
            before=b'select(out_israw,out_br,out_v2)';after=b'select(out_israw,out_bd,out_v2)';x,m=0,2
        else:
            before=b'out_eight_b:u64 = const() {"value":8}';after=b'out_eight_b:u64 = const() {"value":7}';x,m=(0x12345678,0) if group==1 else (2,0)
        ms=alt.replace(before,after);assert ms!=alt;mo=compile_hia(co,ms,base,'mutant',altimp);f=mod.native(linked([mo,*[deps[d][0] for d in altdeps]],base,'mutant'));assert mod.call(f,x,m)!=(0,mod.model(x,m))
        names,fn=names_count([alt,*[raw[d] for d in altdeps]]);guards=[]
        for k in ('a','b'):
            so=base/f'alt-{k}.so'
            try:static=analyze(so,fn,names)
            except AssertionError as e:static={'status':'HOLD','reason':str(e)}
            exe=base/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(base),f'-DGROUP={group}',HOST,'-L'+str(base),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+(n+'_v1').encode()+rb'$',run(['nm','-D',exe]),re.M)
            proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
            if proc.returncode:g={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')}
            else:g=json.loads(proc.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(guardrows),'stack_guard_faults':2}
            gate=static.get('entries',{}).get('native_'+n+'_v1',{}).get('old_16KiB_engineering_bound_pass',False)
            guards.append(dict(link=k,old_engineering_gate_pass=gate,static=static,actual_guard=g,library_sha256=sha(so.read_bytes()),consumer_sha256=sha(exe.read_bytes())))
        results.append(dict(group=slug,old_receipt_sha256=sha(prior.read_bytes()),old_source_sha256=sha(s),old_object_sha256=sha(oa[0].read_bytes()),old_guard_retained=True,old_stack_HOLD_retained=True,alt_source_sha256=sha(alt),alt_object_sha256=sha(aa[0].read_bytes()),comparison_rows=rows,old_native_calls=2*rows,alt_native_calls=2*rows,historical_original_C_transcript_digests=digests,typed_alt_relocations=sum(altimp.values()),same_ABI_duplicate_link_refused=True,compiled_output_mutant_detected=True,model_guard_rows_sha256=sha(header.read_bytes()),guards=guards,status='PASS' if all(x['old_engineering_gate_pass'] and x['actual_guard']['status']=='PASS' for x in guards) else 'HOLD'))
    rec=dict(status='PASS' if all(x['status']=='PASS' for x in results) else 'HOLD',scope='one ordinary output-only same-ABI structural alternative per three supplied mathematical value candidates; no actual text scan, address, system, security, hardware; no production switch',historical_guard_receipt_sha256=sha(OLD_GUARD.read_bytes()),results=results,new_original_C_rows=0,new_unique_provider_rows=0,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'groups':[(x['group'],x['status'],x['comparison_rows'],[(g['actual_guard'],g['static'].get('entries',{}).get('native_linux_sched_supplied_'+x['group'].replace('-','_')+'_v1'),g['static'].get('reason')) for g in x['guards']]) for x in results]},sort_keys=True))
if __name__=='__main__':main()
