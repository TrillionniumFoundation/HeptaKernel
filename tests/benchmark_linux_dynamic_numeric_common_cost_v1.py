#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-process, exact original defined numeric PREP/GET values vs original C."""
import argparse,hashlib,json,os,re,statistics,struct,subprocess,tempfile
from pathlib import Path
import linux_dynamic_bitfield_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
PINS={'old':('linux_dynamic_bitfield_values_v1','72f9449d8cc76f833da3ef96f592fe7e5ed32912e7ba4ffc9a712b294f4f50c6','da342054c1ea1b08176848b4a90c489cb78da53139a43ba4dd2cff9a01e4a33e'),'prep':('linux_dynamic_prep_product_v2','c4c6882503a72ee7c98ff8abbdfd4a1fc4adc35c8c677a9d378c2bb541c331f1','efe1261149c24beaffe8250c034bbdf905635f28f0671d372acf671fb89618af'),'both':('linux_dynamic_get_div_v2','50b090d7644aae6bcaee4f68f00365a08273b86d22b472c09cbf6c9344d7d9c1','361d9541be8c0d1e0b907cf031e5c8c770949bfcd83b74b965307dab48d6457b'),'provider':('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),capture_output=True,check=True,timeout=180,**kw).stdout
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    b=(R/'docs/evidence/native-linux-dynamic-bitfield-values-v1.json').read_bytes();assert sha(b)=='2c19148d24965eaf86b37000eef0298ebb3519444c33f1f113a0ce6c406c42f1';prior=json.loads(b);sem=(R/'validation/native-linux-dynamic-get-div-v2-20261225/receipt.json').read_bytes();assert sha(sem)=='bce9e449aa8d5def4ac01a3d9d0ffdf98b78ced98dab3807a71450ca6e4843ab';prep=(R/'validation/native-linux-dynamic-prep-product-v2-20261225/receipt.json').read_bytes();assert sha(prep)=='26154316dd5e80e588eca7b904757d9973cfd9261ad1b0fcb2b6f9ce89b6f7ca'
    fix=R/'tests/fixtures/linux_dynamic_bitfield_values_v1';assert sha((fix/'oracle.c').read_bytes())==prior['harnesses']['tests/fixtures/linux_dynamic_bitfield_values_v1/oracle.c']['sha256'];rows=[[],[]];original=[]
    for op,mask,w in cmp.cases():
        valid,want=cmp.model(op,mask,w);original.append(struct.pack('<5Q',op,mask,w,int(valid),want))
        if valid:rows[op].append(struct.pack('<4Q',op,mask,w,want))
    assert sha(b''.join(original))==prior['comparison']['corpus_sha256'];counts=list(map(len,rows));assert sum(counts)*2==prior['comparison']['actual_original_calls'];payload=b''.join(map(b''.join,rows));fixture=R/'tests/fixtures/linux_dynamic_numeric_common_cost_v1/bench.c'
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);objs={};strict={};images={};sources={}
        for k,pin in PINS.items():
            raw=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(raw)==pin[1];sources[k]=raw;ob=run(c,input=raw,env={'PATH':''});assert ob==run(c,input=raw,env={'PATH':''}) and sha(ob)==pin[2];o=d/(k+'.o');o.write_bytes(ob);objs[k]=o
        stack.NAMES=set(cmp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',sources['provider'],re.M).group(1).decode().split(','));assert len(stack.NAMES)==7;fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (sources['old'],sources['provider']));assert all(fn==sum(len(re.findall(rb'^fn ',sources[x],re.M)) for x in (k,'provider')) for k in ('prep','both'))
        for k,n in [('old',2),('prep',1),('both',0)]:
            assert run('readelf','-Wr',objs[k]).count(b'R_X86_64_PLT32')==n;so=d/(k+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',objs['provider'],objs[k],'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);st=stack.analyze(so,fn);assert st['engineering_pass']==7 and st['engineering_hold']==0;strict[k]=st;images[k]=sha(so.read_bytes())
        so=d/'C.so';run('gcc','-std=gnu2x','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',fix/'oracle.c','-o',so);images['C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        raw=json.loads(run(exe,*(d/(k+'.so') for k in ('old','prep','both','C')),*counts,input=payload));assert raw['precheck_calls']==4*sum(counts);rr=raw['samples'];assert len(rr)==192;groups={}
        for m in (0,1):
            ratios={k:[] for k in ('old_over_both','prep_over_both','both_over_C','prep_over_C')}
            for block in range(24):
                q=[x for x in rr if (x['block'],x['mode'])==(block,m)];assert len(q)==4 and {x['arm'] for x in q}==set(range(4)) and {x['slot'] for x in q}==set(range(4)) and len({x['checksum'] for x in q})==1 and all(x['calls']==counts[m]*2 for x in q);v={x['arm']:x['ns'] for x in q};ratios['old_over_both'].append(v[0]/v[2]);ratios['prep_over_both'].append(v[1]/v[2]);ratios['both_over_C'].append(v[2]/v[3]);ratios['prep_over_C'].append(v[1]/v[3])
            groups[('prep','get')[m]]={k:dict(per_block=v,median=statistics.median(v),greater_than_one=sum(x>1 for x in v)) for k,v in ratios.items()}
        report=dict(status='DEFINED_NUMERIC_COMMON_CALL_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DEC,old_receipt_sha256=sha(b),prep_receipt_sha256=sha(prep),both_receipt_sha256=sha(sem),source_object_pins=PINS,strict_all_seven_exports=strict,exact_images=images,cpu_affinity=aff,original_complete_corpus_sha256=sha(b''.join(original)),defined_numeric_counts=counts,defined_input_sha256=sha(payload),caller_sha256=sha(fixture.read_bytes()),caller_elf_sha256=sha(exe.read_bytes()),actual_timed_calls=sum(x['calls'] for x in rr),raw=raw,groups=groups,scope='Prior exact anonymous numeric mask/word defined nonzero rows only, mode 1 native result; C original O2 has two-argument signature and no adapter status contract. Three original/prep/both HIA graphs full original seven export strict before execution, same original provider included. Common checked direct caller same process, all 24 arm permutations, all outputs checked, no actual register/bitmap/address/device/resource/system or kernel. Original status/refusal remains separately verified, no adoption or general speed claim.')
        a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
