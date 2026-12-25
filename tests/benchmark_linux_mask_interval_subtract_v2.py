#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Checked common callers for exact prior standalone and complete numerical caller rows."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_mask_interval_subtract_v2_native import R,C,DEC,PINS,STEMS,RECEIPTS,sha,run,cmp,big,comp,stack
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    sem=(R/'validation/native-linux-mask-interval-subtract-v2-20261225/report.json').read_bytes();assert sha(sem)=='48d80a60ba408d7b309da0bb22ef22c79916128d7166139a86066631524835a0'
    payload={};count={};original_sha={}
    for k,m in enumerate((cmp,big,comp)):
        tag=('base','big','comp')[k];p=(R/'docs/evidence'/('native-'+STEMS[tag].replace('_','-')+'.json')).read_bytes();assert sha(p)==RECEIPTS[tag];prior=json.loads(p);rows=[];defined=[];original=[]
        for row in m.cases():
            want=m.model(*row);original.append(struct.pack('<'+str(len(row)+1)+'Q',*row,want));r=struct.pack('<5Q',*(row if k==2 else (*row,0)),want);rows.append(r)
            if (k==0 and want!=0) or (k==1 and row[0]<2 and row[2]<=row[1]<128):defined.append(r)
        assert sha(b''.join(original))==prior['comparison']['corpus_sha256'] and len(rows)==prior['comparison']['actual_native_calls'];original_sha[tag]=sha(b''.join(original));payload[(tag,'all')]=b''.join(rows);count[(tag,'all')]=len(rows)
        if k!=2:payload[(tag,'defined')]=b''.join(defined);count[(tag,'defined')]=len(defined)
    fixture=R/'tests/fixtures/linux_mask_interval_subtract_cost_v2/bench.c';div={'native_linux_div64_u64_scalar_v1','native_linux_div64_u64_remainder_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_div_s64_remainder_scalar_v1','native_linux_div64_s64_scalar_v1','native_linux_div64_s64_remainder_scalar_v1'};names={'base':{cmp.NAME},'big':{cmp.NAME,big.NAME},'comp':{cmp.NAME,comp.NAME,'native_linux_field_shape_value_v1'}|div}
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);objs={};strict={};images={}
        for k,pin in PINS.items():
            b=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(b)==pin[1];raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and sha(raw)==pin[2];o=d/(k+'.o');o.write_bytes(raw);objs[k]=o
        for k in ('old','new'):
            for tag,ps in [('base',[objs[k]]),('big',[objs[k],objs['big']]),('comp',[objs['division'],objs[k],objs['shape'],objs['comp']])]:
                so=d/(k+'-'+tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*ps,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();stack.NAMES=names[tag];st=stack.analyze(so,len(stack.NAMES));assert st['engineering_pass']==len(stack.NAMES);strict[k+'-'+tag]=st;images[k+'-'+tag]=sha(so.read_bytes())
        for tag in ('base','big'):
            so=d/('C-'+tag+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',R/'tests/fixtures'/STEMS[tag]/'oracle.c','-o',so);images['C-'+tag]=sha(so.read_bytes())
        exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(k,tag,subset,reps):
            m=['base','big','comp'].index(tag);n=count[(tag,subset)];o=json.loads(run(exe,d/(k+'-'+tag+'.so'),n,reps,m,int(k=='C'),input=payload[(tag,subset)]));assert o['checked_calls']==n*(reps+1) and o['rows']==n;return dict(label=k,**o)
        pre=[];times=[]
        for tag in ('base','big','comp'):
            for subset in (['all','defined'] if tag!='comp' else ['all']):
                labels=['old','new']+(['C'] if subset=='defined' else []);pp=[measure(k,tag,subset,1) for k in labels];assert len({x['checksum'] for x in pp})==1;pre.extend(pp)
                left='old' if subset=='all' else 'C';right='new';seq=[left,right,right,left,right,left,left,right];reps=8;rr=[measure(k,tag,subset,reps) for k in seq];assert len({x['checksum'] for x in rr})==1;med={k:statistics.median(x['hot_ns']/(count[(tag,subset)]*reps) for x in rr if x['label']==k) for k in (left,right)};times.append(dict(graph=tag,subset=subset,pair=[left,right],samples=rr,median_ns=med,left_over_right=med[left]/med[right]))
        out=dict(status='SCOPED_COST_NO_ADOPTION',compiler_sha256=C,decoder_sha256=DEC,semantic_report_sha256=sha(sem),cpu_affinity=aff,pins=PINS,strict_complete_graphs=strict,images=images,original_corpus_sha256=original_sha,timed_streams={k+'-'+s:dict(rows=count[(k,s)],sha256=sha(b)) for (k,s),b in payload.items()},caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),precheck=pre,timings=times,scope='All original native interval, two-word and composed anonymous numeric inputs over complete old and new graphs. Defined-only C cost separate because C has no invalid adapter contract; original exact C O2 base and two-word compare given defined width/index. Composed C uses a different literal-index interface and is verified semantically but not timed here. Every result checked, same direct caller, complete strict first. No actual hardware, bitmaps, addresses, or production adoption.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
