#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Checked cost of original anonymous supplied value rows, first vs recurrent branch."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_ewma_effective_weight_v3_native import R,C,DEC,PINS,RECEIPTS,STEM,sha,run,lp,ilp,stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);p.add_argument('--semantic',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    sem=a.semantic.read_bytes();sem_obj=json.loads(sem);assert sha(sem)=='0484e0f08a8756e225ea31acb98232b4345ffc6e2cddc5f0cceb1e371de5afda' and sem_obj['status']=='PASS_ORDINARY_EWMA_EFFECTIVE_WEIGHT_V3' and len(sem_obj['results'])==6;prior={};payload={};counts={}
    kinds=('first','recurrent','add-invalid','read','valid');modes=[0,0,0,1,2]
    for k,m,mask in [('lp',lp,(1<<64)-1),('ilp',ilp,(1<<32)-1)]:
        b=(R/'docs/evidence'/('native-'+STEM[k].replace('_','-')+'.json')).read_bytes();assert sha(b)==RECEIPTS[k];prior[k]=json.loads(b);rows={x:[] for x in kinds};original=[]
        for mode,row in m.cases():
            valid,want=m.value(mode,row);original.append(struct.pack('<6Q',mode,*row,want));g='valid' if mode==2 else 'read' if mode==1 else 'add-invalid' if not valid else 'first' if (row[0]&mask)==0 else 'recurrent';rows[g].append(struct.pack('<5Q',*row,want))
        assert sha(b''.join(original))==prior[k]['comparison']['corpus_sha256'] and sum(map(len,rows.values()))==prior[k]['comparison']['actual_native_calls']
        for g in kinds:counts[(k,g)]=len(rows[g]);payload[(k,g)]=b''.join(rows[g])
    fixture=R/'tests/fixtures/linux_ewma_first_branch_cost_v2/bench.c'
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};images={}
        for k,pin in PINS.items():
            b=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(b)==pin[1];ob=run(c,input=b,env={'PATH':''});assert ob==run(c,input=b,env={'PATH':''}) and sha(ob)==pin[2];o=d/(k+'.o');o.write_bytes(ob);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();m=lp if k.startswith('lp-') else ilp;stack.NAMES={m.ADD,m.READ,m.VALID};st=stack.analyze(so,3);assert st['engineering_pass']==3 and st['engineering_hold']==0 and st==sem_obj['results'][k]['static_stack'];strict[k]=st;images[k]=sha(so.read_bytes())
        rows=[]
        for p0 in range(31):
            for w in range(64):
                n=f'p{p0}w{w}';rows.append(f'DECLARE_EWMA({n},{p0},(1UL<<{w}))');rows.append(f'static uint64_t f_{n}(uint64_t i,uint64_t v,unsigned mode) {{ struct ewma_{n} e; ewma_{n}_init(&e); e.internal=i; if(mode==0) {{ ewma_{n}_add(&e,v); return e.internal; }} return ewma_{n}_read(&e); }}')
        rows.append('static profile_fn const profiles[] = {'+','.join(f'f_p{p0}w{w}' for p0 in range(31) for w in range(64))+'};');g=d/'profiles.inc';g.write_text('\n'.join(rows)+'\n');assert sha(g.read_bytes())==prior['lp']['generated_profile_instantiations']['sha256'];so=d/'lp-C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-I',d,R/'tests/fixtures'/STEM['lp']/'oracle.c','-o',so);images['lp-C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(k,g,label,n):
            m=modes[kinds.index(g)];ct=counts[(k,g)];z=json.loads(run(exe,d/(k+'-'+label+'.so'),ct,n,m,int(k=='ilp'),int(label=='C'),input=payload[(k,g)]));assert z['rows']==ct and z['checked_calls']==ct*(n+1);return dict(label=label,**z)
        timing=[];pre=[]
        for k in ('lp','ilp'):
            for g in kinds:
                labels=['old','new','effective']+(['C'] if k=='lp' and g in ('first','recurrent') else []);a0=[measure(k,g,x,1) for x in labels];assert len({v['checksum'] for v in a0})==1;pre.extend(a0)
                for left in ('old','new','C') if len(labels)==4 else ('old','new'):
                    right='effective';seq=[left,right,right,left,right,left,left,right];rep=12;rr=[measure(k,g,x,rep) for x in seq];assert len({v['checksum'] for v in rr})==1;med={x:statistics.median(v['hot_ns']/(counts[(k,g)]*rep) for v in rr if v['label']==x) for x in (left,right)};timing.append(dict(width=k,group=g,pair=[left,right],runs=rr,median_ns=med,left_over_right=med[left]/med[right]))
        report=dict(status='SCOPED_COST_NO_ADOPTION',compiler_sha256=C,decoder_sha256=DEC,pins=PINS,semantic_sha256=sha(sem),strict=strict,images=images,cpu_affinity=aff,groups={k+'-'+g:dict(rows=counts[(k,g)],sha256=sha(payload[(k,g)])) for k,g in payload},caller_sha256=sha(fixture.read_bytes()),caller_elf_sha256=sha(exe.read_bytes()),precheck=pre,timings=timing,scope='All exact prior anonymous native LP64/ILP32 numeric rows grouped by original first/recurrent/invalid/read/profile paths. Each full three-export graph strictly qualified before calls, original O2 C 1984 injected compile-time profiles only compared on valid LP64 add rows (signature and compile-time dispatch differ); original real i386 C semantics separately pinned not timed. Every result checked. No actual scheduler state, memory or kernel, no adoption.')
        a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
