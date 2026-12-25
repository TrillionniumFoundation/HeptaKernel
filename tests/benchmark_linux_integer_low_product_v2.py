#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cost of fixed anonymous mathematical integer low-product values, no security use."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_integer_low_product_v2_native import R,FIX,BASE,C,DEC,PINS,sha,run,cmp,stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    sem=(R/'validation/native-linux-integer-low-product-v2-20261225/report.json').read_bytes();assert sha(sem)=='12a7923c6361f28df0f523c8ec7b9190465fa8ecb222242a93db5c9122a2a79d';prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(4)];defined=[[] for _ in range(4)];orig=[]
    for m,v,b in cmp.cases():
        valid,want=cmp.model(m,v,b);orig.append(struct.pack('<4Q',m,v,b,want));raw=struct.pack('<3Q',v,b,want);rows[m].append(raw)
        if valid:defined[m].append(raw)
    counts=list(map(len,rows));assert counts==prior['comparison']['native_by_mode'] and sha(b''.join(orig))==prior['comparison']['corpus_sha256'];payload={};n={}
    for group,x in [('all',rows),('defined',defined)]:
        for m in range(4):payload[(group,m)]=b''.join(x[m]);n[(group,m)]=len(x[m])
    fixture=R/'tests/fixtures/linux_integer_low_product_cost_v2/bench.c';stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};images={}
        for k,pin in PINS.items():
            b=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(b)==pin[1];raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and sha(raw)==pin[2];o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip();strict[k]=stack.analyze(so,4);assert strict[k]['engineering_pass']==4;images[k]=sha(so.read_bytes())
        for w in (32,64):
            so=d/(f'C{w}.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',f'-DBITS_PER_LONG={w}',FIX/'oracle.c','-o',so);images[f'C{w}']=sha(so.read_bytes())
        exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(k,group,m,rep):
            z=json.loads(run(exe,d/(k+'.so'),n[(group,m)],rep,m,int(k.startswith('C')),input=payload[(group,m)]));assert z['rows']==n[(group,m)] and z['checked_calls']==n[(group,m)]*(rep+1);return dict(label=k,**z)
        pre=[];timing=[]
        for m in range(4):
            for group,left in [('all','old'),('defined','C32' if m==3 else 'C64')]:
                checks=[measure(k,group,m,1) for k in (left,'new')];assert len({v['checksum'] for v in checks})==1;pre.extend(checks);seq=[left,'new','new',left,'new',left,left,'new'];rep=15;rr=[measure(k,group,m,rep) for k in seq];assert len({v['checksum'] for v in rr})==1;med={k:statistics.median(v['hot_ns']/(n[(group,m)]*rep) for v in rr if v['label']==k) for k in (left,'new')};timing.append(dict(mode=m,group=group,pair=[left,'new'],samples=rr,median_ns=med,left_over_new=med[left]/med['new']))
        report=dict(status='SCOPED_COST_NO_ADOPTION',compiler_sha256=C,decoder_sha256=DEC,semantic_report_sha256=sha(sem),cpu_affinity=aff,strict=strict,pins=PINS,images=images,original_corpus_sha256=sha(b''.join(orig)),groups={k+'-'+str(m):dict(rows=n[(k,m)],sha256=sha(b)) for (k,m),b in payload.items()},caller_sha256=sha(fixture.read_bytes()),caller_elf_sha256=sha(exe.read_bytes()),precheck=pre,timings=timing,scope='Anonymous fixed mathematical product only. Exact full original native numeric cases in four modes; C original host BITS_PER_LONG 64 or 32 profile on its defined original values only, not actual i386 or adapter refusal. Every output checked; full four-export strict first. No pointer/table/security/actual system or adoption.')
        a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
