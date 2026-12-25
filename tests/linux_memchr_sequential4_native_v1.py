#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first whole original ordinary string graph replay, only the bounded search helper changes."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,MASK
import linux_string_native_v1 as bounded
import linux_string_cstr_native_v1 as cstr
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import argparse,sys,json,tempfile,subprocess,re,contextlib,io
from pathlib import Path
OLD=('linux_memcmp_sequential4_v1','da6854ad9cbc55bc0ab7e0943dbd83d9fadf1c08a7eb27e47d15e7deb2fd02ea','6f05d6f16607a63b00bde5b5cd3677544918f9e5f9dbe02bd04a0f6482660d7a')
NEW=('linux_memchr_sequential4_v1','d9fae70df97e62a70214559dc0ed444cef8b3a7602cf88e6c2b39b9c7ee6b5d1','c768586010901d7a011eb44bb5ee2b6d9718ff4255bc578880a806dff0b2d819')
CSTR=('linux_string_cstr_nul_scan_unrolled_v1','dac7f3a842d7ed480e6742c18e499798da7d70c41f16ced626e07c6e69a299b6','a4d18d7ea69d0ec2b662d0271bbcb8e0471dee334a83796a224e03c04126734b')
BASE='fe6d706396a43c787315ef0e39c3a512e7bb5270c231ef26b6b35ed7f437dcb5'
ORIGINAL=('5f3fb09603e87a8575c6d2743ea029681143d7ffe971a5e95ad7029fecd596d6','59877fa145fe535f5edb0e6c4b2953a7793b967cbd861ebc4138c3597832f9ba')
def roster(r):
    name,ss,oo=r;b=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(b)==ss
    return dict(module=name,source=b,source_sha256=ss,object_sha256=oo)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    base=(ROOT/'validation/native-linux-memcmp-sequential4-v1-20261225/report.json').read_bytes();assert sha(base)==BASE
    prior=json.loads(base)
    run(sys.executable,ROOT/'tools/author_linux_memchr_sequential4_v1.py','--check')
    old,new,c=map(roster,(OLD,NEW,CSTR))
    mark=b'fn string_scan_v1('
    assert old['source'].split(mark)[0]==new['source'].split(mark)[0]
    assert old['source'].split(b'block found(')[1]==new['source'].split(b'block found(')[1]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fixture=ROOT/'tests/fixtures/linux_string_nul_scan_unrolled_v1/guard.c'
        guard=d/'guard';run('cc','-O2','-pthread',fixture,'-ldl','-o',guard)
        stack.NAMES={n for r in (new,c) for n in re.search(rb'^exports\((.*?)\)',r['source'],re.M)[1].decode().split(',')}
        orders=[];paths=[]
        # All linked checks before using even a correct candidate.
        for order,rr in [('forward',[new,c]),('reverse',[c,new])]:
            q=d/order;q.mkdir();_,g=build_graph(comp,rr,q,8,0);so=q/'ordinary-lib.so'
            st=stack.analyze(so,sum(len(re.findall(rb'^fn ',r['source'],re.M)) for r in rr))
            assert st['engineering_pass']==8 and all(v['old_16KiB_engineering_bound_pass'] for v in st['entries'].values())
            ref=next(x for x in prior['actual_link_orders'] if x['order']==order)
            for k,v in st['entries'].items():
                if k not in ('native_linux_memchr_v1','native_linux_memchr_inv_v1'):assert v['native_SP_excursion_bound']==ref['static_stack']['entries'][k]['native_SP_excursion_bound']
            paths.append(so);orders.append(dict(order=order,graph=g,static_stack=st))
        # Verify equal exported ABI bytes on old/new bounded object.
        objects=[run(comp,input=r['source'],env={'PATH':''}) for r in (old,new)]
        assert all(sha(b)==r['object_sha256'] for b,r in zip(objects,(old,new)))
        def abi(b):
            return bounded.elf_sections(b)['.hia.abi'][1]
        assert abi(objects[0])==abi(objects[1])
        for info,so in zip(orders,paths):
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(guard),str(so)],capture_output=True,timeout=10,check=True)
            got=json.loads(proc.stdout);assert got=={'status':'PASS','actual_calls':37,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':3}
            info['actual_guard']=got
        results=[]
        for index,(mod,r,of) in enumerate([(bounded,new,'report.json'),(cstr,c,'report-cstr.json')]):
            q=ROOT/'validation/native-linux-string-v1-20261224'/of
            b=q.read_bytes();assert sha(b)==ORIGINAL[index];before=json.loads(b)
            mod.SOURCE=ROOT/'src'/(r['module']+'.hepta')
            report=d/(r['module']+'.json');save=sys.argv;sys.argv=[save[0],'--compiler',str(comp),'--report',str(report)]
            try:
                with contextlib.redirect_stdout(io.StringIO()):mod.main()
            finally:sys.argv=save
            got=json.loads(report.read_bytes());assert (got['source_sha256'],got['build']['object_sha256'])==(r['source_sha256'],r['object_sha256'])
            for k in ('valid_rows','valid_rows_by_export','original_c_comparisons','result_stream_sha256','compiled_mutant_rejected','original_function_extraction_sha256','invalid_guard_rows','overlapping_read_view_rows','zero_extent_inaccessible_pointer_rows','invalid_missing_nul_rows'):
                if k in before:assert got[k]==before[k],k
            results.append(dict(module=r['module'],prior_receipt_sha256=ORIGINAL[index],original_tests=got))
        # Actual independent compiled defect: early lane1 equal bytes interpreted as mismatch.
        needle=b'l1_same:bool = compare.eq(l1_a,l1_b)';assert new['source'].count(needle)==1
        wrong=new['source'].replace(needle,b'l1_same:bool = compare.ne(l1_a,l1_b)')
        wb=run(comp,input=wrong,env={'PATH':''});assert wb==run(comp,input=wrong,env={'PATH':''}) and wb!=objects[1]
        wn=d/'wrong';wn.mkdir();(wn/'wrong.o').write_bytes(wb);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',wn/'wrong.o','-o',wn/'wrong.so')
        stack.NAMES=set(bounded.EXPORTS);ws=stack.analyze(wn/'wrong.so',5);assert ws['engineering_pass']==4
        fns,receipt=bounded.compile_hia(comp,wrong,wn)
        ga=bounded.Guard(b'abcx',True);gb=bounded.Guard(b'abcy',False)
        try:
            actual=fns['memcmp'](ga.pointer,4,gb.pointer,4,4);expected=bounded.oracle('memcmp',b'abcx',b'abcy',0,4)
            assert actual==0 and expected==MASK
        finally:ga.close();gb.close()
        # Separate wrong group-hit projection, exact usual search witness.
        needle2=b'p1_hit:bool = select(p1_inv,p1_ne,p1_equal)';assert new['source'].count(needle2)==1
        wrong2=new['source'].replace(needle2,b'p1_hit:bool = select(p1_inv,p1_equal,p1_ne)')
        wb2=run(comp,input=wrong2,env={'PATH':''});assert wb2==run(comp,input=wrong2,env={'PATH':''}) and wb2!=objects[1]
        wn2=d/'wrong-search';wn2.mkdir();(wn2/'wrong.o').write_bytes(wb2);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',wn2/'wrong.o','-o',wn2/'wrong.so')
        search_static=stack.analyze(wn2/'wrong.so',5);assert search_static['engineering_pass']==4
        sf,sreceipt=bounded.compile_hia(comp,wrong2,wn2)
        with_guard=bounded.Guard(b'abcd',True)
        try:
            got_search=sf['memchr'](with_guard.pointer,4,ord('b'),4);assert got_search==MASK
        finally:with_guard.close()
        for eq in (False,True):
            for inv in (False,True):assert ((eq and not inv) or ((not eq) and inv))==((not eq) if inv else eq)
        out=dict(status='PASS_ORDINARY_SEQUENTIAL_MEMCHR',compiler_sha256=COMPILER_SHA,old_source_object=OLD,new_source_object=NEW,unchanged_cstr_source_object=CSTR,prior_joint_receipt_sha256=BASE,exact_other_bodies=True,exact_bounded_abi_sha256=sha(abi(objects[1])),old_complete_semantic_replay=results,actual_original_C_calls=sum(r['original_tests']['original_c_comparisons'] for r in results),native_actual_valid_rows=sum(r['original_tests']['valid_rows'] for r in results),actual_link_orders=orders,actual_wrong_lane1=dict(actual=actual,expected=expected,object_sha256=receipt['object_sha256'],strict=ws),actual_wrong_search_lane1=dict(actual=got_search,expected=1,object_sha256=sreceipt['object_sha256'],strict=search_static),scope='Existing ordinary bounded anonymous copied-byte search only, each lane writes nothing and returns before subsequent read on first selected hit; original count, view, cap and error precedence unchanged. No actual system, filesystem, kernel memory, original symbol or production adoption.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
        print(out['native_actual_valid_rows'],out['actual_original_C_calls'])
if __name__=='__main__':main()
