#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first whole original ordinary string graph replay, only memcmp changes."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,MASK
import linux_string_native_v1 as bounded
import linux_string_cstr_native_v1 as cstr
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import argparse,sys,json,tempfile,subprocess,re,contextlib,io
from pathlib import Path
OLD=('linux_string_nul_scan_unrolled_v1','2cb3ed9b60d90c449c0ef5893ce3f81346e365a38b56a985c41fda6039722c40','3138ab2e27d11ef66b7d576dcb4ef2cc2b4160a73e6f05f60a77de4c10eb9cf4')
NEW=('linux_memcmp_sequential4_v1','da6854ad9cbc55bc0ab7e0943dbd83d9fadf1c08a7eb27e47d15e7deb2fd02ea','6f05d6f16607a63b00bde5b5cd3677544918f9e5f9dbe02bd04a0f6482660d7a')
CSTR=('linux_string_cstr_nul_scan_unrolled_v1','dac7f3a842d7ed480e6742c18e499798da7d70c41f16ced626e07c6e69a299b6','a4d18d7ea69d0ec2b662d0271bbcb8e0471dee334a83796a224e03c04126734b')
BASE='9fcfdde7c98ad776fc344061d15c0b7fec9ae902af4c97a7ff9ebd6f5704d7bf'
ORIGINAL=('5f3fb09603e87a8575c6d2743ea029681143d7ffe971a5e95ad7029fecd596d6','59877fa145fe535f5edb0e6c4b2953a7793b967cbd861ebc4138c3597832f9ba')
def roster(r):
    name,ss,oo=r;b=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(b)==ss
    return dict(module=name,source=b,source_sha256=ss,object_sha256=oo)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    base=(ROOT/'validation/native-linux-string-nul-scan-unrolled-v1-20261224/report.json').read_bytes();assert sha(base)==BASE
    prior=json.loads(base)
    run(sys.executable,ROOT/'tools/author_linux_memcmp_sequential4_v1.py','--check')
    old,new,c=map(roster,(OLD,NEW,CSTR))
    mark=b'fn native_linux_memcmp_v1('
    assert old['source'].split(mark)[0]==new['source'].split(mark)[0]
    assert old['source'].split(b'block difference(')[1]==new['source'].split(b'block difference(')[1]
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
                if k!='native_linux_memcmp_v1':assert v['native_SP_excursion_bound']==ref['static_stack']['entries'][k]['native_SP_excursion_bound']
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
        out=dict(status='PASS_ORDINARY_SEQUENTIAL_MEMCMP',compiler_sha256=COMPILER_SHA,old_source_object=OLD,new_source_object=NEW,unchanged_cstr_source_object=CSTR,prior_joint_receipt_sha256=BASE,exact_other_bodies=True,exact_bounded_abi_sha256=sha(abi(objects[1])),old_complete_semantic_replay=results,actual_original_C_calls=sum(r['original_tests']['original_c_comparisons'] for r in results),native_actual_valid_rows=sum(r['original_tests']['valid_rows'] for r in results),actual_link_orders=orders,actual_wrong_lane1=dict(actual=actual,expected=expected,object_sha256=receipt['object_sha256'],strict=ws),scope='Existing ordinary bounded anonymous copied-byte comparisons only, each lane writes nothing and returns before later reads on first unequal byte; original count, view, cap and error precedence unchanged. No actual system, filesystem, kernel memory, original symbol or production adoption.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
        print(out['native_actual_valid_rows'],out['actual_original_C_calls'])
if __name__=='__main__':main()
