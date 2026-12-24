#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched two-process host-only ordinary copied-array A/B cost."""
import argparse,hashlib as H,json,subprocess as S,statistics as T,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(b):return H.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--semantic-build',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    semraw=(a.semantic_build/'receipt.json').read_bytes();sem=json.loads(semraw);assert sem['status']=='PASS' and sem['new_fast_semantic']['full_historical_streams_exact']
    paths=[(a.semantic_build/(k+'.so')).resolve() for k in ('regular','fast')]
    assert all(sha(q.read_bytes())==sem['graphs'][k]['link_sha256s'][0] for q,k in zip(paths,('regular','fast')))
    harness=ROOT/'tests/linux_sort_bsearch_fast_consumer_host_v1.c';processes=[];checks={}
    with tempfile.TemporaryDirectory(dir=a.output.resolve()) as t:
        exe=Path(t)/'bench';S.run(['gcc','-O2','-Wall','-Wextra','-Werror',harness,'-ldl','-o',exe],check=True,capture_output=True)
        for i,(order,oporder) in enumerate((('ABBABAAB','012'),('BAABABBA','210'))):
            r=S.run([str(exe),*map(str,paths),order,oporder],check=True,capture_output=True,timeout=60);assert not r.stderr;rows=[]
            for text in r.stdout.decode().splitlines():
                op,k,v,ns,digest,calls=text.split(',');rows.append({'op':int(op),'index':int(k),'variant':v,'elapsed_ns':int(ns),'checksum':digest,'calls':int(calls)})
            groups={}
            for op,name in enumerate(('sort','bsearch','sort_bsearch_pair')):
                q=[x for x in rows if x['op']==op];assert ''.join(x['variant'] for x in q)==order and len({x['checksum'] for x in q})==1
                key=q[0]['checksum'];assert name not in checks or checks[name]==key;checks[name]=key
                med={v:T.median(x['elapsed_ns']/x['calls'] for x in q if x['variant']==v) for v in 'AB'}
                ratios=[]
                for j in (0,4):
                    sub=q[j:j+4];ratios.append(T.mean(x['elapsed_ns'] for x in sub if x['variant']=='B')/T.mean(x['elapsed_ns'] for x in sub if x['variant']=='A'))
                groups[name]={'median_ns_per_entry':med,'fast_over_regular':med['B']/med['A'],'within_ABBA_ratios':ratios}
            processes.append({'process':i+1,'order':order,'operation_order':oporder,'groups':groups,'records':rows,'stdout_sha256':sha(r.stdout)})
            (a.output/f'host_stdout_{i+1}.txt').write_bytes(r.stdout)
        out={'status':'PASS','scope':'two-process host copied numeric array cost only','semantic_receipt_sha256':sha(semraw),'harness_sha256':sha(harness.read_bytes()),'harness_binary_sha256':sha(exe.read_bytes()),'historical_graph_image_sha256s':[sha(q.read_bytes()) for q in paths],'checksums':checks,'all_3_operations_independent_preflight':True,'synthetic_rows':64,'array_words':64,'copy_overhead_included_same_both':True,'processes':processes,'total_timed_calls':sum(x['calls'] for q in processes for x in q['records']),'host_performance_only':True,'production_integration':False,'full_linux':'HOLD'}
    (a.output/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='processes'}));print(json.dumps([p['groups'] for p in processes]))
if __name__=='__main__':main()
