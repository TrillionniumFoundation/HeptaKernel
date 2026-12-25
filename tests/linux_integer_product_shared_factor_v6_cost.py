#!/usr/bin/env python3
"""Same-process exact original anonymous numeric slice cost, after complete semantic gates."""
import argparse,hashlib,importlib.util,json,statistics,subprocess,sys,tempfile
from pathlib import Path
import linux_integer_hash_copied_values_v1_compare as compare
ROOT=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw);assert r.returncode==0,(r.returncode,r.stderr);return r.stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','analyzer','original-header','original-report','original-fixtures','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args()
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);build=d/'complete'
  args=[str(ROOT/'tests/linux_integer_product_shared_factor_v6.py')]+[x for k in ('compiler','analyzer','original-header','original-report','original-fixtures') for x in ('--'+k,str(getattr(a,k.replace('-','_'))))]+['--build',str(build)]
  semantic=run(sys.executable,*args);assert hashlib.sha256(semantic).hexdigest()=="a9f1f8fff7d44c9ebb42842b5adde16f0a1f3760f07c7d7393893a38a4ba9708";sr=json.loads(semantic)
  sp=importlib.util.spec_from_file_location('strict',a.analyzer);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(compare.NAMES);strict={}
  for tag in ('inline','shared'):
   so=build/(tag+'0.so');m=sr['actual_complete_graphs'][tag][0];assert sha(so)==m['elf']['sha256'];v=st.analyze(so,4);assert v==m['stack'] and v['engineering_pass']==4;strict[tag]=v
  assert sha(build/'32.so')==sr['original_c']['32']['library']['sha256']
  c=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-DBITS_PER_LONG=32',a.original_fixtures/'oracle.c','-o',c)
  # Extra ordinary noninstrumented C profile: all original defined 32-bit modes included; C64 mode remains original C64.
  cf=compare.oracle(c);cnt=0
  for mode,v,b in compare.cases():
   valid,want=compare.model(mode,v,b)
   if valid and mode!=2:
    got=cf[0](v) if mode==0 else cf[1](v,b) if mode==1 else cf[2](v,b)
    assert got==want;cnt+=1
  corpus=build/'corpus.bin';assert sha(corpus)==sr['comparison']['corpus_sha256']
  exe=d/'bench';run('gcc','-O2','-std=gnu11',ROOT/'tests/fixtures/linux_integer_product_shared_factor_v6/bench.c','-ldl','-o',exe)
  rr=run('taskset','-c','8',exe,build/'inline0.so',build/'shared0.so',c,build/'32.so',input=corpus.read_bytes());rows=[json.loads(x) for x in rr.splitlines()];assert len(rows)==72
  results=[]
  for scope,n,order in (('defined',8820,['inline','shared','original_C','original_C_UBSan','original_C_UBSan','original_C','shared','inline']),('adapter_refusal',675,['inline','shared','shared','inline'])):
   pp=[]
   for pair in range(6):
    v=[x for x in rows if x['scope']==scope and x['pair']==pair];assert len(v)==len(order) and len({x['checksum'] for x in v})==1 and all(x['calls']==n*64 and x['prepost_calls']==n*2 for x in v)
    want=order if pair%2==0 else (['original_C_UBSan','original_C','shared','inline','inline','shared','original_C','original_C_UBSan'] if scope=='defined' else ['shared','inline','inline','shared'])
    assert [x['name'] for x in v]==want
    m={k:statistics.mean(x['ns'] for x in v if x['name']==k) for k in set(order)};pp.append(dict(samples=v,**{'shared_over_'+k:m['shared']/m[k] for k in set(order)-{'shared'}}))
   results.append(dict(scope=scope,pairs=pp,**{'median_shared_over_'+k:statistics.median(x['shared_over_'+k] for x in pp) for k in set(order)-{'shared'}}))
  report=dict(status='MEASURED_ANONYMOUS_INTEGER_PRODUCT_SHARED_FACTOR',scope='Only supplied numeric values, no pointer, table, security, system or kernel state.',same_process=True,host_CPU=8,semantic_sha256=hashlib.sha256(semantic).hexdigest(),strict_before_timing=strict,original_C_O2_noninstrumented_sha256=sha(c),additional_defined_C_rows=cnt,corpus_sha256=sha(corpus),timed_calls=sum(x['calls'] for x in rows),prepost_calls=sum(x['prepost_calls'] for x in rows),all_results_checked=True,results=results)
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
