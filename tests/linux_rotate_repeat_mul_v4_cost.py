#!/usr/bin/env python3
"""Exact original anonymous unsigned scalar corpus, matched same-process checked cost."""
import argparse,hashlib,importlib.util,json,statistics,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw);assert r.returncode==0,(r.returncode,r.stderr);return r.stdout
def main():
 p=argparse.ArgumentParser()
 for k in ('prior-root','compiler','analyzer','source-lock','original-summary','historical-observations','historical-negative','report'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args()
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);build=d/'complete'
  args=[str(ROOT/'tests/linux_rotate_repeat_mul_v4.py')]+[x for k in ('prior-root','compiler','analyzer','source-lock','original-summary','historical-observations','historical-negative') for x in ('--'+k,str(getattr(a,k.replace('-','_'))))]+['--build',str(build)]
  semantic=run(sys.executable,*args);assert hashlib.sha256(semantic).hexdigest()=="906a91f6d55ebc34ff52ab43668c9fd3779bc88850c33675b785999c23f236bc"
  sr=json.loads(semantic);assert sr['actual_hia_values']==180384 and sr['actual_original_c_values']==67644
  spec=importlib.util.spec_from_file_location('strict',a.analyzer);st=importlib.util.module_from_spec(spec);spec.loader.exec_module(st)
  from linux_rotate_v1_reference import EXPORTS
  st.NAMES=set(EXPORTS);strict={}
  for tag in ('old','both','mul'):
   path=build/(tag+'0.so');assert sha(path)==sr['actual_complete_graphs'][tag][0]['elf']['sha256'];v=st.analyze(path,8);assert v==sr['actual_complete_graphs'][tag][0]['strict'] and v['engineering_pass']==8;strict[tag]=v
  assert sha(build/'O2.so')==sr['original_c_profiles'][1]['sha256']
  corpus=build/'corpus.bin';assert corpus.stat().st_size==22548*32
  exe=d/'bench';run('gcc','-std=gnu11','-O2',ROOT/'tests/fixtures/linux_rotate_repeat_mul_v4/bench.c','-ldl','-o',exe)
  rr=run('taskset','-c','8',exe,*[build/(tag+'.so') for tag in ('old0','both0','mul0','O2')],input=corpus.read_bytes());rows=[json.loads(x) for x in rr.splitlines()];assert len(rows)==384
  groups=[]
  for g,n in enumerate(EXPORTS):
   pairs=[]
   for pair in range(6):
    v=[x for x in rows if x['group']==g and x['pair']==pair];assert len(v)==8 and len({x['checksum'] for x in v})==1 and all(x['calls']==sr['original_counts'][n]*32 for x in v)
    order=['old','both','mul','C','C','mul','both','old'];assert [x['name'] for x in v]==(order if pair%2==0 else ['C','mul','both','old','old','both','mul','C'])
    med={k:statistics.mean(x['ns'] for x in v if x['name']==k) for k in ('old','both','mul','C')}
    pairs.append(dict(samples=v,mul_over_old=med['mul']/med['old'],mul_over_both=med['mul']/med['both'],mul_over_C=med['mul']/med['C']))
   groups.append(dict(export=n,paired=pairs,**{'median_'+k:statistics.median(x[k] for x in pairs) for k in ('mul_over_old','mul_over_both','mul_over_C')}))
  report=dict(status='MEASURED_ORDINARY_ROTATION_ORIGINAL_CORPUS',scope='Only anonymous supplied integer words/shift values of original eight exports, no system or security state, actual kernel or memory addresses.',semantic_sha256=hashlib.sha256(semantic).hexdigest(),corpus_sha256=sha(corpus),compiler_sha256=sha(a.compiler),analyzer_sha256=sha(a.analyzer),strict_before_timing=strict,same_process=True,host_cpu=8,original_rows=22548,timed_calls=sum(x['calls'] for x in rows),prepost_calls=sum(x['prepost_calls'] for x in rows),all_results_checked=True,groups=groups)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
