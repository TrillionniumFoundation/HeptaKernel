#!/usr/bin/env python3
"""Preflight controls for ordinary source-only numerical library reconstruction."""
import argparse,hashlib,json,pathlib,shutil,subprocess,sys,tempfile
P=pathlib.Path;here=P(__file__).resolve().parent
def main():
 a=argparse.ArgumentParser();a.add_argument('--source-dir',required=True,type=P);a.add_argument('--external-source',required=True,type=P);a.add_argument('--compiler',required=True,type=P);x=a.parse_args()
 source=x.source_dir.resolve();external=x.external_source.resolve();cc=x.compiler.resolve();lock=json.loads((here/'source-lock.json').read_bytes());results=[]
 with tempfile.TemporaryDirectory() as tmp:
  t=P(tmp);copy=t/'input';shutil.copytree(source,copy)
  def run(label,src,ext,compiler,script=here/'build.py',existing=False,expect=''):
   out=t/label
   if existing:out.mkdir();(out/'keep').write_bytes(b'ordinary fixture unchanged')
   r=subprocess.run([sys.executable,str(script),'--source-dir',str(src),'--external-source',str(ext),'--compiler',str(compiler),'--out',str(out)],capture_output=True,text=True)
   assert r.returncode!=0 and expect in r.stderr,(label,r.returncode,r.stderr)
   assert out.exists()==existing
   if existing:assert (out/'keep').read_bytes()==b'ordinary fixture unchanged'
   assert not list(t.glob('.ordinary-math-v22-*'))
   results.append({'case':label,'exit':r.returncode,'expected_reason':expect,'published_output':False,'preexisting_fixture_preserved':existing})
  p=copy/next(q['source'] for q in lock['source_objects'] if not q['external']);raw=p.read_bytes();p.write_bytes(raw+b'\n');run('wrong-source',copy,external,cc,expect='source pin mismatch');p.write_bytes(raw)
  altered=t/'wrong-external.hepta';altered.write_bytes(external.read_bytes()+b'\n');run('wrong-external',copy,altered,cc,expect='source pin mismatch')
  missing=t/'missing.hepta';run('missing-external',copy,missing,cc,expect='FileNotFoundError')
  wrongcc=t/'wrong-compiler-input';b=bytearray(cc.read_bytes());b[-1]^=1;wrongcc.write_bytes(b);run('wrong-compiler',copy,external,wrongcc,expect='compiler pin mismatch')
  run('existing-out',copy,external,cc,existing=True,expect='explicit new output required')
  scripts=t/'wrong-lock-script';scripts.mkdir();shutil.copyfile(here/'build.py',scripts/'build.py');(scripts/'source-lock.json').write_bytes((here/'source-lock.json').read_bytes()+b'\n')
  run('wrong-lock',copy,external,cc,script=scripts/'build.py',expect='source lock identity')
 print(json.dumps({'controls':results,'all_no_new_output':True,'scope':'Ordinary numerical pack preflight; no real kernel, hardware, or privilege operation'},sort_keys=True,indent=2))
if __name__=='__main__':main()
