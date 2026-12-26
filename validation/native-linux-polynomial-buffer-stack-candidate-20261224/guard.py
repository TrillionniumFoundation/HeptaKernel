#!/usr/bin/env python3
"""Actual separately mapped user-space stack and caller-owned numeric packet buffers."""
import hashlib,json,pathlib,subprocess,sys,tempfile,struct,shutil
P=pathlib.Path;here=P(__file__).resolve().parent
pack,original,datadir=map(lambda p:P(p).resolve(),sys.argv[1:4]);corpus=datadir/'guard-rows.bin';rec=json.loads((datadir/'receipt.json').read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
raw=corpus.read_bytes();assert sha(raw)==rec['guard_rows_sha256'] 
pos=rows=0
while pos<len(raw):
 pl=struct.unpack_from('<Q',raw,pos)[0];pos+=40+pl;rows+=1
assert pos==len(raw) and rows==rec['guard_rows']
results=[]
with tempfile.TemporaryDirectory() as tmp:
 t=P(tmp);bad=t/'wrong-expected.bin';b=bytearray(raw);expected=struct.unpack_from('<Q',b,32)[0];struct.pack_into('<Q',b,32,expected^1);bad.write_bytes(b)
 for symbol in ['native_linux_polynomial_calc_v1','native_linux_polynomial_calc_linked_v1']:
  for name,lib in [('forward',pack/'ordinary_math_v15.so'),('reverse',pack/'reverse.so'),('original',original/'ordinary_math_v15.so')]:
   work=t/(symbol+'-'+name);work.mkdir();dest=work/'libnumbers.so';shutil.copyfile(lib,dest)
   exe=work/'guard';subprocess.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread','-DENTRY='+symbol,str(here/'guard.c'),'-L'+str(work),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
   for label,source in [('positive',corpus),('wrong_expected',bad)] if name=='forward' else [('positive',corpus)]:
    r=subprocess.run([str(exe),str(source)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(1 if label=='wrong_expected' else 0),(name,label,r.returncode,r.stderr,r.stdout)
    q=json.loads(r.stdout);assert q['calls']==rec['guard_rows'] and q['mismatches']==(1 if label=='wrong_expected' else 0) and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2
    results.append({'symbol':symbol,'link':name,'case':label,'library_sha256':sha(lib.read_bytes()),'elf_sha256':sha(exe.read_bytes()),'exit':r.returncode,**q})
print(json.dumps({'corpus_sha256':sha(raw),'guard_source_sha256':sha((here/'guard.c').read_bytes()),'original_math_pack_conservative_hold_preserved':True,'actual_results':results,'scope':'Ordinary fixed-size caller buffers, exact original arithmetic only, isolated host guard tests; not real kernel stack or kernel pointers.'},sort_keys=True,indent=2))
