#!/usr/bin/env python3
"""Cold exact remote selected source replay; no full checkout."""
import pathlib,subprocess,hashlib,json,sys
P=pathlib.Path
repo,oldpack,oldcheckout,external,cc,dest=map(lambda p:P(p).resolve(),sys.argv[1:7])
head='c7775e866e0368b15315be6c67f6c4ae7cbf11f9';dest.mkdir(exist_ok=False)
paths=['validation/native-linux-math-closure-v15-20261224/paths.txt','validation/native-linux-math-closure-v15-20261224/receipt.json','validation/native-linux-math-pack-stack-v15-20261224/analyze.py','validation/native-linux-math-pack-all-exports-v15-20261224/receipt.json','validation/native-linux-math-pack-c-abi-all-v15-20261224/run.py','validation/native-linux-math-stack-alternate-pack-20261224/build.py','validation/native-linux-math-stack-alternate-pack-20261224/build.json','validation/native-linux-math-stack-alternate-pack-20261224/static.json','validation/native-linux-math-stack-alternate-pack-20261224/c_abi.json','validation/native-linux-math-stack-alternate-pack-20261224/analyze.py','validation/native-linux-math-stack-alternate-pack-20261224/c_abi.py','validation/native-linux-log2-round-power-stack-candidate-20261224/candidate.hepta','validation/native-linux-intlog-stack-candidate-20261224/candidate.hepta']
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def git(*args):return subprocess.check_output(['git','-C',str(repo),*args])
ids={}
for p in paths:
 b=git('show',head+':'+p);v=git('rev-parse',head+':'+p).decode().strip();assert blob(b)==v
 q=dest/p;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b);ids[p]=v
p=dest/'validation/native-linux-math-stack-alternate-pack-20261224';o=dest/'alternate'
def execute(script,args,expect):
 raw=subprocess.check_output([sys.executable,str(p/script),*map(str,args)])
 assert raw==(p/expect).read_bytes();return sha(raw)
replayed={'build':execute('build.py',[dest,oldpack,o,cc],'build.json'),'static':execute('analyze.py',[o,dest/'validation/native-linux-math-closure-v15-20261224',oldcheckout,external],'static.json'),'c_abi':execute('c_abi.py',[o,dest/'validation/native-linux-math-pack-all-exports-v15-20261224/receipt.json'],'c_abi.json')}
# Current hardened builder independently reruns the identical pack. An
# altered source byte in this private cold selection must refuse.
hardened=repo/'validation/native-linux-math-stack-alternate-pack-20261224/build.py'
lockcheck=dest/'lockcheck';args=[sys.executable,str(hardened),str(dest),str(oldpack)]
raw=subprocess.check_output([*args,str(lockcheck),str(cc)]);assert sha(raw)==replayed['build']
changed=dest/'validation/native-linux-log2-round-power-stack-candidate-20261224/candidate.hepta';original=changed.read_bytes()
try:
 changed.write_bytes(original+b'\n')
 refusal=dest/'refused'
 r=subprocess.run([*args,str(refusal),str(cc)],capture_output=True)
 assert r.returncode!=0 and b'candidate_source_blob' in r.stderr and not (refusal/'receipt.json').exists()
finally:changed.write_bytes(original)
print(json.dumps({'source_head':head,'selected_remote_blobs':ids,'exact_replayed_receipts_sha256':replayed,'actual_alternate_elf_sha256':sha((o/'ordinary_math_v15.so').read_bytes()),'actual_reverse_elf_sha256':sha((o/'reverse.so').read_bytes()),'actual_catalog_sha256':sha((o/'catalog.json').read_bytes()),'hardened_builder_blob':blob(hardened.read_bytes()),'changed_source_refused_before_accepted_receipt':True,'scope':'Cold fixed remote ordinary user-space alternate selected files with 90 original object byte reuse, exact build/static/C all-export receipts. No new original kernel or production claim.'},sort_keys=True,indent=2))
