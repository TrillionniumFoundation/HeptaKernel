#!/usr/bin/env python3
"""Replay seven fixed remote ordinary value verifiers without modifying them."""
import argparse,hashlib,json,pathlib as P,subprocess as S,sys
p=argparse.ArgumentParser();p.add_argument('--stage',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];stage=args.stage.resolve();build=args.build.resolve();compiler=args.compiler.resolve();qemu=args.qemu_i386.resolve()
lock=json.loads((root/'compatibility/native-linux-ordinary-crc-libgcc-remote-replay-v1-lock.json').read_text())
def ident(data):return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest())
def check(data,expected):
 got=ident(data)
 for k in ('bytes','sha256','git_blob_sha1'):
  if got[k]!=expected[k]:raise ValueError(k+' identity mismatch')
 return got
def check_sha(p,expected):
 got=hashlib.sha256(p.read_bytes()).hexdigest()
 if got!=expected:raise ValueError('tool identity mismatch')
check_sha(compiler,lock['compiler_sha256']);check_sha(qemu,lock['qemu_i386_sha256'])
up=stage/'upstream'
for path,expected in lock['upstream'].items():check((up/P.Path(path).name).read_bytes(),expected)
remote_files=0;controls={}
def negative(tag,data,expected):
 try:check(data+b'x',expected)
 except ValueError as e:controls[tag]=str(e)
 else:raise AssertionError('accepted drift '+tag)
# Real same preflight identity routine on deliberate distinct source,
# source-lock, receipt and upstream byte mutations; no build is attempted.
for part in lock['parts']:
 for f in part['files']:
  assert f['head']==part['head'] and f['part']==part['part']
  data=(stage/part['part']/f['path']).read_bytes();check(data,f);remote_files+=1
  if part['part']=='crc78':
   if f['path'].startswith('src/'):negative('source_byte_drift',data,f)
   if f['path'].startswith('compatibility/'):negative('source_lock_byte_drift',data,f)
   if f['path'].startswith('validation/'):negative('receipt_byte_drift',data,f)
orig_name='lib/crc/crc7.c';negative('upstream_byte_drift',(up/'crc7.c').read_bytes(),lock['upstream'][orig_name])
try:check_sha(compiler,'0'*64)
except ValueError as e:controls['compiler_pin_drift']=str(e)
else:raise AssertionError('compiler wrong expected pin accepted')
try:check_sha(qemu,'0'*64)
except ValueError as e:controls['qemu_pin_drift']=str(e)
else:raise AssertionError('qemu wrong expected pin accepted')
build.mkdir(parents=True,exist_ok=False);reports=[]
for part in lock['parts']:
 r=stage/part['part'];f=next(f for f in part['files'] if f['path'].startswith('tools/'));old=next(f for f in part['files'] if f['path'].startswith('validation/'))
 cmd=[sys.executable,str(r/f['path']),'--compiler',str(compiler),'--upstream',str(up),'--build',str(build/part['part'])]
 if part['part'].startswith('libgcc'):cmd+=['--qemu-i386',str(qemu)]
 result=S.run(cmd,stdout=S.PIPE,stderr=S.PIPE)
 if result.returncode or result.stderr:raise RuntimeError(part['part']+' '+str(result.returncode)+' '+result.stderr.decode(errors='replace'))
 expected=(r/old['path']).read_bytes()
 (build/(part['part']+'-receipt.json')).write_bytes(result.stdout)
 if result.stdout!=expected:
  raise RuntimeError(part['part']+' historical receipt drift')
 evidence=json.loads(result.stdout)
 reports.append(dict(part=part['part'],fixed_head=part['head'],remote_verifier_blob=f['git_blob_sha1'],remote_receipt_blob=old['git_blob_sha1'],receipt_sha256=hashlib.sha256(result.stdout).hexdigest(),receipt_bytes=len(result.stdout),object_sha256=evidence['witnesses'][0]['object_sha256'],elf_sha256=evidence['witnesses'][0]['elf_sha256'],cold_object_identity_match=evidence['witnesses'][0]==evidence['witnesses'][1],terminal_exit=result.returncode,stderr_bytes=len(result.stderr),native_defined_calls=evidence.get('native_defined_calls',evidence.get('native_calls'))))
assert len({r['object_sha256'] for r in reports})==7
print(json.dumps(dict(scope=lock['scope'],linux_commit=lock['linux_commit'],remote_file_count=remote_files,upstream_source_count=len(lock['upstream']),compiler_sha256=lock['compiler_sha256'],qemu_i386_sha256=lock['qemu_i386_sha256'],unchanged_remote_verifiers=len(reports),exact_historical_receipts=len(reports),distinct_rebuilt_native_objects=len(reports),reports=reports,preflight_controls=controls,actual_linux_replacements=0),indent=2,sort_keys=True))
