#!/usr/bin/env python3
"""Actual ordinary anonymous numerical packet caller guard, exact historical rows."""
import sys,hashlib,struct,subprocess,json,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
out=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_cross_dso_stack_v1_run as old
enc=dict(old.ENC);enc['sar']=(bytes.fromhex('48d3f8'),'rax,cl');enc['setg']=(bytes.fromhex('0f9fc0'),'al');stack.ORDINARY|=set(enc)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return h.hexdigest()
p=out/'corpus.bin'
h=hashlib.sha256();count=0
with p.open('rb') as f:
 while (header:=f.read(20)):
  size,status,value=struct.unpack('<QQi',header)
  assert 24<=size<=1032
  row=f.read(size);assert len(row)==size
  h.update(row+struct.pack('<Qi',status,value));count+=1
assert count==36509 and h.hexdigest()=='61326405b9f51aab86232667e65b741baa8e17882dda48b1d87fab5c906cfb89'
report={}
for side in ('forward','reverse'):
 lib=out/(side+'.so');e=elf(lib.read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'))
 name='native_linux_polynomial_calc32_linked_v1';syms={name:e['symbols'][name]['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],syms,-1,16384);q=an.function(syms[name]);bound=3*(q['bytes']+8)+4096
 assert q['return_sites']>0 and bound<=16384 and all((ins[a].raw,ins[a].operands)==enc[ins[a].operation] for a in an.decoded_reachable if ins[a].operation in enc)
 assert not any(ins[a].operation in old.FORBIDDEN for a in an.decoded_reachable)
 exe=out/(side+'-guard')
 subprocess.run(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-pthread','-fPIE','-pie',str(HERE/'guard.c'),'-L'+str(out),'-Wl,-z,now','-Wl,-rpath,$ORIGIN','-l:'+lib.name,'-o',str(exe)],check=True)
 z=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(p)],capture_output=True,timeout=90)
 assert z.returncode==0,z
 r=json.loads(z.stdout);assert r['calls']==36509+40 and r['mismatches']==0 and r['stack_bytes']==16384 and r['caller_reserve_verified']==4096 and r['guard_faults']==2
 report[side]={'library':sha(lib),'consumer':sha(exe),'raw':q['bytes'],'conservative':bound,'observed':r}
# Small independent wrong expected packet, no second 54MB copy.
bad=out/'wrong-small.bin'
with p.open('rb') as f:
 header=f.read(20);size=struct.unpack('<Q',header[:8])[0];b=bytearray(header+f.read(size))
b[16]^=1;bad.write_bytes(b)
z=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(out/'forward-guard'),str(bad)],capture_output=True,timeout=90)
assert z.returncode==1 and json.loads(z.stdout)['mismatches']==1
report['wrong_expected']={'exit':z.returncode,'observed':json.loads(z.stdout)}
report['corpus_sha256']=sha(p)
(out/'stack-guard.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report))
