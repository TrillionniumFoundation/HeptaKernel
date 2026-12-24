#!/usr/bin/env python3
"""Actual ordinary anonymous numerical packet caller guard; exact historical rows."""
import sys,hashlib,random,struct,subprocess,json,math,shutil,os
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
original=Path(sys.argv[1]).resolve()
out=Path(sys.argv[2]).resolve()
assert hashlib.sha256(original.read_bytes()).hexdigest()=="01c776878d7d8bb4facb85eb6b04150a8fcfef46d990c5caec335f33add05548"
sys.path[:0]=[str(original.parent),str(ROOT/'tests'),str(ROOT/'tools')]
from test_linux_slow_prime_v1_native import is_slow,next_slow
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_cross_dso_stack_v1_run as old
enc=dict(old.ENC);enc['sar']=(bytes.fromhex('48d3f8'),'rax,cl');enc['setg']=(bytes.fromhex('0f9fc0'),'al');stack.ORDINARY|=set(enc)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
rng=random.Random(0x7316);M=2**64-1
v=list(range(65536))+[rng.randrange(1,10000001) for _ in range(2000)]
n=list(range(8192))+[rng.randrange(1,1000001) for _ in range(500)]
high=[x for m in ((1<<32)-1,(1<<31),(1<<31)+1,(1<<30)+17,123456789,987654321) for x in (m*m,m*(m+1))]+[M]
p=out/'corpus.bin'
p.write_bytes(b''.join(struct.pack('<QQQ',0,x,int(is_slow(x))) for x in v)+b''.join(struct.pack('<QQQ',0,x,0) for x in high)+b''.join(struct.pack('<QQQ',1,x,next_slow(x)) for x in n)+struct.pack('<6Q',1,M-1,M,1,M,M))
assert sha(p)=='b3d06cf0b932b0f14417ba7a044fdf9485cf2009012c607b65f02b86e10243d7'
report={}
for side in ('forward','reverse'):
 lib=out/(side+'.so');e=elf(lib.read_bytes());t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'))
 names=('native_linux_slow_prime_values_v1','native_linux_slow_next_prime_number_v1','native_linux_slow_is_prime_number_v1')
 bounds={}
 for name in names:
  syms={name:e['symbols'][name]['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],syms,-1,16384);q=an.function(syms[name]);bound=3*(q['bytes']+8)+4096
  assert q['return_sites']>0 and bound<=16384 and all((ins[a].raw,ins[a].operands)==enc[ins[a].operation] for a in an.decoded_reachable if ins[a].operation in enc)
  assert not any(ins[a].operation in old.FORBIDDEN for a in an.decoded_reachable)
  bounds[name]={'raw':q['bytes'],'conservative':bound}
 exe=out/(side+'-guard')
 subprocess.run(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-pthread','-fPIE','-pie',str(HERE/'guard.c'),'-L'+str(out),'-Wl,-z,now','-Wl,-rpath,$ORIGIN','-l:'+lib.name,'-o',str(exe)],check=True)
 z=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(p)],capture_output=True,timeout=90)
 assert z.returncode==0,z
 r=json.loads(z.stdout);assert r['calls']==76243+63 and r['mismatches']==0 and r['stack_bytes']==16384 and r['caller_reserve_verified']==4096 and r['guard_faults']==2
 report[side]={'library':sha(lib),'consumer':sha(exe),'bounds':bounds,'observed':r}
bad=out/'wrong.bin';b=bytearray(p.read_bytes());b[16]^=1;bad.write_bytes(b)
z=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(out/'forward-guard'),str(bad)],capture_output=True,timeout=90)
assert z.returncode==1 and json.loads(z.stdout)['mismatches']==1
report['wrong_expected']={'exit':z.returncode,'observed':json.loads(z.stdout)}
report['corpus_sha256']=sha(p)
(out/'stack-guard.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report))
