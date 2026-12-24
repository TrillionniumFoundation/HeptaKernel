#!/usr/bin/env python3
"""Full locked ordinary polynomial consumer cost, old/new and defined original C."""
import argparse,hashlib,json,pathlib,statistics,subprocess,sys,tarfile,tempfile,struct
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
sys.path.insert(0,str(root/'tests'))
import test_linux_polynomial_calc_v1_native as old
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--archive',required=True,type=P);ap.add_argument('--old-pack',required=True,type=P);ap.add_argument('--new-pack',required=True,type=P);x=ap.parse_args()
 oldpack=x.old_pack.resolve()/'ordinary_math_v15.so';newpack=x.new_pack.resolve()/'ordinary_math_v15.so'
 assert sha(oldpack.read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
 assert sha(newpack.read_bytes())=='fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861'
 rec=json.loads((root/'validation/native-linux-polynomial-buffer-stack-candidate-20261224/receipt.json').read_text())
 with tempfile.TemporaryDirectory() as tmp:
  t=P(tmp)
  with tarfile.open(x.archive,'r:gz') as a:raw=a.extractfile('poly64_stack_run/guard-rows.bin').read()
  assert sha(raw)==rec['guard_rows_sha256'];corpus=t/'rows.bin';corpus.write_bytes(raw);old.verify_lock();originals=old.c_refs(t)
  assert len(originals)==3
  exe=t/'bench';subprocess.check_call(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-fno-omit-frame-pointer',str(here/'bench.c'),'-ldl','-o',str(exe)])
  cmd=[str(exe),str(corpus),str(oldpack),str(newpack),str(t/'O2.so'),'20']
  q=subprocess.run(cmd,capture_output=True,text=True);assert q.returncode==0,(q.returncode,q.stderr,q.stdout[-500:])
  rows=[json.loads(l) for l in q.stdout.splitlines()]
  assert len(rows)==9*21
  for defined,count in [(0,rec['guard_rows']),(1,rec['valid_c_defined_rows'])]:
   subset=[v for v in rows if v['defined_only']==defined]
   assert all(v['calls']==count and v['mismatches']==0 for v in subset)
   assert len({v['checksum'] for v in subset})==1
  # An incorrect expected value is caught on the actual first warm arm.
  bad=bytearray(raw);w=struct.unpack_from('<Q',bad,32)[0];struct.pack_into('<Q',bad,32,w^1);p=t/'bad.bin';p.write_bytes(bad)
  badrun=subprocess.run([str(exe),str(p),*cmd[2:-1],'0'],capture_output=True,text=True)
  assert badrun.returncode==1 and json.loads(badrun.stdout.splitlines()[0])['mismatches']==1
  summary={}
  for defined in (0,1):
   s={}
   for name in sorted({v['arm'] for v in rows if v['defined_only']==defined}):
    vals=[v['elapsed_ns'] for v in rows if v['defined_only']==defined and v['arm']==name and v['round']>=0]
    assert len(vals)==20;s[name]={'median_ns':statistics.median(vals),'min_ns':min(vals),'max_ns':max(vals)}
   s['new_over_old_standalone']=s['new_standalone']['median_ns']/s['old_standalone']['median_ns']
   s['new_over_old_linked']=s['new_linked']['median_ns']/s['old_linked']['median_ns']
   summary[str(defined)]=s
  out={'source_corpus_sha256':sha(raw),'old_pack_sha256':sha(oldpack.read_bytes()),'new_pack_sha256':sha(newpack.read_bytes()),'C_reference_object_sha256':sha((t/'O2.so').read_bytes()),'consumer_elf_sha256':sha(exe.read_bytes()),'cold_compiler':'gcc -O2, original pinned C source','rounds':20,'measurement':'one process; warmup each arm; twenty rotated rounds of copied-input call+validation caller; each arm position-balanced in both domains; full-arm five rotations with three forward and two reverse, defined-only four rotations with two each direction; CLOCK_MONOTONIC_RAW; no CPU pin or concurrency isolation','summary':summary,'rows':rows,'bad_expected_exit':badrun.returncode,'scope':'Ordinary copied numeric user-space cost only; not kernel, device, scheduling or production throughput.'}
 print(json.dumps(out,sort_keys=True,indent=2))
if __name__=='__main__':main()
