#!/usr/bin/env python3
"""Portable relative-path C oracle rebuild for pinned anonymous packed-record predicate."""
import argparse,ctypes,hashlib,json,os,random,shutil,struct,subprocess,tempfile
from pathlib import Path
from hia_neutral_elf32_symrel_validate_v1 import oracle,wire,synthetic,BAD
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):return subprocess.run([str(a) for a in args],check=True,capture_output=True,**kw).stdout
def main():
 p=argparse.ArgumentParser();p.add_argument('--report',type=Path,required=True);a=p.parse_args()
 fix=R/'tests/fixtures/hia_neutral_elf32_symrel_validate_v1';known=json.loads((fix/'known_metadata.json').read_text())
 krows=[bytes.fromhex(x['metadata_hex']) for x in known]
 assert all(sha(b)==x['metadata_sha256'] and oracle(b)!=BAD for b,x in zip(krows,known))
 rng=random.Random(20261225);pos=[synthetic(rng,i) for i in range(1024)]
 assert all(oracle(b)!=BAD for b in pos)
 # Exact upper ends, empty string table, both kinds, adjacent disjoint intervals, max distinct symbol count.
 edge=[wire([(0,)*6,(1,0,1,17,0,1)],b'\0x\0',[],1),wire([(0,)*6,(1,0,0,16,0,0)],b'\0x\0',[(x*4,257+(x%2)) for x in range(16)],64),wire([(0,)*6,(1,511,1,18,0,1)],b'\0'+b'A'*510+b'\0',[],512)]
 assert all(oracle(b)!=BAD for b in edge)
 # Every byte, three values; not presumed invalid since unused text and valid alternatives exist.
 mutations=[]
 for b in krows+edge+pos[:12]:
  for i,x in enumerate(b):
   for y in (x^1,0,255):
    z=bytearray(b);z[i]=y;mutations.append(bytes(z))
 # Length and numeric boundary compositions.
 malformed=[]
 for b in krows+edge:
  malformed.extend(b[:i] for i in range(len(b)))
  malformed.extend((b+b'\0',b+b'\xff'*2048))
  for i in (0,4,8,12,16,32,36,40,44):
   for x in (0,1,2,16,17,255,256,512,513,0xffffffff):
    z=bytearray(b);struct.pack_into('<I',z,i,x);malformed.append(bytes(z))
 randoms=[rng.randbytes(rng.randrange(0,2100)) for _ in range(2048)]
 partitions=[('known_previous_metadata',krows),('generated_valid',pos+edge),('byte_mutations',mutations),('length_and_field_limits',malformed),('random',randoms)]
 original=R/'validation/hia-neutral-elf32-symrel-validate-v1-20261225/report.json';prior=json.loads(original.read_text())
 assert sha(original.read_bytes())=='4691a0bda858c230818312944c04e70bf8f8462acf50dfbc6b33d6c201a87811'
 rel=Path('tests/fixtures/hia_neutral_elf32_symrel_validate_v1/reference.c');source=(R/rel).read_bytes();assert sha(source)=='1f58260c3be0c52c263ae82cf3444cf8fad2d12b376da715d17282371f4ffb44'
 libs=[];fs=[];profiles=[];negative=[];digest=hashlib.sha256();counts=[]
 with tempfile.TemporaryDirectory() as t1,tempfile.TemporaryDirectory() as t2:
  roots=[Path(t1),Path(t2)]
  for d in roots:
   src=d/rel;src.parent.mkdir(parents=True);src.write_bytes(source)
   for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
    out='oracle-'+name+'.so';run('cc','-std=c11',*opts,'-fPIC','-shared',rel,'-o',out,cwd=d)
    lib=ctypes.CDLL(str(d/out));libs.append(lib);f=lib.neutral_symrel;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   nsrc=b'#include <stdint.h>\nint main(void){volatile unsigned shift=64; volatile uint64_t one=1; return (int)(one<<shift); }\n'
   (d/'negative.c').write_bytes(nsrc);run('cc','-std=c11','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','negative.c','-o','negative',cwd=d)
   r=subprocess.run([str(d/'negative')],cwd=d,capture_output=True);assert r.returncode!=0 and b'negative.c:' in r.stderr and b'shift exponent 64' in r.stderr
   negative.append({'returncode':r.returncode,'relative_source_diagnostic_present':True,'expected_sanitizer_shift_diagnostic':True,'stderr_sha256':sha(r.stderr),'executable_sha256':sha((d/'negative').read_bytes())})
  for name in ('O0','O2','UBSan'):
   x=roots[0]/('oracle-'+name+'.so');y=roots[1]/('oracle-'+name+'.so');assert x.read_bytes()==y.read_bytes()
   profiles.append({'name':name,'root_a_sha256':sha(x.read_bytes()),'root_b_sha256':sha(y.read_bytes()),'full_elf_byte_identical':True,'published_absolute_path_sha256':prior['actual_C_profiles'][name],'relative_path_string_observed':str(rel).encode() in run('strings',x)})
  assert profiles[-1]['relative_path_string_observed'] and profiles[-1]['root_a_sha256']!=prior['actual_C_profiles']['UBSan']
  assert negative[0]==negative[1]
  for name,rows in partitions:
   good=bad=0
   for raw in rows:
    want=oracle(raw);i=ctypes.create_string_buffer(raw,max(1,len(raw)));assert all(f(i,len(raw))==want for f in fs) and i.raw[:len(raw)]==raw
    digest.update(struct.pack('<I',len(raw))+raw+struct.pack('<Q',want))
    if want==BAD:bad+=1
    else:good+=1
   counts.append({'partition':name,'rows':len(rows),'accepted':good,'rejected':bad})
 assert digest.hexdigest()==prior['corpus_sha256'] and counts==prior['partitions']
 report={'schema':'neutral-elf32-symrel-portable-c-oracle-v1','status':'PASS_TWO_FRESH_ROOT_FULL_C_ELFS_BYTE_IDENTICAL','exact_source_sha256':sha(source),'prior_original_report_sha256':sha(original.read_bytes()),'relative_source_argv':str(rel),'cc_executable_sha256':sha(Path(shutil.which('cc')).resolve().read_bytes()),'profiles':profiles,'actual_C_calls':6*sum(x['rows'] for x in counts),'partitions':counts,'corpus_sha256':digest.hexdigest(),'actual_sanitizer_negative_profiles':negative,'scope':'Separate portable relative source-path C oracle builds in two fresh roots with identical relative argv. Prior absolute-path report and exact SHA retained. All original anonymous metadata corpus fields unchanged; no input objects loaded/linked/executed, no HIA compiler or kernel change; separate intentional ordinary integer shift sanitizer control only.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_C_calls':report['actual_C_calls'],'UBSan_sha256':profiles[-1]['root_a_sha256']}))
if __name__=='__main__':main()
