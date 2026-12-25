#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original scalar bit-reverse complete graph comparison with a byte-product alternative."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_bit_reverse_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
PINS={'old':('linux_bit_reverse_values_v1','cc9efecb64597b84284d5cbae7c1a427b0390b6937dbe49533f54f1e3c97d71d','deca0aa369db34b323c3b2c838109e946f8c4324875c807e0c4c7956da93acb6'),
      'v2':('linux_bit_reverse_single_mask_v2','3b87b7aaa34d160c102b0beb4992fbdaa05767c30a15c75a5f7f2f274d57336e','f655d1c7a1add47a2806d87f7a955e2fa6c1fffd44f4cce4def976092937f9ce'),
      'v3':('linux_bit_reverse_byte_product_v3','b8fc7d534ad5d97cf1c1b01b6b3e1a2356e0f313fe3c74ed669a8fdaabff1949','ac5d68a89b152b9789608ffd3f6951fc5594e6c9da193b91d973ad44d13961b3'),
      'v4':('linux_bit_reverse_first_mask_free_v4','a98cab1b392d28a28cb253d4e1fdb2b590dc8893d760d490455a7e04de0fa6fc',None)}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','upstream-dir','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();c=a.compiler.resolve()
 assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 raw=(R/'docs/evidence/native-linux-bit-reverse-values-v1.json').read_bytes();assert sha(raw)=='7105a48ae46748868366edb420e2fd722ec040f75a4b59a1a224e9bcd5727eff';prior=json.loads(raw)
 lockraw=(R/'compatibility/native-linux-bit-reverse-values-v1-source-lock.json').read_bytes();assert ident(lockraw)==prior['source_lock'];lock=json.loads(lockraw);up=[]
 for path,row in lock['source_files'].items():
  b=(a.upstream_dir/row.get('local_name',Path(path).name)).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob'];up.append(b)
 fix=R/'tests/fixtures/linux_bit_reverse_values_v1'
 for name,row in lock['exact_excerpts'].items():
  b=(fix/name).read_bytes();assert ident(b)==row and any(b in u for u in up)
 for path,row in prior['harnesses'].items():
  if path.endswith('_run.py'):continue # original raw typed admission preserved historically
  assert ident((R/path).read_bytes())==row
 src={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(v)==PINS[k][1] for k,v in src.items())
 # 8-bit input projection covers all u64; the entire other 3 public functions are exact v2.
 assert src['v2'].split(b'fn native_linux_bitrev16_value_v1(')[1]==src['v3'].split(b'fn native_linux_bitrev16_value_v1(')[1]
 # First stage only: all selected positions belong to original input width.
 expected=src['v3']
 for name,width,low,shift in zip(cmp.NAMES[1:],(16,32,32),(255,65535,252645135),(8,16,4)):
  start=expected.index(b'fn '+name.encode()+b'(');end=expected.index(b'\nend\n',start)+5;region=expected[start:end]
  mask=(1<<width)-1;line=('  mask:u64 = const() {"value":'+str(mask)+'}\n  current:u64 = bit.and(x,mask)\n').encode()
  assert region.count(line)==1 and region.count(b'current,')==2
  expected=expected[:start]+region.replace(line,b'').replace(b'current,',b'x,')+expected[end:]
  assert (low | (low<<shift))&~mask==0
  for x in [0]+[1<<i for i in range(64)]:
   old=(((x&mask)&low)<<shift)|(((x&mask)>>shift)&low)
   new=((x&low)<<shift)|((x>>shift)&low)
   assert old==new
 assert expected==src['v4'] # complete source proof, including all unchanged bodies

 for x in range(256):
  y=((((x*0x80200802)&0x0884422110)*0x0101010101)&((1<<64)-1))>>32
  assert (y&255)==cmp.model(0,x)==int(f'{x:08b}'[::-1],2)
 stack.NAMES=set(cmp.NAMES)
 with tempfile.TemporaryDirectory() as t:
  d=Path(t)
  def build(tag,b,pin=None):
   raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (pin is None or sha(raw)==pin)
   obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so')
   run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',obj) and b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,4);assert st['engineering_pass']==4 and st['engineering_hold']==0
   abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
   return so,st,abi.read_bytes(),sha(raw)
  parts={tag:build(tag,b,PINS[tag][2]) for tag,b in src.items()}
  assert len({v[2] for v in parts.values()})==1
  # All 4 exports of all 4 providers strict before any target invocation.
  libs={};clibs={}
  for mode,extra in (('strict',[]),('wrap',['-fwrapv'])):
   so=d/(mode+'.so');flags=['-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*extra]
   run('gcc',*flags,fix/'oracle.c','-o',so);libs[mode]=so;clibs[mode]=cmp.oracle(so)
  ub=d/'strict-ub';run('gcc','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined','-DUB_CONTROL',fix/'oracle.c','-o',ub);ubrows=[]
  for mode,x in ((2,1),(3,1<<24)):
   z=subprocess.run([str(ub),str(mode),str(x)],capture_output=True,timeout=10);assert z.returncode!=0 and b'left shift' in z.stderr and b'cannot be represented' in z.stderr
   ubrows.append(dict(mode=mode,value=x,exit=z.returncode,diagnostic='signed-promoted left shift cannot be represented'))
  guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_bit_reverse_values_v1_stack.c','-o',guard,'-ldl')
  results={}
  for tag,(so,st,abi,oh) in parts.items():
   out=d/(tag+'.json');corpus=d/(tag+'.bin')
   run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--strict',libs['strict'],'--wrap',libs['wrap'],'--output',out,'--corpus',corpus)
   z=json.loads(out.read_bytes());assert z==prior['comparison'];g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==prior['actual_protected_thread']
   results[tag]=dict(object_sha256=oh,static=st,comparison=z,guard=g)
  assert len({sha((d/(tag+'.bin')).read_bytes()) for tag in parts})==1
  common=[('wrong-16-byte-shift',1,b'  sh0:u64 = const() {"value":8}',b'  sh0:u64 = const() {"value":7}'),('wrong-16-input-mask',1,b'  mask:u64 = const() {"value":65535}',b'  mask:u64 = const() {"value":255}'),('wrong-32-half-mask',2,b'  lo0:u64 = const() {"value":65535}',b'  lo0:u64 = const() {"value":65534}'),('wrong-32-last',2,b'bit.or(l4,r4)',b'bit.xor(l4,l4)'),('wrong-8x4-byte-order-mask',3,b'  lo0:u64 = const() {"value":252645135}',b'  lo0:u64 = const() {"value":252645134}'),('wrong-8x4-final',3,b'bit.or(l2,r2)',b'bit.xor(l2,l2)')]
  orig8=[('wrong-8-left-mask',0,b'{"value":15}',b'{"value":14}'),('wrong-8-swap',0,b'int.shl.checked(left0,sh0)',b'int.shr.checked(left0,sh0)')]
  new8=[('wrong-8-select-mask-analogue',0,b'{"value":36578664720}',b'{"value":36578664704}'),('wrong-8-gather-shift-analogue',0,b'{"value":32}',b'{"value":31}')]
  controls={}
  for tag,raw in src.items():
   tail=common if tag!='v4' else [u if u[0]!='wrong-16-input-mask' else ('wrong-16-input-projection-analogue',1,b'bit.and(right0,lo0)',b'bit.and(right0,sh0)') for u in common]
   for label,mode,left,right in (new8 if tag in ('v3','v4') else orig8)+tail:
    i=raw.index(b'fn '+cmp.NAMES[mode].encode()+b'(');j=raw.index(b'\nend\n',i)+5;s=raw[i:j];assert s.count(left)==1
    so,st,ab,oh=build(tag+'-'+label,raw[:i]+s.replace(left,right)+raw[j:]);assert ab==parts[tag][2];f=cmp.native(so)
    for m,x in cmp.cases():
     want=cmp.model(m,x);got=f[m](x)
     if got!=want:
      assert m==mode and all(cmp.native(parts[k][0])[m](x)==want for k in parts) and clibs['strict']['const'][m](x)==want==clibs['wrap']['generic'][m](x)
      row=dict(mode=m,value=x,expected=want,observed=got)
      if tag=='old':assert all(row[k]==prior['semantic_mutants'][label][k] for k in row)
      controls[tag+'-'+label]=dict(witness=row,strict=st,object_sha256=oh);break
    else:raise AssertionError(label)
  refuses=[]
  for k in ('v2','v3','v4'):
   z=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate.so'),str(d/'old.o'),str(d/(k+'.o'))],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr;refuses.append(z.returncode)
  report=dict(status='PASS_ORDINARY_BIT_REVERSE_FIRST_MASK_FREE',compiler_sha256=C,decoder_sha256=DEC,pins=PINS,prior_receipt_sha256=sha((R/'docs/evidence/native-linux-bit-reverse-values-v1.json').read_bytes()),math_exact_low8=256,math_first_stage_basis=195,exact_provider_abi_sha256=sha(parts['old'][2]),result=results,original_signed_ub_controls=ubrows,compiled_source_controls=controls,duplicate_alternatives_refused=refuses,scope='Only copied anonymous scalar values. Complete 4-export graphs strict before invocation. Byte body identical v3; exact first-stage projection removal in other three. Original raw admission historical, not rerun. No actual system or kernel.',full_linux='HOLD')
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
