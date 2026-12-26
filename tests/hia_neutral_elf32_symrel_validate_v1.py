#!/usr/bin/env python3
"""Bounded anonymous packed symbol/relocation metadata predicate; no loader or relocation application."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
V=[
 ('hia_neutral_elf32_symrel_validate_v1','a47343d49bcc09e7a92d1459b69e8c0ed53d91c6a61a6caea51742fd6774e1d2','990800c55d444fdf8843dc814800d9b0cc2f0aa46cab5b0b7a00dac69b3b3676'),
 ('hia_neutral_elf32_symrel_validate_compact_v1','7974453d532e907acf935ab0c8dc549cbb0b9fe1620df30416d0369c3f5c0616','0ecb6a7d59d49d5d56910123ec5afe0883b32ad034cde40af8277dfd267c35d5')]
def oracle(b):
 if not 16<=len(b)<=2048:return BAD
 n,s,r,e=struct.unpack_from('<4I',b)
 if not (2<=n<=16 and 2<=s<=512 and r<=16 and 1<=e<=512 and len(b)==16+16*n+s+8*r):return BAD
 sy=list(struct.iter_unpack('<IIIBBH',b[16:16+16*n]));st=b[16+16*n:16+16*n+s]
 if any(sy[0]) or st[0] or st[-1]:return BAD
 for no,v,size,info,other,section in sy[1:]:
  if not 0<no<s:return BAD
  name=st[no:].split(b'\0',1)[0]
  if not name or not all(33<=c<=126 for c in name) or other:return BAD
  if section==0:
   if (v,size,info)!=(0,0,16):return BAD
  elif not (section==1 and info in (17,18) and size and v+size<=e):return BAD
 prev=0
 for off,info in struct.iter_unpack('<II',b[16+16*n+s:]):
  target,kind=divmod(info,256)
  if not (prev<=off<=e-4 and 1<=target<n and kind in (1,2) and sy[target][3:]==(16,0,0)):return BAD
  prev=off+4
 return n|(r<<8)
def wire(sy,st,rel,e):
 return struct.pack('<4I',len(sy),len(st),len(rel),e)+b''.join(struct.pack('<IIIBBH',*x) for x in sy)+st+b''.join(struct.pack('<II',*x) for x in rel)
def synthetic(rng,i):
 n=rng.randrange(2,17);e=rng.randrange(1,513);st=bytearray(b'\0');sy=[(0,)*6];targets=[]
 for j in range(1,n):
  no=len(st);st+=bytes(rng.randrange(33,127) for _ in range(rng.randrange(1,12)))+b'\0'
  if j%2==0 or (j==1 and i%2==0):sy.append((no,0,0,16,0,0));targets.append(j)
  else:
   v=rng.randrange(e);sy.append((no,v,rng.randrange(1,e-v+1),rng.choice((17,18)),0,1))
 if i%5==0:st+=bytes(512-len(st))
 offsets=sorted(rng.sample(range(0,e-3,4),rng.randrange(min(16,e//4)+1))) if targets else []
 rel=[(o,rng.choice(targets)*256+rng.choice((1,2))) for o in offsets]
 return wire(sy,st,rel,e)
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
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
 libs=[];fs=[];cfs=[];profiles=[];digest=hashlib.sha256();counts=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for name,s_sha,o_sha in V:
   source=(R/'src'/f'{name}.hepta').read_bytes();assert sha(source)==s_sha
   sm.NAMES={'native_'+name};stacks=[];guards=[]
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==o_sha;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    stacks.append(sm.analyze(so,sum(l.startswith(b'fn ') for l in source.splitlines())))
    lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
    gx=d/(name+cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-DENTRY=native_'+name,fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':5};guards.append(g)
   assert stacks[0]==stacks[1];profiles.append({'name':name,'source_sha256':s_sha,'object_sha256':o_sha,'static_stack':stacks[0],'guard_profiles':guards})
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   so=d/(name+'.so');run('cc','-std=c11',*opts,'-fPIC','-shared','-ffile-prefix-map='+str(d)+'=.',fix/'reference.c','-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.neutral_symrel;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;cfs.append((name,f,sha(so.read_bytes())))
  for name,rows in partitions:
   good=bad=0
   for raw in rows:
    want=oracle(raw);i=ctypes.create_string_buffer(raw,max(1,len(raw)))
    observed=[f(i,len(raw)) for f in fs]+[f(i,len(raw)) for _,f,_ in cfs]
    assert all(x==want for x in observed),(name,raw.hex(),want,observed)
    assert i.raw[:len(raw)]==raw;digest.update(struct.pack('<I',len(raw))+raw+struct.pack('<Q',want))
    if want==BAD:bad+=1
    else:good+=1
   counts.append({'partition':name,'rows':len(rows),'accepted':good,'rejected':bad})
  for f in fs:
   for n in (0,1,15,2049,2**64-1):assert f(None,n)==BAD
 total=sum(x['rows'] for x in counts)
 report={'schema':'hia-neutral-elf32-symrel-validate-v1','status':'PASS_BOUNDED_METADATA_SEMANTICS_STRICT_STACK_HOLD','compiler_sha256':abi.COMP,'profiles':profiles,'known_object_metadata':known,'actual_HIA_calls':len(fs)*total,'actual_C_calls':3*total,'actual_C_profiles':{n:h for n,_,h in cfs},'partitions':counts,'corpus_sha256':digest.hexdigest(),'invalid_length_refusals':5*len(fs),'scope':'Only anonymous packed symbol/string/relocation records for one bounded target section, already extracted from prior trusted neutral objects or generated fixtures. Both variants preserve conservative stack HOLD if applicable. This is not a whole ELF parser, does not check duplicate names or arbitrary ELF semantics, and never loads, links or executes input objects. No Linux or actual kernel.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_calls','actual_C_calls','partitions')}))
if __name__=='__main__':main()
