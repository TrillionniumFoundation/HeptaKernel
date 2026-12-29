#!/usr/bin/env python3
"""Immutable staged anonymous packed record predicate; preserve original atomic and strict HOLDs."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
from hia_neutral_elf32_symrel_validate_v1 import oracle,wire,synthetic
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
V=[
 ('hia_neutral_elf32_symrel_staged_v1','stage_v1','6aaf7b30ba9e5d5a87fd509b492fe0c338eb3084387fee2b9268632638bd2723','d92e3a0677b7d987fd5fbe0e67844bfe0583f3344622b6b897f456ed6d5c9163'),
 ('hia_neutral_elf32_symrel_staged_inline_v1','stage_inline_v1','26a9803dac323ec3b1793b10167f3807647d7f0a2a3b4720f4c111f43aae98d4','9cc7389debc3e39b13fef2c3898e2de373e8a321fe9453a4fc8d4e8db75dbdb6')]
PHASES=('names','symbols','relocs')
def phase_oracle(b):
 if not 16<=len(b)<=2048:return (BAD,)*3
 n,s,r,e=struct.unpack_from('<4I',b)
 if not (2<=n<=16 and 2<=s<=512 and r<=16 and 1<=e<=512 and len(b)==16+16*n+s+8*r):return (BAD,)*3
 sy=list(struct.iter_unpack('<IIIBBH',b[16:16+16*n]));st=b[16+16*n:16+16*n+s];out=n|(r<<8)
 names=True
 for no,*_ in sy[1:]:
  if not 0<no<s or 0 not in st[no:]: names=False;continue
  name=st[no:st.index(0,no)]
  if not name or not all(33<=c<=126 for c in name):names=False
 symbols=not any(sy[0]) and st[0]==0 and st[-1]==0
 for _,v,size,info,other,section in sy[1:]:
  if other or not ((section==0 and (v,size,info)==(0,0,16)) or (section==1 and info in (17,18) and size and v+size<=e)):symbols=False
 relocs=True;prev=0
 for off,info in struct.iter_unpack('<II',b[16+16*n+s:]):
  target,kind=divmod(info,256)
  if not(prev<=off<=e-4 and 1<=target<n and kind in (1,2) and sy[target][3:]==(16,0,0)):relocs=False
  prev=off+4
 return tuple(out if q else BAD for q in (names,symbols,relocs))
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
 libs=[];allfs=[];profiles=[];digest=hashlib.sha256();phdigest=hashlib.sha256();counts=[];cfs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for name,suffix,s_sha,o_sha in V:
   source=(R/'src'/f'{name}.hepta').read_bytes();assert sha(source)==s_sha
   entries=['native_hia_neutral_elf32_symrel_'+phase+'_'+suffix for phase in PHASES];sm.NAMES=set(entries);stacks=[];guards=[]
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==o_sha;o=d/(name+cold+'.o');o.write_bytes(obj);so=d/(name+cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    stacks.append(sm.analyze(so,sum(l.startswith(b'fn ') for l in source.splitlines())))
    lib=ctypes.CDLL(str(so));libs.append(lib);fs=[]
    for entry in entries:
     f=getattr(lib,entry);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
    allfs.append(fs)
    wrapper=d/'wrapper.c';wrapper.write_text('#include <stdint.h>\n' + ''.join('extern uint64_t '+e+'(const void*,uint64_t);\n' for e in entries)+'uint64_t combined(const void*p,uint64_t n){uint64_t a='+entries[0]+'(p,n),b='+entries[1]+'(p,n),c='+entries[2]+'(p,n); return a==b&&b==c?a:(UINT64_C(1)<<63); }\n')
    gx=d/(name+cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-DENTRY=combined',fix/'guard.c',wrapper,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':5};guards.append(g)
   assert stacks[0]==stacks[1];profiles.append({'name':name,'source_sha256':s_sha,'object_sha256':o_sha,'static_stack':stacks[0],'guard_profiles':guards})
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   so=d/(name+'.so');run('cc','-std=c11',*opts,'-fPIC','-shared','-ffile-prefix-map='+str(d)+'=.',fix/'reference.c','-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.neutral_symrel;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;cfs.append(f)
  for name,rows in partitions:
   good=bad=0;phase_pass=[0]*3
   for raw in rows:
    want=oracle(raw);wp=phase_oracle(raw);assert (wp[0] if wp[0]==wp[1]==wp[2] else BAD)==want
    i=ctypes.create_string_buffer(raw,max(1,len(raw)))
    for fs in allfs:assert tuple(f(i,len(raw)) for f in fs)==wp,(name,raw.hex(),wp)
    assert all(f(i,len(raw))==want for f in cfs) and i.raw[:len(raw)]==raw
    digest.update(struct.pack('<I',len(raw))+raw+struct.pack('<Q',want));phdigest.update(struct.pack('<I',len(raw))+raw+struct.pack('<3Q',*wp))
    if want==BAD:bad+=1
    else:good+=1
    for j,v in enumerate(wp):phase_pass[j]+=v!=BAD
   counts.append({'partition':name,'rows':len(rows),'accepted':good,'rejected':bad,'phase_accepts':dict(zip(PHASES,phase_pass))})
  for fs in allfs:
   for f in fs:
    for n in (0,1,15,2049,2**64-1):assert f(None,n)==BAD
 total=sum(x['rows'] for x in counts)
 prior=json.loads((R/'validation/hia-neutral-elf32-symrel-validate-v1-20261225/report.json').read_text());assert digest.hexdigest()==prior['corpus_sha256']
 report={'schema':'hia-neutral-elf32-symrel-staged-v1','status':'PASS_IMMUTABLE_STAGED_SEMANTICS_SYMBOL_STAGE_STRICT_HOLD','compiler_sha256':abi.COMP,'profiles':profiles,'actual_HIA_phase_calls':len(allfs)*3*total,'actual_C_combined_calls':3*total,'partitions':counts,'corpus_sha256':digest.hexdigest(),'phase_corpus_sha256':phdigest.hexdigest(),'invalid_length_refusals':5*len(allfs)*3,'scope':'Three separate independently length/header-checked anonymous packed record phases, same immutable input; no atomic admission. Complete original corpus unchanged and per-phase Python oracle. Both staged variants preserve strict symbol-stage HOLD; names and reloc stages pass. No arbitrary object loading, links, execution or Linux kernel.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_phase_calls','actual_C_combined_calls','partitions')}))
if __name__=='__main__':main()
