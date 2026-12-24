#!/usr/bin/env python3
"""Actual HIA neutral R_386_32/PC32 relocation arithmetic matches independently linked bytes."""
import argparse,ctypes,hashlib,importlib.util,itertools,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_call_object_v1 as call
import hia_neutral_i386_dataref_object_v1 as dataref
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;MASK=(1<<32)-1;QEMU=joint.QEMU
SRC='7edd1c99a3944413659bfe527cb9e87d82712291fe1d6857977a7d015a5a0903';OBJ='9ed177fe749105b83a30609b091dbbb5119c321cf52536d3d5e6844628a9161b'
def oracle(k,s,a,p):return (s+a-(p if k else 0))&MASK
def symbols(exe):
 result={}
 for line in run('nm','-n',exe).decode().splitlines():
  row=line.split()
  if len(row)==3:result[row[2]]=int(row[0],16)
 return result
def extract(exe,address,size):
 raw=exe.read_bytes();header=struct.unpack_from('<HHIIIIIHHHHHH',raw,16);assert header[0:3]==(2,3,1)
 shoff,n=header[5],header[11]
 for i in range(n):
  s=struct.unpack_from('<IIIIIIIIII',raw,shoff+i*40);base,off,extent=s[3],s[4],s[5]
  if s[1]==1 and s[2]&2 and base<=address and address+size<=base+extent:return raw[off+address-base:off+address-base+size]
 raise RuntimeError('section mapping missing')
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fix=R/'tests/fixtures/hia_neutral_i386_reloc_value_v1';source=(R/'src/hia_neutral_i386_reloc_value_v1.hepta').read_bytes();assert sha(source)==SRC
 rng=random.Random(20261224);edges=[0,1,0x7fffffff,0x80000000,0xfffffffc,0xffffffff];rows=list(itertools.product((0,1),edges,edges,edges));rows += [(k,rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32)) for k in (0,1) for _ in range(16384)]
 libs=[];fs=[];cfs=[];guards=[];stacks=[];patches=[];links=[];digest=hashlib.sha256();invalid=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_i386_reloc_value_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,1));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_reloc_value_v1;f.argtypes=[ctypes.c_uint64]*4+[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(cold+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':5};guards.append(g)
  assert stacks[0]==stacks[1]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   so=d/(name+'.so');run('cc','-std=c11',*opts,'-fPIC','-shared','-ffile-prefix-map='+str(d)+'=.',fix/'reference.c','-o',so);lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.neutral_reloc;f.argtypes=[ctypes.c_uint32]*4;f.restype=ctypes.c_uint32;cfs.append((name,f,sha(so.read_bytes())))
  def actual(k,s,a,p):
   want=oracle(k,s,a,p);outputs=[]
   for f in fs:
    o=ctypes.create_string_buffer(b'\x73'*8+b'\xa5'*4+b'\x6b'*8,20)
    assert f(k,s,a,p,ctypes.addressof(o)+8,4)==4 and o.raw[:8]==b'\x73'*8 and o.raw[-8:]==b'\x6b'*8;outputs.append(o.raw[8:12])
   assert outputs[0]==outputs[1]==struct.pack('<I',want);return outputs[0]
  for row in rows:
   result=actual(*row);assert all(f(*row)==oracle(*row) for _,f,_ in cfs);digest.update(struct.pack('<BIII',*row));digest.update(result)
  for f in fs:
   for tup in [(2,0,0,0,4),(0,2**32,0,0,4),(0,0,2**32,0,4),(1,0,0,2**32,4),(0,0,0,0,3),(0,0,0,0,5)]:
    o=ctypes.create_string_buffer(b'\xa5'*4,4);assert f(*tup[:4],o,tup[4])==BAD and o.raw==b'\xa5'*4;invalid+=1
  spec=joint.SCENARIOS[0];paths={}
  for key in ('chain','call','dataref','data'):
   name,sp,op=joint.PINS[key];src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.host.o');o.write_bytes(obj);so=d/(key+'.host.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   n={'chain':508,'call':552,'dataref':544,'data':664}[key];out=ctypes.create_string_buffer(n)
   if key=='chain':
    data=b''.join(struct.pack('<BI',t,v) for t,v in spec[key]);inp=ctypes.create_string_buffer(data,len(data));f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];args=[len(spec[key]),inp,len(data),out,n]
   elif key=='call':f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];args=[spec[key],out,n]
   elif key=='dataref':f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];args=[out,n]
   else:
    inp=ctypes.create_string_buffer(spec[key],256);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;args=[inp,256,out,n]
   assert f(*args)==n;o=d/(key+'.target.o');o.write_bytes(out.raw);paths[key]=o
  start=d/'start.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S','-o',start)
  co=d/'consumer.o';run('cc','-m32','-O2','-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-c',fix/'consumer.c','-o',co)
  keys=list(paths)
  for base in (0x08049000,0x09001000,0x10001000,0x20002000):
   for order in (keys,keys[::-1]):
    exe=d/'target';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-Ttext',hex(base),'--section-start=.rodata='+hex(base+0x20000),'-o',exe,start,co,*[paths[k] for k in order]);r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    syms=symbols(exe);links.append({'text_base':base,'order':order,'elf_sha256':sha(exe.read_bytes())})
    for kind,key,fn,target,off,addend,length in [(1,'call','native_hia_neutral_i386_call_v1','native_hia_neutral_i386_chain_v1',8,MASK-3,21),(0,'dataref','native_hia_neutral_i386_dataref_v1','__ordinary_rodata',15,0,26)]:
     startaddr=syms[fn];sval=syms[target];pval=startaddr+off
     word=actual(kind,sval,addend,pval);assert word==extract(exe,pval,4) and actual(kind,(sval+1)&MASK,addend,pval)!=word
     patched=bytearray(paths[key].read_bytes()[64:64+length]);patched[off:off+4]=word
     assert bytes(patched)==extract(exe,startaddr,length)
     patches.append({'text_base':base,'order':order,'kind':'R_386_PC32' if kind else 'R_386_32','synthetic_link_symbol_value':sval,'synthetic_link_place_value':pval,'wire_addend':addend,'HIA_patched_bytes_hex':word.hex(),'actual_linked_function_text_sha256':sha(patched)})
 report={'schema':'hia-neutral-i386-reloc-value-v1','status':'PASS_NEUTRAL_RELOCATION_VALUE_AND_TEXT_PATCH_ORACLE_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'object_sha256':OBJ,'static_stack':stacks[0],'guard_profiles':guards,'numeric_rows':len(rows),'actual_HIA_numeric_calls':len(rows)*2,'actual_C_numeric_calls':len(rows)*3,'C_profile_sha256':{n:h for n,_,h in cfs},'numeric_corpus_sha256':digest.hexdigest(),'invalid_no_write_refusals':invalid,'actual_independent_link_runs':links,'actual_HIA_relocation_patch_observations':patches,'actual_link_target_numeric_comparisons':len(links)*(2*(8+1024)+256),'scope':'Ordinary uint32 modulo relocation equations for exact neutral R_386_32 and PC32. Synthetic symbol/place values read from ordinary independently linked target ELF file, not live system. HIA-produced 4-byte patch and complete function text exact actual GNU ld link bytes across placements/order; QEMU runs ordinary GNU ld output, not a HIA linker. No actual kernel data/addresses or production, no generic linker/backend.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','numeric_rows','actual_HIA_numeric_calls','actual_C_numeric_calls','actual_link_target_numeric_comparisons')}))
if __name__=='__main__':main()
