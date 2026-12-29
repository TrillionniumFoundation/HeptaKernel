#!/usr/bin/env python3
"""All lengths of the anonymous immutable fixed-envelope neutral ELF emitter."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_rodata_object_v1 as old
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='f2a19950c28547d1b337b060348020fa65540b86a440b9b057aaf0fe6dc04dd2'
OBJ='ac022ce63a8d9cbff34930b6c35219370eb0de4f25e998b1765fdc32066b4ed0'
def inspect(raw,data):
 n=len(data)
 assert raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 assert struct.unpack_from('<HHIQQQIHHHHHH',raw,16)==(1,62,1,0,0,440,0,64,0,0,64,6,4)
 assert struct.unpack_from('<IBBHQQ',raw,344)==(1,0x11,0,1,0,n)
 assert raw[64:64+n]==data and raw[64+n:320]==bytes(256-n)
 assert struct.unpack_from('<IIQQQQIIQQ',raw,504)==(1,1,2,0,64,n,0,0,16,0)
 # Normalize only the two variable sizes and payload padding, then apply the fixed independently tested parser.
 norm=bytearray(raw);struct.pack_into('<Q',norm,360,256);struct.pack_into('<Q',norm,536,256);old.inspect(bytes(norm),data+bytes(256-n))
 return {'length':n,'sha256':sha(raw),'data_sha256':sha(data)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_rodata_bounded_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_rodata_bounded_v1.py','--check').decode().strip()==SRC
 fixture=R/'tests/fixtures/hia_neutral_rodata_bounded_v1'
 rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
 rows=[];links=[];guards=[];invalid=[];c_count=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[];fs=[];stacks=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_rodata_bounded_v1'}
  for name in ('cold-a','cold-b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(name+'.o');o.write_bytes(obj);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   stacks.append(sm.analyze(so,4));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_rodata_bounded_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;fs.append(f)
   gx=d/(name+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fixture/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':20,'guard_faults':8};guards.append(g)
  assert stacks[0]==stacks[1]
  selected={1,2,7,8,15,16,31,63,64,127,128,255,256}
  (d/'consumer.c').write_bytes((fixture/'consumer.c').read_bytes())
  for pattern,p in enumerate(patterns):
   for n in range(257):
    data=p[:n];buf=ctypes.create_string_buffer(b'\xa6'*16+data+b'\xc9'*16,32+n);out=[]
    for f in fs:
     o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*824+b'\x6b'*16,856)
     assert f(ctypes.addressof(buf)+16 if n else None,n,ctypes.addressof(o)+16,824)==824
     assert buf.raw==b'\xa6'*16+data+b'\xc9'*16 and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;out.append(o.raw[16:-16])
    assert out[0]==out[1];row=inspect(out[0],data);row['pattern']=pattern;rows.append(row)
    if n==0 and pattern==0:
     z=d/'zero.o';z.write_bytes(out[0]);assert b'OBJECT  GLOBAL' in run('readelf','-Ws',z) and not run('nm','-u',z).strip()
    if n not in selected or pattern!=3:continue
    h=d/'hia.o';h.write_bytes(out[0]);assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
    vals=','.join(map(str,data))
    (d/'ref.c').write_text('const unsigned char __ordinary_rodata[]={'+vals+'};\n')
    (d/'expected.c').write_text('#include <stddef.h>\nconst unsigned char expected[]={'+vals+'};\nconst size_t count='+str(n)+';\n')
    for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
     for arm,provider in [('C','ref.c'),('HIA','hia.o')]:
      exe=d/'compare';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','consumer.c','expected.c',provider,'-Wl,-z,noexecstack','-o',exe,cwd=d)
      assert subprocess.run([str(exe)],capture_output=True).returncode==0
      links.append({'length':n,'profile':prof,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'exit':0});c_count+=n
    wrong=bytearray(out[0]);wrong[64+n-1]^=1;(d/'wrong.o').write_bytes(wrong)
    run('cc','-O2','-ffile-prefix-map='+str(d)+'=.','consumer.c','expected.c','wrong.o','-Wl,-z,noexecstack','-o','wrong',cwd=d)
    assert subprocess.run([str(d/'wrong')],capture_output=True).returncode==2
    for pos in [360,536]:
     bad=bytearray(out[0]);struct.pack_into('<Q',bad,pos,n+1)
     try:inspect(bytes(bad),data);raise RuntimeError('malformed metadata accepted')
     except AssertionError:pass
  for f in fs:
   for il,ol in [(257,824),(2**64-1,824),(1,823),(0,825),(256,0)]:
    o=ctypes.create_string_buffer(b'\xa5'*824,824)
    assert f(None,il,o,ol)==BAD and o.raw==b'\xa5'*824;invalid.append([il,ol])
 report={'schema':'hia-neutral-rodata-bounded-v1','status':'PASS_NEUTRAL_BOUNDED_DATA_OBJECT_ONLY','source_sha256':SRC,'object_sha256':OBJ,'compiler_sha256':abi.COMP,'strict_static':stacks[0],'all_length_pattern_rows':rows,'actual_hia_emissions':len(rows)*2,'actual_external_C_runs':len(links),'actual_external_C_values_compared':c_count,'external_link_observations':links,'actual_wrong_data_controls':len(selected),'metadata_negative_controls':2*len(selected),'actual_malformed_refusals':invalid,'guard_profiles':guards,'scope':'Anonymous ordinary read-only data 0..256 bytes, fixed 824-byte ELF64 envelope, no actual Linux data symbols, no compiler syntax change, no native prelink admission or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_hia_emissions','actual_external_C_runs','actual_external_C_values_compared','actual_wrong_data_controls')}))
if __name__=='__main__':main()
