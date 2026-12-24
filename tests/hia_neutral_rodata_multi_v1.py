#!/usr/bin/env python3
"""Four neutral immutable symbols in one ELF64 section, independent actual consumers."""
import argparse,ctypes,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63
SRC='c9333cd61280d38ca25448a97e3be7ef032f1e924beb4ba6d490201c270620dc';OBJ='98917d5bb94ffb62f920c6c1a6c7236d741cca429e74773d32652c48d85266c5'
NAMES=['__ordinary_data_a','__ordinary_data_b','__ordinary_data_c','__ordinary_data_d'];SIZES=[17,17,256,256];OFFS=[0,32,64,320]
def inspect(raw,data,only=True):
 assert raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 h=struct.unpack_from('<HHIQQQIHHHHHH',raw,16);off,n,si=h[5],h[11],h[12];assert h[0:3]==(1,62,1) and h[10]==64
 secs=[struct.unpack_from('<IIQQQQIIQQ',raw,off+i*64) for i in range(n)]
 def payload(i):
  s=secs[i];assert s[4]+s[5]<=len(raw);return raw[s[4]:s[4]+s[5]]
 def name_at(s,at):return s[at:s.index(0,at)].decode()
 names=[name_at(payload(si),x[0]) for x in secs];assert len(set(names))==len(names);sy=names.index('.symtab');strings=payload(secs[sy][6]);found={}
 for j in range(0,secs[sy][5],24):
  name,info,other,section,val,size=struct.unpack_from('<IBBHQQ',payload(sy),j)
  nm=name_at(strings,name)
  if nm not in NAMES:continue
  assert nm not in found and info==0x11 and other==0 and names[section]=='.rodata' and secs[section][2]==2
  found[nm]=(val,size,payload(section)[val:val+size],secs[section][8])
 assert len(found)==4
 pos=0;rows=[]
 for i,nm in enumerate(NAMES):
  val,size,content,align=found[nm];assert size==SIZES[i] and content==data[pos:pos+size];pos+=size
  if only:assert val==OFFS[i] and align==32
  rows.append({'name':nm,'value':val,'size':size,'alignment':align,'content_sha256':sha(content)})
 assert pos==546
 if only:
  assert len(raw)==1272 and n==6 and off==888 and set(names)=={'','.rodata','.symtab','.strtab','.shstrtab','.note.GNU-stack'} and not any(s[1] in (4,9) or s[2]&4 for s in secs)
  ro=payload(names.index('.rodata'));assert len(ro)==576 and ro[17:32]==bytes(15) and ro[49:64]==bytes(15)
 return {'object_sha256':sha(raw),'sections':names,'symbols':rows}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 source=(R/'src/hia_neutral_rodata_multi_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_rodata_multi_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_rodata_multi_v1';rng=random.Random(20261224);patterns=[bytes(546),bytes([255])*546,bytes(i%256 for i in range(546)),rng.randbytes(546)]
 rows=[];links=[];guards=[];stacks=[];negative=[];libs=[];fs=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);sos=[]
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_neutral_rodata_multi_v1'}
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);sos.append(so)
   stacks.append(sm.analyze(so,6));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_rodata_multi_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;fs.append(f)
  assert stacks[0]==stacks[1]
  (d/'consumer.c').write_bytes((fix/'consumer.c').read_bytes())
  for idx,data in enumerate(patterns):
   outputs=[]
   for f in fs:
    inp=ctypes.create_string_buffer(data,546);o=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*1272+b'\x6b'*16,1304)
    assert f(inp,546,ctypes.addressof(o)+16,1272)==1272 and inp.raw==data and o.raw[:16]==b'\x73'*16 and o.raw[-16:]==b'\x6b'*16;outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1];raw=outputs[0];rows.append(inspect(raw,data));h=d/'hia.o';h.write_bytes(raw)
   assert not run('nm','-u',h).strip() and b'There are no relocations' in run('readelf','-Wr',h)
   if idx==2:(d/'expected-multi.bin').write_bytes(raw)
   (d/'expected.bin').write_bytes(data)
   pos=0;ref=''
   for nm,size in zip(NAMES,SIZES):
    ref+='__attribute__((aligned(32))) const unsigned char '+nm+'['+str(size)+']={'+','.join(map(str,data[pos:pos+size]))+'};\n';pos+=size
   (d/'reference.c').write_text(ref)
   for prof,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
    ro=d/'reference.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','reference.c','-o',ro,cwd=d);refmeta=inspect(ro.read_bytes(),data,False)
    co=d/'consumer.o';run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.','-c','consumer.c','-o',co,cwd=d)
    for arm,obj in [('HIA_DATA',h),('C_DATA',ro)]:
     exe=d/'compare';run('cc',*opts,co,obj,'-Wl,-z,noexecstack','-o',exe);assert subprocess.run([str(exe)],capture_output=True).returncode==0;links.append({'pattern':idx,'profile':prof,'arm':arm,'elf_sha256':sha(exe.read_bytes()),'reference_meta':refmeta})
   for off in (64+16,64+32+16):
    wrong=bytearray(raw);wrong[off]^=1;(d/'wrong.o').write_bytes(wrong)
    run('cc','-O2','-ffile-prefix-map='+str(d)+'=.','consumer.c','wrong.o','-Wl,-z,noexecstack','-o','wrong',cwd=d);assert subprocess.run([str(d/'wrong')],capture_output=True).returncode==2;negative.append({'pattern':idx,'type':'wrong_17th_byte','offset':off,'exit':2})
   wrong=bytearray(raw);n=wrong.index(b'__ordinary_data_a\0');wrong[n+len('__ordinary_data_')]=ord('z');(d/'wrong-name.o').write_bytes(wrong)
   exe=d/'wrong-name';rr=subprocess.run(['cc','-O2','consumer.c','wrong-name.o','-Wl,-z,noexecstack','-o',str(exe)],cwd=d,capture_output=True);assert rr.returncode!=0 and not exe.exists() and b'undefined reference' in rr.stderr;negative.append({'pattern':idx,'type':'wrong_name_same_bytes','exit':rr.returncode})
   for off in (81,113):
    wrong=bytearray(raw);wrong[off]=1
    try:inspect(bytes(wrong),data);raise RuntimeError('wrong padding accepted')
    except AssertionError:pass
  for so in sos:
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':8};guards.append(g)
  for f in fs:
   for il,ol in [(545,1272),(547,1272),(546,1271),(546,1273)]:
    o=ctypes.create_string_buffer(b'\xa5'*1272,1272);assert f(None,il,o,ol)==BAD and o.raw==b'\xa5'*1272
 report={'schema':'hia-neutral-rodata-multi-v1','status':'PASS_FOUR_NEUTRAL_DATA_SYMBOLS_ONLY','compiler_sha256':abi.COMP,'source_sha256':SRC,'object_sha256':OBJ,'strict_static':stacks[0],'actual_HIA_emissions':len(rows)*2,'neutral_object_observations':rows,'actual_C_link_runs':len(links),'actual_C_value_comparisons':len(links)*546,'C_link_observations':links,'actual_negative_links_and_consumer_runs':negative,'metadata_padding_refusals':8,'actual_guard_profiles':guards,'malformed_no_write_refusals':8,'initial_harness_history':'First test supplied total frame count 7 instead of 6 private functions to decoder; corrected harness count only, unchanged HIA source and object.','scope':'Four anonymous neutral names, same immutable A non-W/X .rodata; 17/17/256/256 byte sizes, 32-byte section alignment, 30 zero padding bytes. Actual independent C consumers and original-C-generated anonymous data reference, not actual Linux original names/content, export machinery, kernel, native prelink or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_HIA_emissions','actual_C_link_runs','actual_C_value_comparisons')}))
if __name__=='__main__':main()
