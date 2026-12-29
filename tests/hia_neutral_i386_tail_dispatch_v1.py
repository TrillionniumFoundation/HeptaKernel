#!/usr/bin/env python3
"""Separate emitted ordinary x64 no-frame tail adapter for exact neutral host target emitters."""
import argparse,ctypes,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_dataref_object_v1 as dataref
import hia_neutral_i386_codegen_dispatch_v1 as dispatch
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;BAD=1<<63;QEMU=joint.QEMU
SRC='f67b920b903560f7f6e1a1bdb4f8213c0631a9dc64788925e768143ade41f1f9';OBJ='43fb220697682a64c3f21f04b3d746b04038cc3bf1ab7e94129d1ff0657d271a'
KEYS=dispatch.KEYS;SIZES=dispatch.SIZES;OFFS=[0x63,0x74,0x90,0xa7,0xbb,0xd2,0xe6,0xf7]
def sections64(raw):
 h=struct.unpack_from('<HHIQQQIHHHHHH',raw,16);off,n,si=h[5],h[11],h[12]
 s=[struct.unpack_from('<IIQQQQIIQQ',raw,off+i*64) for i in range(n)]
 def payload(i):return raw[s[i][4]:s[i][4]+s[i][5]]
 def name_at(data,o):return data[o:data.index(0,o)].decode()
 names=[name_at(payload(si),r[0]) for r in s]
 return {n:(row,payload(i)) for i,(n,row) in enumerate(zip(names,s))}
def inspect(raw,expected):
 assert len(raw)==1648 and raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9)
 h=struct.unpack_from('<HHIQQQIHHHHHH',raw,16);assert h==(1,62,1,0,0,1200,0,64,0,0,64,7,5)
 ss=sections64(raw);assert ss['.text'][1]==expected and len(expected)==251
 rs=ss['.rela.text'][1];names=ss['.strtab'][1];sy=ss['.symtab'][1]
 assert len(rs)==192 and len(sy)==240
 for i,at in enumerate(OFFS,2):
  addr,info,addend=struct.unpack_from('<QQq',rs,(i-2)*24);assert (addr,info,addend)==(at,(i<<32)|4,-4)
  no,bi,other,si,val,size=struct.unpack_from('<IBBHQQ',sy,i*24);name=names[no:names.index(0,no)].decode()
  assert name=='native_'+joint.PINS[KEYS[i-2]][0] and (bi,other,si,val,size)==(0x10,0,0,0,0)
 return {'object_sha256':sha(raw),'text_sha256':sha(expected),'relocations':len(OFFS)}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','core-compiler','kernel-root','qemu-i386','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 source=(R/'src/hia_neutral_i386_tail_dispatch_v1.hepta').read_bytes();assert sha(source)==SRC and run(sys.executable,R/'tools/author_hia_neutral_i386_tail_dispatch_v1.py','--check').decode().strip()==SRC
 fix=R/'tests/fixtures/hia_neutral_i386_tail_dispatch_v1';up=a.kernel_root.resolve();sys.path[:0]=[str(up/'tools'),str(up/'tests')]
 import hia_view_prelink32 as gate32
 from hia_link_views_support import bundle,gate_call_guarded
 libs=[];functions={};providers=[];emitters=[];stacks=[];guards=[];dispatchers=[];links=[];rows=[];negative=[];targetlinks=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths={};dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.o');o.write_bytes(obj);paths[key]=o;so=d/(key+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   sm.NAMES={'native_'+name};st=sm.analyze(so,raw.count(b'\nfn '));assert st['engineering_pass']==1;providers.append({'key':key,'static':st})
   lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+name);f.restype=ctypes.c_uint64
   f.argtypes={'scalar':[ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'binary':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'chain':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'branch':[ctypes.c_void_p,ctypes.c_uint64]*2,'loop':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'call':[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64],'dataref':[ctypes.c_void_p,ctypes.c_uint64],'data':[ctypes.c_void_p,ctypes.c_uint64]*2}[key];functions[key]=f
  asm=d/'reference.o';run('cc','-c',fix/'reference.S','-o',asm);asmtext=d/'asm.bin';run('objcopy','-O','binary','--only-section=.text',asm,asmtext);code=asmtext.read_bytes()
  dis=run('objdump','-dr',asm).decode();assert '%rsp' not in dis and '%rbp' not in dis and not re.search(r'\b(push|pop|call)q?\b',dis) and dis.count('R_X86_64_PLT32')==8
  for cold in ('a','b'):
   obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ;o=d/(cold+'.o');o.write_bytes(obj);so=d/(cold+'-emitter.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   sm.NAMES={'native_hia_neutral_i386_tail_dispatch_object_v1'};stacks.append(sm.analyze(so,source.count(b'\nfn ')));assert stacks[-1]['engineering_pass']==1
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_tail_dispatch_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;emitters.append(f)
  assert stacks[0]==stacks[1]
  outs=[]
  for f in emitters:
   o=ctypes.create_string_buffer(1648);assert f(o,1648)==1648;outs.append(o.raw)
  assert outs[0]==outs[1];raw=outs[0];meta=inspect(raw,code);p=d/'adapter.o';p.write_bytes(raw)
  (d/'gate').mkdir();lg,gf,gr=gate32.load_gate(d/'gate',a.core_compiler.resolve());gcode,out,ws,mem=gate_call_guarded(gf,bundle([raw,*[x.read_bytes() for x in paths.values()]]),output_size=320,scratch_size=65536);assert gcode!=0 and out==b'\xa5'*320
  for label,adp,order in [('HIA_BYTES_FORWARD',p,list(paths)),('HIA_BYTES_REVERSE',p,list(paths)[::-1]),('GNU_AS_REFERENCE',asm,list(paths))]:
   so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',adp,*[paths[k] for k in order],'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   sym={}
   for line in run('nm','-D','--defined-only',so).decode().splitlines():
    a3=line.split()
    if len(a3)==3:sym[a3[2]]=int(a3[0],16)
   base=sym['native_hia_neutral_i386_tail_dispatch_v1'];ss=sections64(so.read_bytes());textaddr=ss['.text'][0][3];text=ss['.text'][1][base-textaddr:base-textaddr+251]
   diff=bytearray(text)
   for key,off in zip(KEYS,OFFS):
    assert text[off-1]==0xe9 and base+off+4+struct.unpack_from('<i',text,off)[0]==sym['native_'+joint.PINS[key][0]]
    diff[off:off+4]=bytes(4)
   assert bytes(diff)==code;rows.append({'arm':label,'linked_elf_sha256':sha(so.read_bytes()),'all_eight_direct_tail_targets_exact':True})
   lib=ctypes.CDLL(str(so));libs.append(lib);f=lib.native_hia_neutral_i386_tail_dispatch_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;dispatchers.append((f,so))
  rng=random.Random(20261224);specs=[*joint.SCENARIOS,{'chain':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)],'branch':(0,[],[]),'loop':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(8)],'scalar':(0,0),'binary':0,'call':0,'data':bytes(256)}]
  for k in range(8):specs.append({'chain':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'branch':(rng.getrandbits(32),[(0,k)],[(1,k)]),'loop':[(rng.randrange(5),rng.getrandbits(32)) for _ in range(k)],'scalar':(k%2,rng.getrandbits(32)),'binary':k,'call':rng.getrandbits(32),'data':rng.randbytes(256)})
  start=d/'start.o';run('cc','-m32','-c',R/'tests/fixtures/hia_neutral_i386_scalar_object_v1/start32.S','-o',start);flags=['-ffreestanding','-fno-pic','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables']
  count=0
  for si,spec in enumerate(specs):
   generated={}
   for ki,key in enumerate(KEYS):
    data=dispatch.wire(key,spec);n=SIZES[ki];out=ctypes.create_string_buffer(n);inp=ctypes.create_string_buffer(data,max(1,len(data)));f=functions[key]
    if key in ('chain','loop'):args=[len(spec[key]),inp if data else None,len(data),out,n]
    elif key in ('branch','data'):args=[inp,len(data),out,n]
    elif key=='scalar':args=[*spec[key],out,n]
    elif key in ('binary','call'):args=[spec[key],out,n]
    else:args=[out,n]
    assert f(*args)==n;expected=out.raw;os=[]
    for f,so in dispatchers:
     dst=ctypes.create_string_buffer(b'\x73'*16+b'\xa5'*n+b'\x6b'*16,n+32);assert f(ki,inp if data else None,len(data),ctypes.addressof(dst)+16,n)==n and dst.raw[:16]==b'\x73'*16 and dst.raw[-16:]==b'\x6b'*16;os.append(dst.raw[16:-16]);count+=1
    assert len(set(os))==1 and os[0]==expected
    if si<2:
     o=d/(key+'.target.o');o.write_bytes(os[0]);generated[key]=o
    if si==2 and key=='chain':(d/'input.bin').write_bytes(data);(d/'expected.bin').write_bytes(expected)
    if si==2 and key=='loop':(d/'loop-input.bin').write_bytes(data);(d/'loop-expected.bin').write_bytes(expected)
   if si<2:
    co=d/'consumer.o';run('cc','-m32','-O2',*flags,'-DSCENARIO='+str(si),'-c',R/'tests/fixtures/hia_neutral_i386_joint_target_v1/consumer.c','-o',co);exe=d/'target';run('ld','-m','elf_i386','-z','noexecstack','-e','_start','-o',exe,start,co,*generated.values());assert subprocess.run([str(qemu),str(exe)],capture_output=True).returncode==0;targetlinks.append({'scenario':si,'elf_sha256':sha(exe.read_bytes()),'numeric_comparisons':joint.COUNT})
  for f,so in dispatchers:
   for k,data,n in [(8,b'',4),(0,b'\x05'+bytes(4),508),(1,bytes(5),520),(2,bytes(6),492),(3,bytes(4),432),(3,b'\x02'+bytes(4),432),(4,b'\x0d',440),(5,bytes(3),552),(6,b'\0',544),(7,bytes(255),664),(0,b'',507)]:
    inp=ctypes.create_string_buffer(data,max(1,len(data)));o=ctypes.create_string_buffer(b'\xa5'*n,n);assert f(k,inp if data else None,len(data),o,n)==BAD and o.raw==b'\xa5'*n;negative.append({'type':'tail_dispatch_no_write','kind':k})
   gx=d/(so.stem+'-guard');run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',fix/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx,cwd=d);r=subprocess.run([str(gx)],capture_output=True);assert r.returncode==0,(so,r.returncode,r.stderr)
   g=json.loads(r.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8};guards.append(g)
  worst=max(x['native_SP_excursion_bound'] for p in providers for x in p['static']['entries'].values());bound=3*(worst+8)+4096;assert bound<=16384
 report={'schema':'hia-neutral-i386-tail-dispatch-v1','status':'PASS_FIXED_NEUTRAL_TAIL_ADAPTER_STACK_ONLY','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'source_sha256':SRC,'host_emitter_object_sha256':OBJ,'host_emitter_static':stacks[0],'emitted_adapter':meta,'independent_GNU_AS_text_sha256':sha(code),'actual_HIA_adapter_emissions':2,'actual_linked_tail_targets':rows,'provider_static_profiles':providers,'fixed_tail_stack_proof':{'no_stack_pointer_or_frame_register_instruction':True,'no_call_or_push_pop':True,'all_eight_direct_tail_targets_exact':True,'provider_original_raw_max':worst,'unchanged_old_formula_bytes':bound,'scope':'fixed known frame-free adapter only; not native HIA compiler tailcall qualification'},'actual_tail_dispatch_calls':count,'direct_reference_calls':len(specs)*8,'actual_i386_target_link_runs':targetlinks,'actual_host_guard_profiles':guards,'negative_observations':negative,'old_native_callable_gate_receipt':gr,'old_native_callable_gate_refusal':{'code':gcode,'output_unchanged':True},'initial_harness_history':'First test referred to source filename with extra object suffix; corrected path only, unchanged source and machine object.','scope':'Separate HIA byte emitter produces fixed anonymous no-frame AMD64 direct-tail adapter, verified independently GNU assembly and linked target addresses, exact prior neutral HIA emitters. Actual ordinary C ABI dispatch and QEMU target evidence. Existing typed dispatcher strict HOLD and current native callable gate refusal remain; no generic HIA tail-call lowering, actual Linux, actual kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_tail_dispatch_calls','fixed_tail_stack_proof','old_native_callable_gate_refusal')}))
if __name__=='__main__':main()
