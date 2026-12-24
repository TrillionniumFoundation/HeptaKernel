#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Actual original fixed compile-time table generator and original finite-field scalar C, no RAID/device use."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/gf_mktables_locked/lib/raid/raid6/mktables.c'
PIN=('b6327b562fdb471778caabe1deba5e0dd714c5d1','96f153fe916dc31b88509631a2a8f5c2c1bf26f7c9dbfb9347668b758a0d8342')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='e11eb92d8d496f1f7d745410f69309cf68caa9f9a32b72f13b103503d714d3f3';OBJ='ecc8d9544545ee212ead51ab6afa9302b377d59d5425953ea4cb2152b6d10fd6';BAD=1<<63
NAMES=['raid6_gfmul','raid6_vgfmul','raid6_gfexp','raid6_gflog','raid6_gfinv','raid6_gfexi']
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def body(b,m):
 i=b.index(m);return b[i:b.index(b'\n}',i)+2]
def cmul(a,b):
 # Independent carryless polynomial multiplication and high-degree reduction.
 v=0
 for i in range(8):
  if b&(1<<i):v^=a<<i
 for i in range(14,7,-1):
  if v&(1<<i):v^=0x11d<<(i-8)
 return v
def models():
 mul=[bytes(cmul(a,b) for b in range(256)) for a in range(256)];powers=[]
 for a in range(256):
  v=1;p=[]
  for i in range(255):p.append(v);v=mul[v][a]
  powers.append(bytes(p))
 exp=bytes(powers[2])+b'\0';assert len(set(exp))==256
 lg=bytes(exp.index(i) for i in range(256));inv=bytes(powers[i][254] for i in range(256));exi=bytes(inv[x^1] for x in exp)
 vec=b''.join(bytes(mul[a][i] for i in list(range(16))+[i<<4 for i in range(16)]) for a in range(256))
 return mul,powers,[b''.join(mul),vec,exp,lg,inv,exi]
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 orig=REF.read_bytes();assert (blob(orig),sha(orig))==PIN
 code=body(orig,b'static uint8_t gfmul(')+b'\n'+body(orig,b'static uint8_t gfpow(')
 src=(R/'src/linux_gf_mktables_supplied_compact_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_gf_mktables_supplied_compact_v1.py','--check').decode().strip()==SOURCE
 root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};qpins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==qpins[n] for n in q)
 env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
 mul,powers,tables=models();assert [len(t) for t in tables]==[65536,8192,256,256,256,256]
 rng=random.Random(20261224);edges=[-2147483648,-2147483647,-65536,-256,-255,-254,-1,0,1,254,255,256,65536,2147483646,2147483647]
 rows=[(a,b,edges[(a+b)%len(edges)] if (a+b)%3==0 else rng.randrange(-2147483648,2147483648)) for a in range(256) for b in range(256)]
 rows.extend((a,rng.randrange(256),e) for a in range(256) for e in range(-255,256))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_gf_mktables_values_v1/target.c';(d/'host.c').write_bytes(fixture.read_bytes())
  obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
  l=ctypes.CDLL(str(d/'native.so'));u=ctypes.c_uint64;f=l.native_linux_gfmul_supplied_v1;f.argtypes=[u,u];f.restype=u;g=l.native_linux_gfpow_supplied_v1;g.argtypes=[u,ctypes.c_int64];g.restype=u;t=l.native_linux_gf_table_row_supplied_v1;t.argtypes=[ctypes.c_void_p,u,u,u];t.restype=u
  prior_path=R/'validation/native-linux-gf-mktables-values-v1-20261224/receipt.json';prior=json.loads(prior_path.read_bytes());assert sha(prior_path.read_bytes())=='306976959f327a44ca8689a97e317c2ae6ffa573a6750f8076627be7569a344b'
  old_src=(R/'src/linux_gf_mktables_supplied_v1.hepta').read_bytes();assert sha(old_src)=='e13b2386e97de962c11fc92c879b09631479fc32968b12a6316433d84c5999d7'
  old_obj=run(comp,input=old_src,env={'PATH':''});assert sha(old_obj)=='c581964886e116b32c57b975ad3e6c61845c818266c58213a2e1a0237c5253c4'
  (d/'old.o').write_bytes(old_obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'old.o','-o',d/'old.so')
  ol=ctypes.CDLL(str(d/'old.so'));of=ol.native_linux_gfmul_supplied_v1;of.argtypes=f.argtypes;of.restype=f.restype;og=ol.native_linux_gfpow_supplied_v1;og.argtypes=g.argtypes;og.restype=g.restype;ot=ol.native_linux_gf_table_row_supplied_v1;ot.argtypes=t.argtypes;ot.restype=t.restype
  records=bytearray()
  for x,y,e in rows:
   v=mul[x][y];power=powers[x][e%255]
   assert f(x,y)==v and g(x,e)==power,(x,y,e,f(x,y),v,g(x,e),power)
   assert of(x,y)==v and og(x,e)==power
   records+=struct.pack('<BBiBB',x,y,e,v,power)
  # Execute the exact original whole host compile-time generator, not a port or synthetic transcript.
  (d/'mktables.c').write_bytes(orig);whole=[]
  for name,opt in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   exe=d/f'gen-{name}'
   run('cc',*opt,'-ffile-prefix-map='+str(d)+'=.','mktables.c','-o',exe,cwd=d);stdout=run(exe)
   extracted=[]
   for n in NAMES:
    mm=re.search(rb'\b'+n.encode()+rb'(?:\[\d+\])+\s*=\s*\{(.*?)\n\};',stdout,re.S);assert mm,n
    extracted.append(bytes(int(x,16) for x in re.findall(rb'0x([0-9a-fA-F]{2})',mm.group(1))))
   assert extracted==tables
   whole.append({'profile':name,'elf_sha256':sha(exe.read_bytes()),'stdout_sha256':sha(stdout),'numeric_tables_sha256':[sha(v) for v in extracted]})
  assert len({x['stdout_sha256'] for x in whole})==1
  hia_tables=[]
  for mode,expected_table in enumerate(tables):
   count=256 if mode<2 else 1;n=(32 if mode==1 else 256);parts=[]
   for row in range(count):
    out=ctypes.create_string_buffer(b'\xc1'*16+b'\xa5'*n+b'\x9d'*16,32+n)
    assert t(ctypes.addressof(out)+16,n,row,mode)==n
    assert out.raw[:16]==b'\xc1'*16 and out.raw[-16:]==b'\x9d'*16
    old_out=ctypes.create_string_buffer(b'\xa5'*n,n);assert ot(old_out,n,row,mode)==n and old_out.raw==out.raw[16:-16]
    parts.append(out.raw[16:-16])
   assert b''.join(parts)==expected_table
   hia_tables.append({'original_symbol':NAMES[mode],'actual_HIA_calls':count,'numeric_bytes':len(expected_table),'sha256':sha(b''.join(parts))})
  profiles=[]
  for target,w,be in [('x64',64,0),('i386',32,0),('sparc32',32,1),('sparc64',64,1)]:
   cc='cc' if target in ('x64','i386') else gcc;ee=None if target in ('x64','i386') else env
   flags=[f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.','-DTARGET_WIDTH='+str(w),f'-DROWS={len(rows)}']+([] if target in ('x64','i386') else ['-mcpu='+('v8' if w==32 else 'v9')])
   for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[6]^=1
    (d/'rows.bin').write_bytes(b);o=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=ee);run(cc,*flags,o,'-o',exe,cwd=d,env=ee)
    raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if w==32 else 'ELF64') in hdr and ('big endian' if be else 'little endian') in hdr
    args=[str(d/exe)] if target=='x64' else [str(q[target]),str(d/exe)];r=subprocess.run(args,capture_output=True);assert r.returncode==(2 if negative else 0),(target,name,r.returncode,r.stderr)
    profiles.append({'target':target,'width':w,'big_endian':bool(be),'profile':name,'exit':r.returncode,'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw),'input_sha256':sha(b)})
    (d/o).unlink();(d/exe).unlink()
  out=ctypes.create_string_buffer(b'\xa5'*256,256)
  assert f(256,0)==BAD and f(0,256)==BAD and g(256,0)==BAD and g(2,-2147483649)==BAD and g(2,2147483648)==BAD
  for sz,x,m in [(255,0,0),(31,0,1),(256,256,0),(256,1,2),(256,0,6),(257,0,5)]:
   assert t(out,sz,x,m)==BAD and out.raw==b'\xa5'*256
  needle=b'g29:u64 = const() {"value":29}';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'g29:u64 = const() {"value":27}'),env={'PATH':''});(d/'wrong.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so');wl=ctypes.CDLL(str(d/'wrong.so'));wf=wl.native_linux_gfmul_supplied_v1;wf.argtypes=f.argtypes;wf.restype=f.restype
  assert wf(128,2)!=f(128,2) and f(128,2)==29
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_gfmul_supplied_v1','native_linux_gfpow_supplied_v1','native_linux_gf_table_row_supplied_v1'};stack=sm.analyze(d/'native.so',5);assert stack['engineering_pass']==3
  old_stack=sm.analyze(d/'old.so',8);assert old_stack==prior['static_stack'] and old_stack['engineering_hold']==1
  guard=R/'tests/fixtures/linux_gf_mktables_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':22,'guard_faults':4}
  assert sha(records)==prior['input_transcript_sha256'] and whole==prior['original_whole_generator_profiles'] and hia_tables==prior['actual_HIA_table_rows']
  # The original exponent table is a permutation including sentinel 0 at 255;
  # therefore filling its inverse at each value exactly reproduces the scan.
  exp=tables[2];assert len(set(exp))==256 and exp[255]==0 and all(tables[3][v]==i for i,v in enumerate(exp))
  report={'schema':'ordinary-gf-mktables-supplied-compact-v1','status':'PASS_VALUE_SCOPE','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_file':list(PIN),'exact_original_excerpts_sha256':sha(code),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'gcc_sparc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_target_profiles':profiles,'positive_profiles':12,'negative_controls':4,'actual_rows':len(rows),'actual_HIA_scalar_calls':len(rows)*2,'actual_old_scalar_calls':len(rows)*2,'actual_old_table_calls':sum(x['actual_HIA_calls'] for x in hia_tables),'prior_receipt_sha256':sha(prior_path.read_bytes()),'old_static_stack':old_stack,'table_inverse_permutation_proof_values':256,'compact_history':'Initial compact remove nested exponent+entry raw4560/17800 HOLD; second recurrence specialization raw4112/16456 HOLD; final table selection and zero exponent initial optimization raw4064/16312 PASS. Old table strict HOLD kept, uses actual all six numeric table bytes, full original C, all source fixed.','actual_original_C_scalar_calls':len(rows)*2*12,'original_whole_generator_profiles':whole,'actual_HIA_table_rows':hia_tables,'actual_numeric_table_bytes':sum(map(len,tables)),'input_transcript_sha256':sha(records),'invalid_supplied_controls':11,'compiled_wrong_poly_object_sha256':sha(wrong),'wrong_poly_witness':[128,2],'static_stack':stack,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'initial_decoder_history':'Original first equivalent signed lower bound emitted setge, unchanged strict decoder refused, used equivalent reversed compare.le operands, no whitelist change. Old two scalar strict pass and old table row 20056 HOLD despite actual guard; compact three strict pass independently. First two full cold results had equal numerical outputs and all fields except hosted UBSan ELF identity (absolute source path retained); compile fixed relative source in clean working directory and independently repeat, exact original bytes unchanged.','scope':'Only original fixed host compile-time GF(2^8) two pure functions and six generated anonymous numeric array shapes (all original generated bytes). No actual RAID/ECC, parity disks, storage, device, security, live system or kernel.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_HIA_scalar_calls':report['actual_HIA_scalar_calls'],'actual_original_C_scalar_calls':report['actual_original_C_scalar_calls'],'original_table_bytes':report['actual_numeric_table_bytes'],'stack_pass':stack['engineering_pass']}))
if __name__=='__main__':main()
