#!/usr/bin/env python3
"""Actual target-emitted i386 full output stream matches independent prior HIA and A64 corpus hash."""
import argparse,ctypes,hashlib,json,struct,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_chain_object_v1 as chain
import hia_neutral_i386_branch_object_v1 as branch
import hia_neutral_i386_loop_object_v1 as loop
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha;QEMU=chain.QEMU
PINS={
'chain':{'ref':'b2f653a49f68010f4f12ea854bac3222c5b56a68','ref_blob':'d10c0a12c9b94b2f51d0b4519c95e66b718eff71','ref_sha':'19856aedc90ee06c6cf169dd61ebedf040e53b4e3964c5d2bd4c6e2c0a96f680','transcript':'75e917641e7f663d7910941ed5b4b7104edf2d4cd29166ddd4d05ac1023190c0','root_ref':'9f4303667e5115603296989c0c378c57b48fb89d','root_sha':'21a5ccfbec4485283af4a67b15c9cbd4a4509bd6d06aebadf775facc08a1e43b','a64_ref':'47b3d45fa14883bc74c49dc03efef206f350380c','name':'hia_neutral_i386_chain_object_compact_v1','src':chain.PINS['hia_neutral_i386_chain_object_compact_v1'][0],'obj':chain.PINS['hia_neutral_i386_chain_object_compact_v1'][1],'size':508,'count':1288,'word':4},
'branch':{'ref':'1a51e29767375e8b0c55bae9c4872cb33364e730','ref_blob':'9fc805877c4c88f388a7ac445a5a6829f9bf7288','ref_sha':'5b479d6d82ac38cffaa729f35266bb69a48f807a93dc81122db0c54a04a77a5d','transcript':'abd2a1037bb71f90246ed91a2cdf8d959910cd935cd88a7a944b72505870a6cd','root_ref':'898b0873e89a4b1ee13e408749ecf045160145d0','root_sha':'b55a3b8af979e145c2ee2e5803a86edf7ef96ae4b816e1a8d0431c3d81bcdc87','a64_ref':'6a7689a338287ef5e0d2657db43c2dc39f7b1269','name':'hia_neutral_i386_branch_object_direct_v1','src':branch.PINS['hia_neutral_i386_branch_object_direct_v1'][0],'obj':branch.PINS['hia_neutral_i386_branch_object_direct_v1'][1],'size':520,'count':1291,'word':4},
'loop':{'ref':'7b8d3dca290734a782d664eb37350ff1393b0e02','ref_blob':'68b39fe814a38b0c7f10d026782fd7a0036a4ab3','ref_sha':'4fab0e39273bd6f7ad7897a07f58d4659fbfe7148c2a9db1a6662472587ac341','transcript':'b599b22d00a89caaf57b818388c632b1890949142108c83301997f535739edc8','root_ref':'aa5eb4340d99065407f47fa6413a1183fd5e8f76','root_sha':'82ba45a7b91f9977933c38db66ad387b87141363c698e7b907a0e1d42edbcc33','a64_ref':'0ec52c545e8c90e0d54ed22ec977619657aba76a','name':'hia_neutral_i386_loop_object_v1','src':loop.SRC,'obj':loop.OBJ,'size':492,'count':9880,'word':8}}
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','reference-dir','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==abi.COMP and sha(qemu.read_bytes())==QEMU
 fixture=R/'tests/fixtures/hia_neutral_i386_target_transcript_v1/dump.c';results={};total=0
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs=[]
  for ki,(kind,pin) in enumerate(PINS.items()):
   ref=a.reference_dir/f'hk-transcript-{kind}.json';assert sha(ref.read_bytes())==pin['ref_sha'] and run('git','hash-object',ref).decode().strip()==pin['ref_blob'];assert json.loads(ref.read_bytes())['transcript_sha256']==pin['transcript']
   root=R/'validation'/f'hia-neutral-i386-{kind}-object-v1-20261224'/'receipt.json';assert sha(root.read_bytes())==pin['root_sha'];rr=json.loads(root.read_bytes());programs=rr['actual_i386_target_objects']
   source=(R/'src'/(pin['name']+'.hepta')).read_bytes();assert sha(source)==pin['src'];fs=[]
   for cold in ('a','b'):
    obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==pin['obj'];o=d/f'{kind}{cold}.o';o.write_bytes(obj);so=d/f'{kind}{cold}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    lib=ctypes.CDLL(str(so));libs.append(lib);f=getattr(lib,'native_'+pin['name']);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2 if kind=='branch' else [ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;fs.append(f)
   digests={opt:hashlib.sha256() for opt in ('O0','O2')};counts={opt:0 for opt in digests};objects=[]
   for row in programs:
    if kind=='branch':
     t,l,r=row['threshold'],row['left'],row['right'];program=l+r;wire=branch.encode(t,l,r);header=f'static const unsigned threshold={t}U,left_count={len(l)},right_count={len(r)};\n'
    else:
     program=row['program'];wire=b''.join(struct.pack('<BI',a,b) for a,b in program);header=f'static const unsigned count={len(program)};\n'
    literals=','.join('{'+str(a)+','+str(b)+'U}' for a,b in program) or '{0,0U}';(d/'program.h').write_text(header+'static const struct {unsigned char tag;unsigned int value;} records[]={'+literals+'};\n')
    outputs=[]
    for f in fs:
     i=ctypes.create_string_buffer(wire,max(1,len(wire)));o=ctypes.create_string_buffer(pin['size'])
     args=[i,len(wire),o,pin['size']] if kind=='branch' else [len(program),i if wire else None,len(wire),o,pin['size']]
     assert f(*args)==pin['size'];outputs.append(o.raw)
    assert outputs[0]==outputs[1] and sha(outputs[0])==row['object_sha256'];o=d/'target.o';o.write_bytes(outputs[0]);objects.append(sha(outputs[0]))
    for opt in digests:
     exe=d/'dump';run('cc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pic','-fno-pie','-no-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-nostdlib','-static','-Wl,-e,_start','-Wl,-z,noexecstack','-DKIND='+str(ki),'-I'+str(R/f'tests/fixtures/hia_neutral_i386_{kind}_object_v1'),'-I'+str(d),fixture,o,'-o',exe)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stderr and len(r.stdout)==pin['count']*pin['word']
     digests[opt].update(r.stdout);counts[opt]+=pin['count'];total+=pin['count']
   assert all(h.hexdigest()==pin['transcript'] for h in digests.values())
   results[kind]={'programs':len(programs),'actual_cold_target_object_pairs':len(objects),'actual_QEMU_runs':2*len(programs),'actual_values_by_opt':counts,'actual_target_transcript_sha256_by_opt':{k:v.hexdigest() for k,v in digests.items()},'expected_independent_receipt_sha256':pin['ref_sha'],'expected_independent_receipt_blob':pin['ref_blob'],'root_codegen_receipt_sha256':pin['root_sha'],'independent_selected_reference_commits':{'x64HIA':pin['ref'],'A64Direct':pin['a64_ref'],'i386Codegen':pin['root_ref']}}
 report={'schema':'hia-neutral-i386-target-transcript-v1','status':'PASS_ACTUAL_I386_EMITTED_TARGET_TRANSCRIPTS_MATCH_INDEPENDENT_HIA','compiler_sha256':abi.COMP,'qemu_i386_sha256':QEMU,'profiles':PINS,'results':results,'actual_i386_emitted_target_numeric_values':total,'scope':'All three prior anonymous neutral generated i386 scalar chain/branch/loop corpora; actual target function writes raw numeric test stream via bounded freestanding harness. Both O0/O2 target C model checks and streamed hashes exactly match fixed independent x64 HIA interpreter receipt hashes (also independently reported A64 hosted Direct). No actual Linux, physical kernel or generalized compiler.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_i386_emitted_target_numeric_values':total,'profiles':{k:v['actual_target_transcript_sha256_by_opt'] for k,v in results.items()}}))
if __name__=='__main__':main()
