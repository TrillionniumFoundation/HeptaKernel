#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded archived original target executable and actual 167-library replay.
No live kernel syscall/FS operation; old C models run in ordinary test processes.
No claim of fresh original C compilation in this stage.
"""
import argparse,ctypes as C,hashlib as H,io,json,lzma,os,pathlib as P,struct,subprocess as S,tarfile
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;iv=lambda p:core.ident(p.read_bytes())
def need(x,msg):core.need(x,msg)
def guard(d):
 s=os.statvfs(d);n=sum(p.stat().st_size for p in d.rglob('*') if p.is_file())
 need(s.f_bavail*s.f_frsize>=5.3*1024**3 and s.f_favail>=70000 and n<=15*1024**2,'bounded target stage')
 return n
def main():
 p=argparse.ArgumentParser()
 for n in ('build','qemu-package','joint-a','joint-b'):p.add_argument('--'+n,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir();peak=guard(d);lock=json.loads((ROOT/'compatibility/linux-abi-values-linked-v26-light-local-receipt.json').read_text())
 libs=[]
 for path in (a.joint_a,a.joint_b):
  need(iv(path)==lock['provider'],'wrong joint provider');libs.append(C.CDLL(str(path.resolve())))
 need(iv(a.qemu_package)['sha256']=='ca6ede739327a20ae5a3498230c8a3a9a072c586e131bc6bcc1201eb1725e336','wrong original package')
 def fn(lib,name):
  f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
 out={}
 for tag,target,stem,insize,endian in (('mips64be-compat','mips64','mips64be',120,'>'),):
  source=ROOT/f'validation/native-linux-{tag}-statfs-values-v1-20261224';manifest=json.loads((source/'manifest.json').read_text());original=json.loads((source/'receipt.json').read_text());sl=json.loads((ROOT/f'compatibility/linux-{tag}-statfs-values-v1-source-lock.json').read_text())
  b=b''.join(p.read_bytes() for p in sorted(source.glob('evidence.tar.xz.part-*')));need(H.sha256(b).hexdigest()==manifest['archive_sha256'],'wrong archived bytes')
  with tarfile.open(fileobj=io.BytesIO(lzma.decompress(b))) as t:
   members={m.name:t.extractfile(m).read() for m in t.getmembers() if m.isfile()}
  need({k:{'sha256':H.sha256(v).hexdigest(),'bytes':len(v)} for k,v in members.items()}==manifest['members'],'wrong archived member identity')
  q=d/('qemu-'+target);member='./usr/bin/'+q.name
  proc=S.Popen(['dpkg-deb','--fsys-tarfile',str(a.qemu_package.resolve())],stdout=S.PIPE)
  with tarfile.open(fileobj=proc.stdout,mode='r|*') as t:
   for m in t:
    if m.name==member:
     need(m.isfile(),'wrong package executable');q.write_bytes(t.extractfile(m).read())
  proc.stdout.close();need(proc.wait()==0 and iv(q)==sl['qemu'],'wrong extracted executable');q.chmod(0o755);peak=max(peak,guard(d))
  guards=over=cases=0;outcomes={};scopes={}
  for mode,n in enumerate((68,96)):
   prior=json.loads((source/f'mode{mode}-receipt.json').read_text());digest=H.sha256();mover=mcases=mguards=0
   key=f'm{mode}';rows=members[key+'_positive.bin'];stride=4+insize+96;need(len(rows)==673*stride,'wrong fixture length')
   fs=[fn(l,'native_linux_statfs_mips64be_compat64_values_v1' if mode else 'native_linux_statfs_mips64be_compat32_values_v1') for l in libs]
   for start in range(0,len(rows),stride):
    rc=struct.unpack_from(endian+'i',rows,start)[0]%(1<<64);inp=rows[start+4:start+4+insize];want=rows[start+4+insize:start+4+insize+n];need(rc in (0,(1<<64)-75),'wrong fixture status')
    if rc:need(want==b'\xa7'*n,'invalid overflow fixture')
    for f in fs:need(raw.invoke(f,inp,n)==(rc,want),'joint actual output differs from original target fixture')
    digest.update(struct.pack('<Q',rc)+want);mcases+=1;mover+=bool(rc)
   for f in fs:
    for il,ol in ((0,n),(insize-1,n),(insize+1,n),(insize,0),(insize,n-1),(insize,n+1)):
     need(raw.invoke(f,bytes(insize),n,il,ol)[0]==(1<<64)-22,'wrong joint guard');mguards+=1
   for opt,expected in (('O0',0),('O2',0),('O2_negative',2)):
    key2=key+'_'+opt;f=d/key2;f.write_bytes(members[key2]);f.chmod(0o755);peak=max(peak,guard(d));rc=S.run([str(q),str(f)]).returncode;need(rc==expected,'original target ELF unexpected exit');need(f.read_bytes()==members[key2],'target ELF changed');f.unlink();outcomes[key2]=rc
   need(mcases==prior['cases_per_provider'] and mguards==prior['guards'] and mover==prior['overflow_no_write_per_provider_by_mode'][mode] and digest.hexdigest()==prior['transcript_sha256'],'wrong exact mode transcript')
   scopes[str(mode)]={'cases_per_joint_provider':mcases,'guard_calls':mguards,'overflow_no_write_per_joint_provider':mover,'transcript_sha256':digest.hexdigest(),'original_receipt':iv(source/f'mode{mode}-receipt.json')}
   cases+=mcases;guards+=mguards;over+=mover
  need(cases==original['cases_per_provider_across_modes'] and guards==original['guards_across_modes'] and over==sum(original['overflow_no_write_per_provider_by_mode']) and original['combined_budget']=='HOLD','wrong complete staged transcript')
  need(iv(q)==sl['qemu'],'temporary executable changed');q.unlink();peak=max(peak,guard(d));out[tag]={'archived_original_receipt':iv(source/'receipt.json'),'archived_original_executable_outcomes':outcomes,'cases_per_joint_provider':cases,'overflow_no_write_per_joint_provider':over,'guard_calls':guards,'mode_scopes':scopes,'original_combined_compile_budget':'HOLD','actual_qemu_identity':sl['qemu']}
 receipt={'status':'PASS_167_JOINT_MIPS_N64BE_COMPAT_ARCHIVED_TARGET_REPLAY_ORIGINAL_COMBINED_COMPILE_BUDGET_HOLD','physical_link_receipt':iv(ROOT/'compatibility/linux-abi-values-linked-v26-light-local-receipt.json'),'joint_provider':lock['provider'],'target_results':out,'old_historical_suites_rerun':False,'original_target_c_recompiled_this_stage':False,'original_target_c_executed_from_exact_archived_elf':True,'physical_target_hia':'HOLD','peak_active_target_stage_bytes':peak,'budget':15*1024**2,'actual_kernel_api_called':False}
 (d/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');guard(d);print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
