#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archived actual public sysinfo header layout C replay, anonymous bytes only."""
import argparse,ctypes as C,hashlib as H,io,json,lzma,os,pathlib as P,subprocess as S,tarfile
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;iv=lambda p:core.ident(p.read_bytes())
def guard(d):
 s=os.statvfs(d);n=sum(p.stat().st_size for p in d.rglob('*') if p.is_file());assert s.f_bavail*s.f_frsize>=5.3*1024**3 and s.f_favail>=70000 and n<=15*1024**2;return n
def main():
 p=argparse.ArgumentParser()
 for n in ('build','qemu-package','joint-a','joint-b'):p.add_argument('--'+n,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir();peak=guard(d);phys=ROOT/'compatibility/linux-abi-values-linked-v28-light-local-receipt.json';lock=json.loads(phys.read_bytes());libs=[]
 for path in (a.joint_a,a.joint_b):
  assert iv(path)==lock['provider'];libs.append(C.CDLL(str(path.resolve())))
 with a.qemu_package.open('rb') as f:assert H.file_digest(f,'sha256').hexdigest()=='ca6ede739327a20ae5a3498230c8a3a9a072c586e131bc6bcc1201eb1725e336'
 source=ROOT/'validation/native-linux-sysinfo-wire-values-v1-20261224';manifest=json.loads((source/'manifest.json').read_bytes());original=json.loads((source/'receipt.json').read_bytes());sl=json.loads((ROOT/'compatibility/linux-sysinfo-wire-values-v1-source-lock.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(source.glob('evidence.tar.xz.part-*')));assert H.sha256(z).hexdigest()==manifest['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:members={n.name:t.extractfile(n).read() for n in t.getmembers() if n.isfile()}
 assert {k:{'sha256':H.sha256(v).hexdigest(),'bytes':len(v)} for k,v in members.items()}==manifest['members']
 results={}
 for arch,n,count,symbol in (('s390x',112,354,'native_linux_sysinfo_wire_swap_lp64_values_v1'),('m68k',64,258,'native_linux_sysinfo_wire_swap_ilp32_values_v1')):
  prior=json.loads((source/(arch+'-receipt.json')).read_bytes());assert prior['cases_per_provider']==count and prior['selected_export']==symbol and not prior['actual_sysinfo_or_kernel_api_called']
  fs=[]
  for lib in libs:
   f=getattr(lib,symbol);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
  q=d/('qemu-'+arch);member='./usr/bin/'+q.name;proc=S.Popen(['dpkg-deb','--fsys-tarfile',str(a.qemu_package.resolve())],stdout=S.PIPE)
  with tarfile.open(fileobj=proc.stdout,mode='r|*') as t:
   for m in t:
    if m.name==member:
     assert m.isfile();q.write_bytes(t.extractfile(m).read())
  proc.stdout.close();assert proc.wait()==0 and iv(q)['sha256']==sl['qemu'][arch]['sha256'] and q.stat().st_size==sl['qemu'][arch]['bytes'];q.chmod(0o755);peak=max(peak,guard(d))
  buf=members[arch+'/positive.bin'];assert len(buf)==count*2*n;dig=H.sha256();guards=0
  for o in range(0,len(buf),2*n):
   b,w=buf[o:o+n],buf[o+n:o+2*n];dig.update(w)
   for f in fs:assert raw.invoke(f,b,n)==(0,w) and raw.invoke(f,w,n)==(0,b)
  for f in fs:
   for il,ol in ((0,n),(n-1,n),(n+1,n),(n,0),(n,n-1),(n,n+1)):
    assert raw.invoke(f,bytes(n),n,il,ol)[0]==2**64-22;guards+=1
  assert dig.hexdigest()==prior['transcript_sha256'] and guards==prior['guards']
  outcomes={}
  for name,expected in (('O0',0),('O2',0),('O2_negative',2)):
   f=d/name;f.write_bytes(members[arch+'/'+name]);f.chmod(0o755);assert iv(f)==prior['originals'][name]['elf'];peak=max(peak,guard(d));rc=S.run([str(q),str(f)]).returncode;assert rc==expected and f.read_bytes()==members[arch+'/'+name];f.unlink();outcomes[name]=rc
  assert iv(q)['sha256']==sl['qemu'][arch]['sha256'];q.unlink();peak=max(peak,guard(d));results[arch]={'cases_per_joint_provider':count,'both_directions_per_case':True,'guards':guards,'transcript_sha256':dig.hexdigest(),'original_receipt':iv(source/(arch+'-receipt.json')),'actual_archived_target_elf_outcomes':outcomes,'exact_qemu_identity':sl['qemu'][arch]}
 r={'status':'PASS_170_JOINT_PURE_PUBLIC_STRUCT_LAYOUT_ARCHIVED_TARGET_REPLAY','physical_link_receipt':iv(phys),'joint_provider':lock['provider'],'target_results':results,'old_historical_suites_rerun':False,'original_target_c_executed_from_exact_archived_elf':True,'original_target_c_recompiled_this_stage':False,'peak_active_target_stage_bytes':peak,'budget':15*1024**2,'actual_sysinfo_or_kernel_api_called':False,'physical_target_hia':'HOLD'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d);print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
