#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual N32 BE public user-record decode only. No kernel API or real user pointer."""
import argparse,ctypes as C,gzip,hashlib as H,io,json,os,pathlib as P,struct,subprocess as S,tarfile
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as raw
import test_linux_mipsn32_statfs_reuse_v1_native as prior
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-mipsn32-be-statfs-wire-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
def guard(d,q):
 s=os.statvfs(d);assert s.f_bavail*s.f_frsize>=5.3*1024**3 and s.f_favail>=70000
 assert sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size<=15*1024**2
def main():
 p=argparse.ArgumentParser()
 for n in ('linux-root','build','mips-root','qemu-mipsn32','joint-a','joint-b'):p.add_argument('--'+n,type=P.Path,required=True)
 p.add_argument('--mode',type=int,choices=(0,1),required=True);a=p.parse_args();d=a.build.resolve();d.mkdir();g=a.mips_root.resolve();gcc=g/'usr/bin/mips64el-linux-gnuabi64-gcc';q=a.qemu_mipsn32.resolve();guard(d,q);l=json.loads(LOCK.read_text());m=a.mode;n=(68,96)[m]
 assert all(iv(ROOT/p)==v for p,v in l['inputs'].items()) and all(iv(a.linux_root/p)==v for p,v in l['source'].items()) and iv(gcc)==l['mips_gcc'] and iv(q)==l['qemu']
 libs=[]
 for path in (a.joint_a,a.joint_b):
  assert iv(path)==l['joint_provider'];lib=C.CDLL(str(path.resolve()));f=getattr(lib,l['existing_exports'][m]);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;libs.append((f,lib))
 ad=ROOT/'validation/native-linux-mips64be-compat-statfs-values-v1-20261224';manifest=json.loads((ad/'manifest.json').read_bytes());orig=json.loads((ad/f'mode{m}-receipt.json').read_bytes())
 z=b''.join(p.read_bytes() for p in sorted(ad.glob('evidence.tar.xz.part-*')));assert len(z)==manifest['archive_bytes'] and H.sha256(z).hexdigest()==manifest['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:fixture=t.extractfile(f'm{m}_positive.bin').read()
 assert len(fixture)==673*220 and H.sha256(fixture).hexdigest()==manifest['members'][f'm{m}_positive.bin']['sha256']==orig['fixture_objects'][f'm{m}_positive']['payload']['sha256']
 rows=[];over=guards=0;digest=H.sha256()
 for o in range(0,len(fixture),220):
  rc=struct.unpack_from('>i',fixture,o)[0]%2**64;inp=fixture[o+4:o+124];want=fixture[o+124:o+124+n]
  assert rc in (0,2**64-75)
  for f,lib in libs:assert raw.invoke(f,inp,n)==(rc,want)
  digest.update(struct.pack('<Q',rc)+want)
  if rc:over+=1;continue
  x=struct.unpack('>7Q2I7Q',inp);rows.append(struct.pack('>I4x16Q',m,*x)+want.ljust(96,b'\0'))
 for f,lib in libs:
  for il,ol in ((0,n),(119,n),(121,n),(120,0),(120,n-1),(120,n+1)):
   assert raw.invoke(f,bytes(120),n,il,ol)[0]==2**64-22;guards+=1
 assert len(rows)+over==673 and over==orig['overflow_no_write_per_provider_by_mode'][m] and digest.hexdigest()==orig['transcript_sha256']
 count=len(rows);c=prior.target_code(a.linux_root,[],False).replace('#ifndef __MIPSEL__','#ifndef __MIPSEB__')
 marker='static const struct row rows[]={\n\n};';assert marker in c
 c=c.replace(marker,f'extern const struct row rows[{count}];\n_Static_assert(sizeof(struct row)==232&&__builtin_offsetof(struct row,x)==8&&__builtin_offsetof(struct row,out)==136,"actual fixture layout");')
 src=d/'original.c';src.write_text(c);flags=['-EB','-mabi=n32','-march=mips64r2','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-ffreestanding','-fno-builtin'];env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
 refs={};fixtures={};aliases={}
 def archive(p):
  b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0)
  for other in sorted(d.glob('*.gz')):
   if other.read_bytes()==z:
    assert gzip.decompress(other.read_bytes())==b;guard(d,q);aliases[dest.name]=other.name;p.unlink();return iv(other)
  dest.write_bytes(z);assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
 def rodata(b):
  assert b[:7]==b'\x7fELF\x01\x02\x01';o=struct.unpack_from('>I',b,32)[0];ent,n,si=struct.unpack_from('>HHH',b,46);ss=[struct.unpack_from('>IIIIIIIIII',b,o+i*ent) for i in range(n)];st=ss[si];names=b[st[4]:st[4]+st[5]];return next(b[x[4]:x[4]+x[5]] for x in ss if names[x[0]:].split(b'\0',1)[0]==b'.rodata')
 for neg in (False,True):
  label='negative' if neg else 'positive';payload=bytearray(b''.join(rows))
  if neg:payload[136]^=1
  data=d/(label+'.bin');data.write_bytes(payload);asm=d/(label+'.S');asm.write_text('.section .rodata,"a",%progbits\n.balign 8\n.global rows\n.type rows,%object\nrows:\n.incbin "'+data.name+'"\n.size rows,.-rows\n')
  objdata=d/(label+'_data.o');core.run([gcc,*flags,'-c',asm.name,'-o',objdata.name],env=env,cwd=d);assert rodata(objdata.read_bytes())==payload;guard(d,q)
  fixtures[label]={'payload':iv(data),'data_object':iv(objdata),'payload_archive':archive(data),'assembly_archive':archive(asm)}
  for opt in (('O2',) if neg else ('O0','O2')):
   name=opt+('_negative' if neg else '');obj=d/(name+'.o');exe=d/name
   core.run([gcc,'-'+opt,*flags,'-c',src.name,'-o',obj.name],env=env,cwd=d);core.run([gcc,*flags,obj.name,objdata.name,'-o',exe.name],env=env,cwd=d);h=core.run(['readelf','-Wh',exe]);assert b'ELF32' in h and b'big endian' in h and b'abi2' in h and b'MIPS' in h
   rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if neg else 0);guard(d,q)
   refs[name]={'elf':iv(exe),'object':iv(obj),'rc':rc,'elf_archive':archive(exe),'object_archive':archive(obj)}
  fixtures[label]['data_object_archive']=archive(objdata)
 r={'status':'PASS_N32_BE_PUBLIC_WIRE_ONLY','scope':'public user UAPI decode only; no N32 actual kernel/statfs/syscall','mode':m,'source_lock':iv(LOCK),'source_archive':archive(src),'actual_target_wire_success_rows':count,'previous_n64be_compat_supplied_cases':673,'previous_n64be_overflow_excluded_from_target_wire':over,'guards':guards,'native_transcript_sha256':digest.hexdigest(),'actual_joint_provider':l['joint_provider'],'reused_exports':l['existing_exports'],'new_hia_exports':0,'originals':refs,'fixtures':fixtures,'exact_archive_aliases':aliases,'physical_n32_be_hia':'HOLD'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'wire_rows':count,'excluded_overflow':over,'guards':guards}))
if __name__=='__main__':main()
