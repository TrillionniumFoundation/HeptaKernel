#!/usr/bin/env python3
"""Read-only numerical metadata derivation, not a stack or target-execution test."""
import argparse, hashlib, json, os, pathlib, re, subprocess
P=pathlib.Path
COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
TREE='d07c331ebf5acbde9ebf9caea9eac6e33b07ad77'
SUMMARY_BLOB='77f08148ebf08b1d04f0f5eeed765d86a5a375c7'
SUMMARY_SHA='e22e84644881b450bafcb70549ba311584c23b5b93a72d191db721c9d277bae1'
HEADERS={
 'arch/powerpc/include/asm/thread_info.h':'1e069a2e7ce87588cb614352598ec1c55117e0c7',
 'arch/s390/include/asm/thread_info.h':'2554cef3a6a5441c9a1af0e16554051c68d5f329',
 'arch/mips/include/asm/thread_info.h':'2707dad260dd7d8995927fe08a57f6436ad6bddf',
 'arch/loongarch/include/asm/thread_info.h':'41eabe4fb64774f9b457855d3943a300ada26044',
 'arch/powerpc/include/asm/page.h':'281f25e071a344db2c71fc418e2a367d17092de9',
 'arch/mips/include/asm/page.h':'50a382a0d8f64ff0a8e1beee1ea1da9bc1c476fc',
 'include/vdso/page.h':'bc47186c07fc9c97c6a8286256dd7e4b3b923c8f',
 'include/linux/sizes.h':'f1f1a055b0471fff4e33927069907b5df68e2a6c'}
KEYS={
 'powerpc':('THREAD_SHIFT','PAGE_SHIFT','KASAN','VMAP_STACK'),
 's390':('PAGE_SHIFT','KASAN','KMSAN'),
 'mips':('PAGE_SHIFT','32BIT','64BIT','PAGE_SIZE_4KB','PAGE_SIZE_8KB','PAGE_SIZE_16KB','PAGE_SIZE_32KB','PAGE_SIZE_64KB'),
 'loongarch':('PAGE_SHIFT',)}
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def vals(b,keys):
 out={k:None for k in keys}; seen=set()
 for line in b.decode().splitlines():
  s=re.fullmatch(r'CONFIG_([A-Z0-9_]+)=(.*)',line) or re.fullmatch(r'# CONFIG_([A-Z0-9_]+) is not set',line)
  if s and s.group(1) in out:
   k=s.group(1);assert k not in seen;seen.add(k)
   out[k]=s.group(2) if s.lastindex==2 else 'n'
 return out
def derive(arch,c,a):
 # C preprocessor definedness from generated active configuration, not guess from absent rows.
 active=lambda k:a[k]=='y'
 page=int(a['PAGE_SHIFT'])
 if arch=='powerpc':
  minimum=int(a['THREAD_SHIFT'])
  if active('KASAN') and minimum<15:minimum+=1
  shift=max(page,minimum) if active('VMAP_STACK') else minimum
  return (1<<shift,'powerpc minimum shift with sanitizer condition and active virtual-stack page floor')
 if arch=='s390':
  order=4 if active('KASAN') or active('KMSAN') else 2
  return (1<<(page+order),'s390 page shift plus sanitizer-conditioned thread order')
 if arch=='mips':
  choice=[k for k in a if k.startswith('PAGE_SIZE_') and active(k)]
  if len(choice)!=1 or active('32BIT')==active('64BIT'):return (None,'ambiguous width or page choice')
  k=int(re.search(r'(\d+)KB',choice[0])[1])
  if 1<<page!=k*1024:return (None,'inconsistent page choice and shift')
  order=(1 if active('32BIT') else 2) if k==4 else (1 if k==8 else 0)
  return (1<<(page+order),'mips page-size and width-selected thread order')
 if arch=='loongarch':
  return (16384,'loongarch constant 16 KiB')
 raise AssertionError(arch)
def main():
 p=argparse.ArgumentParser();p.add_argument('--summary',type=P,required=True);p.add_argument('--linux',type=P,required=True);p.add_argument('--additional-pinned-headers',type=P,required=True);p.add_argument('--profile-root',type=P,required=True);p.add_argument('--output',type=P,required=True);a=p.parse_args()
 b=a.summary.read_bytes();assert sha(b)==SUMMARY_SHA and blob(b)==SUMMARY_BLOB
 r=json.loads(b);assert (r['linux_commit'],r['linux_root_tree'])==(COMMIT,TREE)
 env={**os.environ,'GIT_NO_LAZY_FETCH':'1'}
 def git(*args):return subprocess.check_output(['git','-C',str(a.linux),'-c','protocol.allow=never',*args],env=env)
 assert git('rev-parse','HEAD').decode().strip()==COMMIT
 assert git('rev-parse','HEAD^{tree}').decode().strip()==TREE
 hdr=[]
 for path,pin in HEADERS.items():
  q=git('ls-tree',TREE,path).decode().strip().split();assert q[-2:]==[pin,path]
  f=a.linux/path
  if not f.is_file():f=a.additional_pinned_headers/path
  x=f.read_bytes();assert blob(x)==pin
  hdr.append(dict(path=path,git_blob=pin,sha256=sha(x),bytes=len(x)))
 rows=[]
 for row in r['profiles']:
  arch,profile=row['arch'],row['profile'];assert arch in KEYS and row['cold_raw_outputs_equal']
  path=a.profile_root/f'cross2_r3_{arch}'/arch/profile
  hashes={};fields={}
  for phase in ('initial','cold'):
   config=(path/phase/'.config').read_bytes();auto=(path/phase/'include/config/auto.conf').read_bytes()
   assert sha(config)==row['config_sha256'] and sha(auto)==row['auto_conf_sha256']
   hashes[phase]={'config_sha256':sha(config),'auto_conf_sha256':sha(auto)}
   cv,av=vals(config,KEYS[arch]),vals(auto,KEYS[arch])
   assert all(av[k]==(None if cv[k] in (None,'n') else cv[k]) for k in KEYS[arch])
   fields[phase]={'config':cv,'active_auto_conf':av}
  assert fields['initial']==fields['cold']
  size,rule=derive(arch,fields['initial']['config'],fields['initial']['active_auto_conf'])
  rows.append(dict(arch=arch,profile=profile,resolved_bits=row['resolved_bits'],resolved_endian=row['resolved_endian'],hashes=hashes,selected_fields=fields['initial'],declared_thread_size_bytes=size,rule=rule,actual_stack_qualification=None))
 assert len(rows)==12 and len({(x['arch'],x['profile']) for x in rows})==12
 out={'schema':'linux-cross2-thread-size-metadata-v1','pinned_linux_commit':COMMIT,'pinned_linux_tree':TREE,'pinned_kconfig_summary_git_blob':SUMMARY_BLOB,'pinned_kconfig_summary_sha256':SUMMARY_SHA,'pinned_kconfig_summary_repository_commit':'3615829ba05c6e4ee717e147766ed9ff97ec1c88','headers':hdr,'profile_rows':rows,'config_initial_and_cold_files_verified':48,'physical_target_executions':0,'compiler_or_boot_invocations':0,'scope':'Read-only nominal thread-size arithmetic for historical qualified configurations, not a compiler/preprocessor evaluation, actual stack, guard-size, reserve or kernel qualification. Null means not observed or not established. No addresses, actual state or data symbols.'}
 a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
