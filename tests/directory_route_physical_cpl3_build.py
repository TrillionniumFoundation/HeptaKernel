#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link actual 327 adoption, qualified whole-call objects and selected route."""
from __future__ import annotations
import argparse,json,shutil,subprocess,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_stack as a
import ext2_dir_whole_call_dispatch_v1_cpl3_build as d
import author_directory_route_physical_cpl3 as author
import test_directory_default_route_v1 as select
identity=a.identity
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('adoption','directory','compiler','output'):p.add_argument('--'+n,required=True)
 p.add_argument('--domain',action='store_true');p.add_argument('--kernel-compiler');p.add_argument('--transfer-controls',action='store_true')
 arg=p.parse_args();assert not arg.transfer_controls or arg.domain;out=Path(arg.output).resolve();out.mkdir(parents=True,exist_ok=False)
 ad=json.loads(Path(arg.adoption).read_bytes());di=json.loads(Path(arg.directory).read_bytes())
 a.build.verify(ad)
 # The fixed historical compiler report contains its original absolute source
 # identities. Reverify at that exact source path, then byte-bind the current
 # source and ABI; do not rewrite the old receipt to fit this checkout.
 original_root=Path(di['dispatcher_compile']['binding']['source']['path']).parents[1]
 verifier=original_root/'tests/ext2_dir_whole_call_dispatch_v1_cpl3_build.py'
 assert verifier.read_bytes()==Path(d.__file__).read_bytes()
 subprocess.run([sys.executable,'-I','-S','-B','-c',
     'import json,sys;sys.path[:0]=[sys.argv[1]+"/tests",sys.argv[1]+"/tools"];'
     'import ext2_dir_whole_call_dispatch_v1_cpl3_build as d;d.verify_graph(json.load(open(sys.argv[2])))',
     str(original_root),str(Path(arg.directory).resolve())],check=True,timeout=120)
 current=d.caller.source_binding();prior=di['dispatcher_compile']['binding']
 for key in ('source','abi'):
  assert {k:v for k,v in current[key].items() if k!='path'}=={k:v for k,v in prior[key].items() if k!='path'}
 assert {k:v for k,v in current.items() if k not in ('source','abi')}=={k:v for k,v in prior.items() if k not in ('source','abi')}
 assert author.OUTPUT.read_bytes()==author.generate()
 canonical=d.fd_guest.canonical();assert len(canonical)==8992
 (out/'canonical.bin').write_bytes(canonical)
 case=next(x for x in d.fd_guest.cases() if x['name']=='tombstones')
 disk=case['image'].ljust(4194304,b'\0');assert len(disk)==4194304
 (out/'disk.ext2').write_bytes(disk)
 paths=[];commands=[];rows={}
 for role,row in ad['objects'].items():
  src=Path(row['path']);dest=out/f'adopt_{role}.o';shutil.copyfile(src,dest);assert identity(src)['sha256']==identity(dest)['sha256']
  paths.append(dest);rows['adopt_'+role]=identity(dest)
 for role,row in ad['privileged_objects'].items():
  src=Path(row['path']);dest=out/f'adopt_{role}.o'
  a.run(out,'rename-'+role,['objcopy','--redefine-sym','f0='+a.KERNEL[role],src,dest],commands)
  paths.append(dest);rows['adopt_'+role]=identity(dest)
 for role,row in di['objects'].items():
  if arg.domain and role in ('plan','ownership','terminal'):continue
  src=Path(row['linked_object']['path']);dest=out/f'route_{role}.o';shutil.copyfile(src,dest);assert identity(src)['sha256']==identity(dest)['sha256']
  paths.append(dest);rows['route_'+role]=identity(dest)
 compiler=Path(arg.compiler).resolve();assert identity(compiler)['sha256']==select.SELECTOR_COMPILER
 for role,file in [('selector','directory_syscall_route_select_v1'),('observe','disk_init_callback_observe'),
                   ('finish','disk_init_callback_finish'),('callback_dispatch','disk_init_callback_dispatch')]:
  obj=select.compile_twice(ROOT/'src'/f'{file}.hepta',compiler,out/f'compile-{role}')
  dest=out/f'route_{role}.o';shutil.copyfile(obj,dest);paths.append(dest);rows['route_'+role]=identity(dest)
 if arg.domain:
  assert arg.kernel_compiler
  for role,source in [('domain_plan','default_task_domain_usercopy_plan_v1'),('vm_state','default_task_domain_vm_state')]:
   obj=select.compile_twice(ROOT/'src'/f'{source}.hepta',compiler,out/f'compile-{role}')
   dest=out/f'route_{role}.o';shutil.copyfile(obj,dest);paths.append(dest);rows['route_'+role]=identity(dest)
  kc=Path(arg.kernel_compiler).resolve();assert identity(kc)['sha256']==select.KERNEL_COMPILER
  obj=select.compile_twice(ROOT/'src/default_task_domain_usercopy_transfer_initial_v1.hepta',kc,out/'compile-domain_transfer')
  dest=out/'route_domain_transfer.o'
  a.run(out,'rename-transfer',['objcopy','--redefine-sym','f0=native_disk_init_usercopy',obj,dest],commands)
  assert a.elf(obj.read_bytes())['sections']['.text']['data']==a.elf(dest.read_bytes())['sections']['.text']['data']
  paths.append(dest);rows['route_domain_transfer']=identity(dest)
 # Rename the actual lease object's entry to the selected route ABI as well
 # as the prior component alias (one object, one physical authority).
 lease_path=out/'adopt_lease.o'
 # Native f0 need not be at .text offset zero. A symbol alias must be exact.
 parsed=a.elf(lease_path.read_bytes());address=parsed['symbols']['directory327_lease']['value']
 a.run(out,'lease-public-alias',['objcopy','--add-symbol',f'native_directory_workspace327_lease=.text:{address},global,function',
     lease_path,out/'adopt_lease_alias.o'],commands)
 aliased=a.elf((out/'adopt_lease_alias.o').read_bytes())
 assert aliased['symbols']['native_directory_workspace327_lease']['value']==address
 assert aliased['sections']['.text']['data']==parsed['sections']['.text']['data']
 paths[paths.index(lease_path)]=out/'adopt_lease_alias.o';rows['adopt_lease']=identity(paths[paths.index(out/'adopt_lease_alias.o')])
 fixture=out/'fixture.o';a.run(out,'assemble',['as','--64','--defsym','ADOPTION_CASE=0',*(['--defsym','DIRECTORY_ROUTE_DOMAIN=1'] if arg.domain else []),*(['--defsym','DIRECTORY_ROUTE_TRANSFER_CONTROLS=1'] if arg.transfer_controls else []),'-I',out,author.OUTPUT,'-o',fixture],commands)
 image=out/'image.elf64';converted=out/'image.elf32'
 a.run(out,'link',['ld','-m','elf_x86_64','-z','noexecstack','--no-undefined','-T',
       ROOT/'tests/fixtures/directory_route_physical_cpl3.ld','-o',image,fixture,*paths],commands)
 a.run(out,'elf32',['objcopy','-O','elf32-i386',image,converted],commands)
 result=dict(status='LINKED_UNQUALIFIED',adoption=identity(arg.adoption),directory=identity(arg.directory),
   objects=rows,commands=commands,fixture=identity(fixture),image=identity(image),converted=identity(converted),
   disk=identity(out/'disk.ext2'),guest_executions=0,domain_provider_selected=arg.domain,transfer_controls=arg.transfer_controls)
 a.write(out/'report.json',result)
if __name__=='__main__':main()
