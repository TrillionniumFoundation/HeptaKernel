#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebind exact native domain objects for the nine broader physical profiles."""
from __future__ import annotations
import argparse,concurrent.futures,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_route_physical_cpl3_profiles as profiles
import directory_route_physical_cpl3_profiles_qualify as qualify
import author_directory_route_physical_cpl3_profiles as author
import directory_workspace327_owner_v2_adoption_stack as support
identity=support.identity
def build_one(base,report,out,name):
    out=out/name;out.mkdir(parents=True,exist_ok=False)
    shutil.copyfile(base/'canonical.bin',out/'canonical.bin')
    assert (out/'canonical.bin').read_bytes()==qualify.d.fd_guest.canonical()
    disk,manifest=profiles.prepare(name,out);(out/'disk.ext2').write_bytes(disk)
    objects=[];before={}
    for stem,row in report['native_texts'].items():
        path=base/(stem+'.o');assert path.is_file(),path
        source=qualify.elf(path.read_bytes())['sections']['.text']['data']
        # Underlying object text plus exact full file receipt from the original
        # verified build. No recompilation or new native execution is credited.
        before[stem]=identity(path);dest=out/path.name;shutil.copyfile(path,dest)
        assert identity(dest)['sha256']==before[stem]['sha256']
        objects.append(dest)
    fixture=out/'fixture.o';commands=[]
    assert author.OUTPUT.read_bytes()==author.generate()
    args=['as','--64','--defsym','ADOPTION_CASE=0','--defsym','DIRECTORY_ROUTE_DOMAIN=1',
        '--defsym','DIRECTORY_ROUTE_PROFILE=1']
    if name=='whole-cross-page-shared-cursor':args+=['--defsym','DIRECTORY_ROUTE_DUP=1']
    support.run(out,'assembly',[*args,'-I',out,author.OUTPUT,'-o',fixture],commands)
    image=out/'image.elf64';converted=out/'image.elf32'
    paths=[fixture,*objects];hashes=[support.sha(p.read_bytes()) for p in paths]
    # Exact original immutable-input linker discipline.
    with support.build.unified.sealed_objects(paths,hashes) as snap:
        # /proc/self/fd inputs defeat object-name section selection in the
        # original script. The fixed route-owner object must remain in the
        # separate adoption span, so this mixed fixture deliberately uses the
        # verified named objects, immutable SHA recheck before/after.
        # Seals independently attest snapshots; linker inputs are named exact
        # copies, not claimed to be linked via the memfd handles.
        assert all(p.read_bytes()==raw for p,raw in zip(paths,snap['payloads'],strict=True))
    support.run(out,'link',['ld','-m','elf_x86_64','-z','noexecstack','--no-undefined','-T',
      ROOT/'tests/fixtures/directory_route_physical_cpl3.ld','-o',image,*paths],commands)
    assert all(support.sha(p.read_bytes())==sha for p,sha in zip(paths,hashes,strict=True))
    support.run(out,'elf32',['objcopy','-O','elf32-i386',image,converted],commands)
    q=qualify.qualify(out)
    result=dict(status='LINKED',profile=manifest,native_object_identities=before,actual_new_native_compiles=0,
        actual_new_gate_calls=0,actual_new_guests=0,qualification=identity(out/'qualification.json'),
        image=identity(image),converted=identity(converted),commands=commands,
        named_link_inputs_exact_pre_post=True,linked_via_sealed_memfd_not_claimed=True)
    support.write(out/'report.json',result)
    return name,q['callback_required'],q['boot_required']
def main():
    p=argparse.ArgumentParser();p.add_argument('--base',required=True);p.add_argument('--output',required=True)
    p.add_argument('--profile',choices=profiles.PROFILES,action='append');a=p.parse_args()
    root=Path(a.output).resolve();root.mkdir(parents=True,exist_ok=False)
    base=Path(a.base).resolve();report=json.loads((base/'qualification.json').read_bytes());assert report['status']=='PASS'
    # The actual domain prior build's object receipt must agree with every
    # complete object used for this replay, including the renamed lease alias.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(build_one,base,report,root,n) for n in a.profile or profiles.PROFILES]
        rows=[f.result() for f in futures]
    support.write(root/'report.json',dict(status='LINKED',profiles=rows,actual_new_native_compiles=0,actual_new_guests=0))
    print(rows)
if __name__=='__main__':main()
