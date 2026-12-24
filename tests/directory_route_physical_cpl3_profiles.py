#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse nine original independent whole-call cases in actual initial domain.

The original real 8MiB image is excluded rather than silently truncating it
to the frozen default arm's 4MiB disk size.
"""
from pathlib import Path
import hashlib,subprocess,struct,json
import ext2_dir_whole_call_dispatch_v1_cpl3_observer as previous
PROFILES=('whole-65-records','whole-129-records','whole-over-4096',
 'whole-exact-count-cookie','whole-small-remainder','whole-NUL-fault-before-body-retry',
 'whole-partial-second-NUL-retry','whole-cross-page-shared-cursor','whole-errors-before-complete-retry')
RESULT_ADDRESS=0x40007e00
def get(name):
    assert name in PROFILES
    case=next(x for x in previous.cases() if x['name']==name)
    assert len(case['image'])<=4194304
    return case
def requests(case):
    return [tuple(struct.unpack_from('<Q',f,p)[0] for p in (112,72,80,88)) for f in case['frames']]
def prepare(name,out):
    out=Path(out);case=get(name);req=requests(case)
    user=['.section .text,"ax"','.code64']
    for i,(nr,fd,addr,count) in enumerate(req):
        for register,value in zip(('rax','rdi','rsi','rdx'),(nr,fd,addr,count)):
            user.append(f'movabsq $0x{value:x},%{register}')
        user+=['syscall',f'movabsq $0x{RESULT_ADDRESS:x},%r12',f'movq %rax,{i*8}(%r12)']
    user+=['movl $0x7fff1234,%eax','syscall','ud2','.section .note.GNU-stack,"",@progbits']
    src=out/'profile_user.S';src.write_text('\n'.join(user)+'\n')
    subprocess.run(['as','--64',src,'-o',out/'profile_user.o'],check=True,timeout=90)
    subprocess.run(['objcopy','-O','binary','-j','.text',out/'profile_user.o',out/'profile_user.bin'],check=True,timeout=90)
    raw=(out/'profile_user.bin').read_bytes();assert len(raw)<4096
    disk=case['image'].ljust(4194304,b'\0')
    manifest=dict(profile=name,requests=req,setup=case['setup'],actual_result_storage=RESULT_ADDRESS,
        user_sha256=hashlib.sha256(raw).hexdigest(),image_sha256=hashlib.sha256(disk).hexdigest(),
        expected_results_not_passed_to_guest=True)
    (out/'profile.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    return disk,manifest
