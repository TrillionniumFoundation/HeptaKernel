#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the bounded pair's syscall32 variant from its retained v1 basis.

The original pair remains an exact input to the default authority derivation.
Only the isolated pair producer selects this variant; no default authority,
owner object, compiler lock, captured register, or buffer layout is rewritten.
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
BASE_SOURCE='src/task_pair_authority.hepta'
BASE_ABI='compatibility/task-pair-authority-abi.json'
SOURCE='src/task_pair_syscall32_authority.hepta'
ABI='compatibility/task-pair-syscall32-authority-abi.json'
BASE_SOURCE_SHA256='e1a020f99ca0ec2204828738672fb8044891f4e9e038a20d171674f79804b193'
BASE_ABI_SHA256='2753e3177c49c09bc160a1610d1c4c12ab974158ac8721b7d558445e953f5f62'
LINUX_COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
LINUX_PREFIX='tests/linux_reference/task_pair_syscall32_locked/'
LINUX_FILES=(
 ('arch/x86/entry/entry_64.S',44732,'c31852f03d6ae06e251a7b2a8de06b122739583422706b0d95bf733bdcee60e2','253f0a585927fe8b18519dd560eb4e702f8c893d'),
 ('arch/x86/entry/syscall_64.c',3561,'20c91b61fda63983867b8de97ec628f1711fb222c8b547732e2badaf137ba2d0','966d3d1b75868d5bcf513883bf48e1265d88c2c5'),
 ('arch/x86/include/asm/syscall.h',4159,'6c83e5b0823473b698a489ae1a749036e87fc61a6ea7906fd31036b1cced11c5','cfe4251fc1fe365d38f8b97bb6449face6e5d831'))
NUMBER_CONTRACT=dict(captured_rax_bits=64,dispatch_number_bits=32,
    normalization='unsigned low32 equality against supported positive x86-64 syscall numbers',
    linux_entry='save full orig_ax, then movslq %eax,%rsi before do_syscall_64',
    signed_negative_low32_numbers_supported=False,x32_bit=0x40000000,x32_bit_preserved=True,
    x32_dispatch_supported=False,unsupported_result=-38,
    supported_numbers=[24,39,60,61,110,186,231],
    terminal_request_kind='normalized low32 60 or 231',
    departed_child_saved_rax='original full64 entry value',
    captured_input_buffer_modified=False,default_authority_switched=False)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def functions(raw):
    matches=list(re.finditer(rb'^fn ([A-Za-z0-9_]+)\([\s\S]*?^end$',raw,re.M))
    answer={m[1].decode():m[0] for m in matches}
    assert len(answer)==len(matches)==22
    return answer

def source_paths():
    return [ROOT/BASE_SOURCE,ROOT/BASE_ABI,Path(__file__).resolve(),
        ROOT/'compatibility/linux-source-lock.json']+[ROOT/(LINUX_PREFIX+name) for name,_,_,_ in LINUX_FILES]

def render():
    original=(ROOT/BASE_SOURCE).read_bytes();base_abi=(ROOT/BASE_ABI).read_bytes()
    assert sha(original)==BASE_SOURCE_SHA256 and sha(base_abi)==BASE_ABI_SHA256
    contract=json.loads(base_abi);assert contract['source_sha256']==sha(original)
    linux_lock=json.loads((ROOT/'compatibility/linux-source-lock.json').read_bytes())
    assert linux_lock['linux']['commit']==LINUX_COMMIT
    references=[]
    for name,size,digest,blob in LINUX_FILES:
        raw=(ROOT/(LINUX_PREFIX+name)).read_bytes()
        assert (len(raw),sha(raw))==(size,digest)
        assert hashlib.sha1(b'blob '+str(size).encode()+b'\0'+raw).hexdigest()==blob
        references.append(dict(path=LINUX_PREFIX+name,upstream_path=name,bytes=size,sha256=digest,git_blob_sha=blob))
    old=functions(original);new=dict(old)
    changes={
      'tp_dispatch':[
        (b'  v9:u64 = const() {"value":60}',b'  v85:u64 = const() {"value":4294967295}\n  v86:u64 = bit.and(v8,v85)\n  v9:u64 = const() {"value":60}'),
        (b'compare.eq(v8,v9)',b'compare.eq(v86,v9)'),
        (b'compare.eq(v8,v11)',b'compare.eq(v86,v11)'),
        (b'wait(authority,page,v2,v8)',b'wait(authority,page,v2,v86)')],
      'tp_child_exit':[
        (b'  v3:usize = const() {"value":544}',b'  v29:u64 = const() {"value":4294967295}\n  v30:u64 = bit.and(v2,v29)\n  v3:usize = const() {"value":544}'),
        (b'call(authority,v2,v4) {"function":"tp_publish_provider"}',b'call(authority,v30,v4) {"function":"tp_publish_provider"}')]
    }
    for name,replacements in changes.items():
        for before,after in replacements:
            assert new[name].count(before)==1,(name,before)
            new[name]=new[name].replace(before,after)
    result=original
    for name in changes:
        assert result.count(old[name])==1;result=result.replace(old[name],new[name])
    assert functions(result)==new
    assert [name for name in old if old[name]!=new[name]]==['tp_child_exit','tp_dispatch']
    contract.update(schema='heptakernel.task-pair-syscall32-authority-abi.v1',
        base_commit='5d75277d09900d0da77016f19c2d4155670d0a6a',source=SOURCE,source_sha256=sha(result))
    contract['syscall_number']=NUMBER_CONTRACT
    contract['syscall32_derivation']=dict(generator='tools/generate_task_pair_syscall32.py',
        original_source=dict(path=BASE_SOURCE,sha256=BASE_SOURCE_SHA256),
        original_abi=dict(path=BASE_ABI,sha256=BASE_ABI_SHA256),
        changed_functions=[dict(name=name,original_sha256=sha(old[name]),candidate_sha256=sha(new[name])) for name in old if old[name]!=new[name]],
        unchanged_functions=[dict(name=name,sha256=sha(old[name])) for name in old if old[name]==new[name]],
        original_default_derivation_inputs_unchanged=True)
    contract['linux_syscall_number_reference']=dict(repository='gregkh/linux',commit=LINUX_COMMIT,files=references,
        scope='x86-64 syscall entry number only; no x32 support or default-runtime qualification')
    contract['protocol']['child_exit']=contract['protocol']['child_exit'].replace(
        'After an actual admitted syscall60/231,','After low32 dispatch admits an actual syscall60/231, normalize only the provider request kind; preserve the captured full RAX. Then')
    encoded=(json.dumps(contract,indent=2)+'\n').encode()
    return result,encoded

def verify():
    source,abi=render()
    assert (ROOT/SOURCE).read_bytes()==source and (ROOT/ABI).read_bytes()==abi
    return dict(status='PASS',source_sha256=sha(source),abi_sha256=sha(abi),
        functions=22,changed_functions=2,unchanged_functions=20,
        original_derivation_inputs_unchanged=True,new_native_executions=0,new_guest_boots=0)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        source,abi=render();(ROOT/SOURCE).write_bytes(source);(ROOT/ABI).write_bytes(abi)
    print(json.dumps(verify(),sort_keys=True))
if __name__=='__main__':main()
