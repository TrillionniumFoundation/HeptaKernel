#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive complete 108-object callback proofs and metadata placement."""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime source derivation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_getrusage_nochild_v1 as component
import author_disk_init_uname_runtime107_v1 as retained
EXPORT,SELECT_EXPORT=component.EXPORT,component.SELECT_EXPORT
BOOT=component.BOOT
LINKER=ROOT/"arch/x86_64/disk_init_getrusage_nochild_v1_boot.ld.in"
STACK=ROOT/"tools/check_disk_init_getrusage_nochild_v1_stack.py"
CALLBACK=ROOT/"tools/check_disk_init_getrusage_nochild_v1_callback_stack.py"
BOOTCALL=ROOT/"tools/disk_init_getrusage_nochild_bootcall_v1.py"
OBSERVER=ROOT/"tools/disk_init_getrusage_nochild_observer_v1.py"
ADDED_SECTIONS=(".hia.uabi.getrusage_nochild_v1",".hia.abi.getrusage_nochild_values_v1",".hia.abi.getrusage_nochild_rusage_v1")
PINS=dict(retained.PINS)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity,require,transform=retained.identity,retained.require,retained.transform
STACK_INSERT="    require(base+len(code)==s['getrusage_select_arguments_site'], 'selector must follow observation guard')\n    def route_branch(label,target,short,near):\n        address=base+len(code)\n        displacement=target-address-2\n        if -128<=displacement<128:\n            emit(label,short+struct.pack('<b',displacement))\n        else:\n            emit(label,near+struct.pack('<i',target-address-len(near)-4))\n    rip('getrusage_select_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])\n    emit('getrusage_select_frame_length',b'\\xbe'+struct.pack('<I',160))\n    require(base+len(code)==s['getrusage_select_call_site'] and\n            s['getrusage_select_call_return']==s['getrusage_select_call_site']+5,\n            'selector call boundary changed')\n    emit('getrusage_select_call',b'\\xe8'+struct.pack('<i',s[author.SELECT_EXPORT]-s['getrusage_select_call_return']),\n         target=s[author.SELECT_EXPORT])\n    emit('getrusage_select_full64_zero',bytes.fromhex('48 85 c0'))\n    route_branch('getrusage_select_legacy',s['bridge_arguments_site'],b'\\x74',b'\\x0f\\x84')\n    require(base+len(code)==s['getrusage_select_legacy_guard_return'], 'selector zero guard boundary changed')\n    emit('getrusage_select_full64_one',bytes.fromhex('48 83 f8 01'))\n    route_branch('getrusage_select_unknown',s['fatal_status'],b'\\x75',b'\\x0f\\x85')\n    require(base+len(code)==s['getrusage_select_owned_guard_return']==s['getrusage_nochild_arguments_site'],\n            'selector full-u64 one guard boundary changed')\n    rip('getrusage_owned_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])\n    emit('getrusage_owned_frame_length',b'\\xbe'+struct.pack('<I',160))\n    rip('getrusage_owned_owners',bytes.fromhex('48 8d 15'),s['system_context'])\n    emit('getrusage_owned_owners_length',b'\\xb9'+struct.pack('<I',65600))\n    rip('getrusage_owned_scratch',bytes.fromhex('4c 8d 05'),s['getrusage_nochild_context'])\n    emit('getrusage_owned_scratch_length',bytes.fromhex('41 b9')+struct.pack('<I',5344))\n    require(base+len(code)==s['getrusage_nochild_call_site'] and\n            s['getrusage_nochild_call_return']==s['getrusage_nochild_call_site']+5,\n            'owned getrusage call boundary changed')\n    emit('getrusage_owned_call',b'\\xe8'+struct.pack('<i',s[author.EXPORT]-s['getrusage_nochild_call_return']),\n         target=s[author.EXPORT])\n    emit('getrusage_owned_full64_status',bytes.fromhex('48 85 c0'))\n    route_branch('getrusage_owned_unknown_status',s['fatal_status'],b'\\x75',b'\\x0f\\x85')\n    require(base+len(code)==s['getrusage_nochild_status_guard_return'], 'owned full-u64 status guard boundary changed')\n    route_branch('getrusage_owned_completion',s['bridge_call_return'],b'\\xeb',b'\\xe9')\n    require(base+len(code)==s['getrusage_nochild_transport_end']==s['bridge_arguments_site'],\n            'separate getrusage transport did not end at legacy arguments')\n"

def check_originals():
    component.initial.check()
    assert component.SOURCE.read_bytes()==component.source()
    assert component.BOOT.read_bytes()==component.boot()
    assert json.loads(component.ABI.read_bytes())==component.contract()
    rows={}
    for name,digest in PINS.items():
        assert sha((ROOT/name).read_bytes())==digest,name
        rows[name]=identity(ROOT/name)
    return rows

def stack_proof():
    raw=(ROOT/"tools/check_disk_init_uname_owned_v1_stack.py").read_bytes()
    return transform(raw,[
      ("author_disk_init_uname_owned_v1_runtime","author_disk_init_getrusage_nochild_runtime_v1",1),
      ("heptakernel.disk-init-uname-owned-v1-","heptakernel.disk-init-getrusage-nochild-v1-",2),
      ("BRIDGE_EXPORT = 'native_disk_init_uname_frame_v1'","BRIDGE_EXPORT = 'native_disk_init_usercopy_frame'",1),
      ("        Path(__file__).resolve(), Path(author.__file__).resolve(), author.BOOT, author.LINKER}",
       "        Path(__file__).resolve(), Path(author.__file__).resolve(), Path(arithmetic_stack.__file__).resolve(), author.BOOT, author.LINKER}",1),
      ("stack = original.stack","stack = original.stack\nimport check_disk_init_getrusage_div_stack_v1 as arithmetic_stack",1),
      ("analyzer=stack.Analyzer(","analyzer=arithmetic_stack.Analyzer(",1),
      ("        bridge_transitive_bound_bytes=bridge['bytes'],",
       "        stack_complement_sites=[dict(address=a,hex=instructions[a].raw.hex()) for a in sorted(analyzer.complement_sites)],\n"
       "        bridge_transitive_bound_bytes=bridge['bytes'],",1),

      ("        bridge_transitive_bound_bytes=bridge['bytes'],",
       "        stack_arithmetic_extension=arithmetic_stack.derivation(),\n"
       "        stack_division_sites=[dict(address=a,hex=instructions[a].raw.hex()) for a in sorted(analyzer.division_sites)],\n"
       "        bridge_transitive_bound_bytes=bridge['bytes'],",1),

      ("len(rows)==len(bound_objects)==103","len(rows)==len(bound_objects)==108",1),
      ("full 103-object image","full 108-object image",1),
      ("    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')",
       STACK_INSERT+"    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')",1),
      ("for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT,SYSCALL_START_EXPORT):",
       "for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT,SYSCALL_START_EXPORT,author.SELECT_EXPORT,author.EXPORT):",1),
      ("    dispatch=None\n",
       "    getrusage_select=analyzer.function(s[author.SELECT_EXPORT])\n"
       "    getrusage_owned=analyzer.function(s[author.EXPORT])\n"
       "    require(getrusage_select['return_sites']>0 and getrusage_owned['return_sites']>0, 'getrusage owner must return')\n"
       "    dispatch=None\n",1),
      ("        bridge_call=debt+8+bridge['bytes'],",
       "        bridge_call=debt+8+bridge['bytes'],\n"
       "        getrusage_selector=debt+8+getrusage_select['bytes'],\n"
       "        getrusage_owned=debt+8+getrusage_owned['bytes'],",1),
      ("        bridge_transitive_bound_bytes=bridge['bytes'],",
       "        bridge_transitive_bound_bytes=bridge['bytes'],\n"
       "        getrusage_selector_transitive_bound_bytes=getrusage_select['bytes'],\n"
       "        getrusage_owned_transitive_bound_bytes=getrusage_owned['bytes'],\n"
       "        getrusage_component_full64_zero_required=True,\n"
       "        retained_bridge_separate_context_bytes=122880,new_getrusage_scratch_bytes=5344,",1),
    ])

def callback_proof():
    return transform((ROOT/"tools/check_disk_init_uname_owned_v1_callback_stack.py").read_bytes(),[
      ("author_disk_init_uname_owned_v1_runtime","author_disk_init_getrusage_nochild_runtime_v1",1),
      ("check_disk_init_uname_owned_v1_stack","check_disk_init_getrusage_nochild_v1_stack",1),
      ("heptakernel.disk-init-uname-owned-v1-","heptakernel.disk-init-getrusage-nochild-v1-",1),
    ])

def linker_template():
    raw=(ROOT/"arch/x86_64/disk_init_boot.ld").read_bytes()
    assert raw.endswith(b"}\n") and b".hia.abi" not in raw and b".hia.uabi" not in raw
    sections=[(".hia.anon_config","ANON",".hia.abi"),(".hia.paging_config","PAGING",".hia.abi"),
              (".hia.memory_commit","MEMORY",".hia.abi"),(".hia.user_entry","ENTRY",".hia.abi"),
              (ADDED_SECTIONS[0],"GETRUSAGE",".hia.uabi"),(ADDED_SECTIONS[1],"VALUES",".hia.abi"),
              (ADDED_SECTIONS[2],"RUSAGE",".hia.abi")]
    addition="".join('    '+name+' 0 : { KEEP("@'+token+'@"('+source+')) } :NONE\n'
                     for name,token,source in sections)
    addition+='    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n'
    addition+='    .hia.abi 0 : { *(.hia.abi) } :NONE\n'
    return raw[:-2]+addition.encode()+b"}\n"

def linker_bytes(descriptors):
    assert len(descriptors)==len(set(descriptors))==7
    raw=LINKER.read_bytes()
    assert raw==linker_template()
    for token,descriptor in zip(("ANON","PAGING","MEMORY","ENTRY","GETRUSAGE","VALUES","RUSAGE"),descriptors,strict=True):
        needle=("@"+token+"@").encode()
        assert raw.count(needle)==1
        raw=raw.replace(needle,descriptor_pattern(descriptor).encode(),1)
    return raw

descriptor_pattern=retained.descriptor_pattern

def bootcall_proof():
    raw=retained.bootcall_proof()
    return transform(raw,[
      ("105-to-107","105-to-108",1),
      ("Runtime107","Getrusage runtime108",1),
      ('after["object_inventory_count"] == 107','after["object_inventory_count"] == 108',1),
      ("heptakernel.disk-init-uname-runtime107-retained-bootcall.v1","heptakernel.disk-init-getrusage-nochild-retained-bootcall.v1",1),
    ])

def observer_proof():
    raw=retained.observer_proof()
    return transform(raw,[
      ("author_disk_init_uname_runtime107_v1","author_disk_init_getrusage_nochild_runtime_v1",1),
      ("runtime107 source provenance","getrusage source provenance",1),
      ("Runtime107 observer binding","Getrusage observer binding",1),
    ])

def render():
    check_originals()
    return {LINKER:linker_template(),STACK:stack_proof(),CALLBACK:callback_proof(),
            BOOTCALL:bootcall_proof(),OBSERVER:observer_proof()}

def check():
    originals=check_originals()
    generated=render()
    for path,raw in generated.items():
        assert path.read_bytes()==raw,path
    assert BOOT.read_bytes().count(b"    call ")==31
    return dict(schema="heptakernel.disk-init-getrusage-nochild-runtime-source.v1",
                status="SOURCE_BOUND",originals=originals,
                generated={str(p.relative_to(ROOT)):identity(p) for p in generated},
                component=identity(component.SOURCE),boot=identity(BOOT),
                complete_runtime105_boot_inverse=True,original_native_objects=105,
                appended_native_objects=3,native_objects=108,assembly_calls=31,
                legacy_bridge_preserved=True,complete_stack_proof_inverses=True,
                full64_handler_status_guard=True,original_context_bytes=122880,
                dedicated_workspace_bytes=5344,dedicated_workspace_pages=2,
                guest_executions=0,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.write:
        for path,raw in render().items():
            with path.open("xb") as stream:stream.write(raw)
    print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
