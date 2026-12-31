#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a separately bound singleton-fs runtime from complete runtime105."""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPORT = 'native_disk_init_umask_frame_v1'
BOOT_EXPORT = 'native_disk_init_fs_umask_boot_v1'
FRAME_EXPORT = 'native_fs_umask_frame_v1'
OWNER_EXPORT = 'native_fs_umask_owner_exchange_v1'
OWNER_OFFSET, ADAPTER_OFFSET = 119040, 119104
BOOT = ROOT / 'arch/x86_64/disk_init_umask_runtime109_v1_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_umask_runtime109_v1_boot.ld.in'
STACK = ROOT / 'tools/check_disk_init_umask_runtime109_v1_stack.py'
CALLBACK = ROOT / 'tools/check_disk_init_umask_runtime109_v1_callback_stack.py'
MEMORY = ROOT / 'tools/disk_init_umask_runtime109_binding_v1.py'
BOOTCALL = ROOT / 'tools/disk_init_umask_runtime109_bootcall_v1.py'
OBSERVER = ROOT / 'tools/disk_init_umask_runtime109_observer_v1.py'
ENTRY = ROOT / 'tools/disk_init_umask_runtime109_entry_v1.py'
OLD_BOOT = ROOT / 'arch/x86_64/disk_init_user_entry_boot_v1.S'
OWNED_SECTION = '.hia.uabi.umask_runtime109_v1'
INIT_SECTION = '.hia.abi.umask_runtime109_boot_v1'
FRAME_SECTION = '.hia.abi.umask_runtime109_frame_v1'
OWNER_SECTION = '.hia.abi.umask_runtime109_owner_v1'
SECTIONS = [('.hia.anon_config','ANON','.hia.abi'),('.hia.paging_config','PAGING','.hia.abi'),
    ('.hia.memory_commit','MEMORY','.hia.abi'),('.hia.user_entry','ENTRY','.hia.abi'),
    (OWNED_SECTION,'UMASK','.hia.uabi'),(INIT_SECTION,'FSBOOT','.hia.abi'),
    (FRAME_SECTION,'FSFRAME','.hia.abi'),(OWNER_SECTION,'FSOWNER','.hia.abi')]
PINS = {
 'arch/x86_64/disk_init_user_entry_boot_v1.S':'7a86970fd9ef1361a18d3c050841f172b895924bfbaa6b78b5eeed4776af7969',
 'arch/x86_64/disk_init_boot.ld':'3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf',
 'tools/check_disk_init_uname_runtime107_v1_stack.py':'1f27f2d5f9312abe71b9e3a512bebaf3d8c0d2f79f0f0ab345e9b0018bfb0612',
 'tools/check_disk_init_uname_runtime107_v1_callback_stack.py':'5ea477f9539858fe512aecdbbb45916341dade48f38e98ec82fa3367003b53b3',
 'tools/disk_init_uname_runtime107_binding_v1.py':'d14cf5f0efd96fdd4227a77b7e405420d7b758b6258fe58c8b7d5c16042d3eed',
 'tools/disk_init_uname_runtime107_bootcall_v1.py':'aecd6cce5ff538e78bc4da8b71305e268635ea0d080bed5280d7b7061a733b4c',
 'tools/disk_init_user_entry_binding_v1.py':'176d483cf716374797aee2276dacd40cf6669736c83b405e512914ad3b41f9d5',
 'tools/build_disk_init_uname_owned_v1_runtime.py':'e7025c1903064a15ec77d249d7275217e81f107a7e041d33571b3987283f8996',
}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def require(condition, message):
    if not condition: raise AssertionError(message)
def identity(path):
    path=Path(path).resolve(); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def check_originals():
    require(__debug__ and not sys.flags.optimize,'Source checks require assertions')
    rows={}
    for name,digest in PINS.items():
        rows[name]=identity(ROOT/name)
        require(rows[name]['sha256']==digest,'Original source changed: '+name)
    return rows
def transform(raw, replacements):
    """Every explicit edit must reverse to the complete pinned source."""
    text=raw.decode(); applied=[]
    for before,after,count in replacements:
        require(before!=after and count>0 and text.count(before)==count,'Occurrence mismatch: '+before)
        require(after not in text,'Replacement already present: '+after)
        text=text.replace(before,after);applied.append((before,after,count))
    inverse=text
    for before,after,count in reversed(applied):
        require(inverse.count(after)==count,'Inverse occurrence mismatch')
        inverse=inverse.replace(after,before)
    require(inverse.encode()==raw,'Complete source inverse differs')
    return text.encode()
def renamed(raw, replacements):
    return transform(raw,[(a,b,raw.decode().count(a)) for a,b in replacements])

BOOT_INSERT = '''    /* One protected fs allocation, before the first user-entry publication. */
fs_umask_boot_arguments_site:
    leaq system_context+119040(%rip),%rdi
    movl $64,%esi
    leaq system_context+119104(%rip),%rdx
    movl $112,%ecx
fs_umask_boot_call_site:
    call native_disk_init_fs_umask_boot_v1
fs_umask_boot_call_return:
    testq %rax,%rax
    jne fatal_status
fs_umask_boot_guard_return:
'''
def boot_bytes():
    raw=OLD_BOOT.read_bytes()
    return transform(raw,[(
        '    call native_disk_init_usercopy_frame\n','    call '+EXPORT+'\n',1),
        ('    /* HIA publishes phase 11 and the complete wrapped entry count. */\n',
         BOOT_INSERT+'    /* HIA publishes phase 11 and the complete wrapped entry count. */\n',1)])
def linker_template():
    raw=(ROOT/'arch/x86_64/disk_init_boot.ld').read_bytes()
    require(raw.endswith(b'}\n') and b'.hia.abi' not in raw and b'.hia.uabi' not in raw,'Linker base differs')
    addition=''.join('    '+name+' 0 : { KEEP("@'+token+'@"('+source+')) } :NONE\n'
                     for name,token,source in SECTIONS)
    addition+='    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n    .hia.abi 0 : { *(.hia.abi) } :NONE\n'
    return raw[:-2]+addition.encode()+b'}\n'
def descriptor_pattern(descriptor):
    require(type(descriptor) is int and descriptor>=0,'Invalid descriptor')
    # ld wildcard selectors match only this descriptor without loading it early.
    return '/proc/self/fd/'+''.join('['+x+']' for x in str(descriptor))
def linker_bytes(descriptors):
    require(len(descriptors)==len(set(descriptors))==8,'Need eight metadata owners')
    raw=LINKER.read_bytes();require(raw==linker_template(),'Linker template changed')
    for (_,token,_),fd in zip(SECTIONS,descriptors,strict=True):
        needle=('@'+token+'@').encode();require(raw.count(needle)==1,'Ambiguous metadata token')
        raw=raw.replace(needle,descriptor_pattern(fd).encode(),1)
    return raw

ENTRY_PLAN = '''    site = s["fs_umask_boot_arguments_site"]
    args = rel32(b"\\x48\\x8d\\x3d", site, s["system_context"] + 119040)
    args += b"\\xbe" + struct.pack("<I", 64)
    args += rel32(b"\\x48\\x8d\\x15", site + len(args), s["system_context"] + 119104)
    args += b"\\xb9" + struct.pack("<I", 112)
    called, returned = s["fs_umask_boot_call_site"], s["fs_umask_boot_call_return"]
    assert len(args) == 24 and site + len(args) == called and returned == called + 5
    records.extend((("fs-boot-arguments", site, args),
                    ("fs-boot-call", called, rel32(b"\\xe8", called, s[author.BOOT_EXPORT]))))
    guard = b"\\x48\\x85\\xc0" + rel32(b"\\x0f\\x85", returned + 3, s["fatal_status"])
    records.append(("fs-boot-full64-status", returned, guard))
    assert returned + len(guard) == s["fs_umask_boot_guard_return"] == s["user_entry_begin_arguments_site"]
'''
ENTRY_STORAGE = '''    fs_base = s["system_context"] + 119040
    assert s["system_context_end"] - s["system_context"] == 122880
    assert fs_base % 16 == 0 and fs_base + 176 <= s["system_context_end"]
    fs_owners = [segment for segment in physical["allocated_load_segments"]
                 if segment["physical"] <= fs_base < fs_base + 176 <= segment["physical"] + segment["memory_bytes"]]
    assert len(fs_owners) == 1 and fs_owners[0]["flags"] == 6
    assert base + 512 <= fs_base or fs_base + 176 <= base
    for name in ("boot", "fault", "syscall", "irq"):
        assert fs_base + 176 <= s[name + "_stack"] or s[name + "_top"] <= fs_base
'''
def entry_proof():
    raw=(ROOT/'tools/disk_init_user_entry_binding_v1.py').read_bytes()
    return transform(raw,[
      ('import author_disk_init_user_entry_boot_v1 as author','import author_disk_init_umask_runtime109_v1 as author',1),
      ('EXPORT = author.owner.EXPORT','EXPORT = "native_disk_init_user_entry_state"',1),
      ('heptakernel.disk-init-user-entry-runtime-binding.v1','heptakernel.disk-init-umask-runtime109-entry-binding.v1',1),
      ('s["timer_activate_guard_return"] == s["user_entry_begin_arguments_site"]',
       's["timer_activate_guard_return"] == s["fs_umask_boot_arguments_site"]',1),
      ('    for prefix, stage in (("user_entry_begin", 0), ("user_entry_return", 1)):\n',
       ENTRY_PLAN+'    for prefix, stage in (("user_entry_begin", 0), ("user_entry_return", 1)):\n',1),
      ('    planned, originals = plans(s), []\n',ENTRY_STORAGE+'    planned, originals = plans(s), []\n',1),
      ('        originals.append((path, raw))\n',
       '        fs_initial, _ = memory._initial_loaded_memory(parsed, raw, fs_base, 176)\n'
       '        assert fs_initial == bytes(176)\n        originals.append((path, raw))\n',1),
      ('                runtime_base=base, runtime_bytes=512, stage_values=[0, 1],',
       '                fs_boot_export=author.BOOT_EXPORT, fs_owner_address=fs_base, fs_owner_bytes=64,\n'
       '                fs_adapter_address=fs_base+64, fs_adapter_bytes=112, fs_initial_all_zero=True,\n'
       '                fs_initialization_full64_guarded=True, fs_boot_precedes_first_user_entry=True,\n'
       '                runtime_base=base, runtime_bytes=512, stage_values=[0, 1],',1),
      ('new_transport_calls=2, total_transport_calls=29','new_transport_calls=3, total_transport_calls=30',1),
    ])
def observer_proof():
    text=(ROOT/'tools/build_disk_init_uname_owned_v1_runtime.py').read_text()
    names=('observer_bytes_binding','_observer_calls','observer_linked_calls','observer_provider_bindings')
    found={node.name:ast.get_source_segment(text,node) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
    require(all(name in found for name in names),'Observer helper missing')
    prefix='''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete original observer binders with the explicit umask109 target."""
import struct
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Assertions required')
import author_disk_init_umask_runtime109_v1 as author
from build_disk_init_uname_owned_v1_runtime import native, sha, read_receipt, require, same, object_exports
EXPORT = author.EXPORT
'''
    # These four complete function bodies are intentionally unchanged.
    return (prefix+'\n\n'+'\n\n'.join(found[name] for name in names)+'\n').encode()
def render():
    check_originals();out={BOOT:boot_bytes(),LINKER:linker_template(),ENTRY:entry_proof(),OBSERVER:observer_proof()}
    for target,source in ((STACK,'check_disk_init_uname_runtime107_v1_stack.py'),
                          (CALLBACK,'check_disk_init_uname_runtime107_v1_callback_stack.py'),
                          (MEMORY,'disk_init_uname_runtime107_binding_v1.py'),
                          (BOOTCALL,'disk_init_uname_runtime107_bootcall_v1.py')):
        raw=(ROOT/'tools'/source).read_bytes();changes=[]
        for before,after in [('author_disk_init_uname_runtime107_v1','author_disk_init_umask_runtime109_v1'),
          ('check_disk_init_uname_runtime107_v1_stack','check_disk_init_umask_runtime109_v1_stack'),
          ('native_disk_init_uname_frame_v1',EXPORT),('uname-runtime107','umask-runtime109'),
          ('Runtime107','Runtime109'),('105-to-107','105-to-109'),('==107','==109'),('== 107','== 109'),
          ('full 107-object image','full 109-object image')]:
            if before.encode() in raw:changes.append((before,after))
        out[target]=renamed(raw,changes)
    return out
def check():
    originals=check_originals();expected=render()
    for path,raw in expected.items():require(path.read_bytes()==raw,'Derived file changed: '+str(path))
    boot=BOOT.read_bytes();require(boot.count(b'    call ')==30,'Wrong complete boot call count')
    require(boot.count(('    call '+BOOT_EXPORT+'\n').encode())==1,'Initializer call not unique')
    return dict(schema='heptakernel.disk-init-umask-runtime109-source.v1',status='SOURCE_BOUND',
      originals=originals,derived={str(p.relative_to(ROOT)):identity(p) for p in expected},
      native_objects=109,original_native_objects=105,appended_native_objects=4,
      owner_region=[OWNER_OFFSET,64],adapter_region=[ADAPTER_OFFSET,112],
      boot_initialization_calls=1,assembly_calls=30,complete_source_inverses=True,
      privileged_calls_added=0,guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true');args=parser.parse_args()
    if args.write:
        for path,raw in render().items():
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as stream:stream.write(raw)
    result=check();print(json.dumps({k:v for k,v in result.items() if k not in ('originals','derived')},sort_keys=True))
if __name__=='__main__':main()
