#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive boot-owned initial identity after the complete no-child runtime108."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Initial-task runtime derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"tests")]
import author_disk_init_getrusage_nochild_runtime_v1 as retained
import author_initial_task_identity_v1 as component
EXPORT, SELECT_EXPORT = retained.EXPORT, retained.SELECT_EXPORT
IDENTITY_BOOT, IDENTITY_CURRENT, IDENTITY_SELECT, IDENTITY_FRAME = component.EXPORTS
BOOT = ROOT/"arch/x86_64/disk_init_initial_task_identity_v1_boot.S"
LINKER = ROOT/"arch/x86_64/disk_init_initial_task_identity_v1_boot.ld.in"
STACK = ROOT/"tools/check_disk_init_initial_task_identity_v1_stack.py"
CALLBACK = ROOT/"tools/check_disk_init_initial_task_identity_v1_callback_stack.py"
BOOTCALL = ROOT/"tools/disk_init_initial_task_identity_bootcall_v1.py"
OBSERVER = ROOT/"tools/disk_init_initial_task_identity_observer_v1.py"
ENTRY = ROOT/"tools/disk_init_initial_task_identity_entry_binding_v1.py"
RESERVATION = ROOT/"tools/disk_init_initial_task_identity_reservation_v1.py"
ABI = ROOT/"compatibility/disk-init-initial-task-identity-runtime-v1-abi.json"
ADDED_SECTION = ".hia.abi.initial_task_identity_v1"
PINS = dict(retained.PINS)
identity, require, transform = retained.identity, retained.require, retained.transform
descriptor_pattern = retained.descriptor_pattern
sha = lambda raw: hashlib.sha256(raw).hexdigest()
INIT = """initial_task_identity_boot_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $512,%esi
    leaq system_context+79280(%rip),%rdx
    movl $32,%ecx
    leaq initial_task_identity_owner(%rip),%r8
    movl $256,%r9d
initial_task_identity_boot_call_site:
    call native_initial_task_identity_boot_v1
initial_task_identity_boot_call_return:
    testq %rax,%rax
    jne fatal_status
initial_task_identity_boot_guard_return:
initial_task_identity_original_frame_site:
"""
ROUTE = """initial_task_identity_select_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
initial_task_identity_select_call_site:
    call native_initial_task_identity_select_v1
initial_task_identity_select_call_return:
    testq %rax,%rax
    je getrusage_select_arguments_site
initial_task_identity_select_legacy_guard_return:
    cmpq $1,%rax
    jne fatal_status
initial_task_identity_select_owned_guard_return:
initial_task_identity_frame_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    leaq system_context+79280(%rip),%rdx
    movl $32,%ecx
    leaq initial_task_identity_owner(%rip),%r8
    movl $256,%r9d
initial_task_identity_frame_call_site:
    call native_initial_task_identity_frame_v1
initial_task_identity_frame_call_return:
    testq %rax,%rax
    jne fatal_status
initial_task_identity_frame_status_guard_return:
    jmp bridge_call_return
initial_task_identity_transport_end:
"""
WORKSPACE = """
/* A new supervisor page after both retained no-child getrusage pages. */
.section .bss,"aw",@nobits
.balign 4096
initial_task_identity_page:
initial_task_identity_owner:
    .skip 256
initial_task_identity_owner_end:
    .skip 3840
initial_task_identity_page_end:
.if initial_task_identity_owner_end-initial_task_identity_owner != 256
.error "initial identity owner must be exactly 256 bytes"
.endif
.if initial_task_identity_page_end-initial_task_identity_page != 4096
.error "initial identity must own exactly one separate page"
.endif
"""

def boot():
    original = retained.BOOT.read_bytes()
    before = b"user_entry_begin_guard_return:\n    leaq initial_frame(%rip),%rdi\n"
    after = b"user_entry_begin_guard_return:\n"+INIT.encode()+b"    leaq initial_frame(%rip),%rdi\n"
    assert original.count(before) == 1
    marker = b"callback_observe_guard_return:\ngetrusage_select_arguments_site:\n"
    replacement = b"callback_observe_guard_return:\n"+ROUTE.encode()+b"getrusage_select_arguments_site:\n"
    assert original.count(marker) == 1
    result = original.replace(before, after).replace(marker, replacement)+WORKSPACE.encode()
    inverse = result[:-len(WORKSPACE.encode())].replace(replacement, marker).replace(after, before)
    assert inverse == original
    assert original.count(b"    call ") == 31 and result.count(b"    call ") == 34
    assert result.count(retained.component.TRANSPORT.encode()) == 1
    assert result.count(retained.component.WORKSPACE.encode()) == 1
    return result

def linker_template():
    original = retained.LINKER.read_bytes()
    assert original == retained.linker_template()
    marker = b"    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n"
    assert original.count(marker) == 1
    inserted = ('    '+ADDED_SECTION+' 0 : { KEEP("@IDENTITY@"(.hia.abi)) } :NONE\n').encode()
    result = original.replace(marker, inserted+marker)
    assert result.replace(inserted, b"") == original
    return result

def linker_bytes(descriptors):
    assert len(descriptors) == len(set(descriptors)) == 8
    raw = LINKER.read_bytes()
    assert raw == linker_template()
    for token, fd in zip(("ANON","PAGING","MEMORY","ENTRY","GETRUSAGE","VALUES","RUSAGE","IDENTITY"), descriptors, strict=True):
        needle = ("@"+token+"@").encode()
        assert raw.count(needle) == 1
        raw = raw.replace(needle, descriptor_pattern(fd).encode(), 1)
    return raw

STACK_INSERT = r"""    require(base+len(code)==s['initial_task_identity_select_arguments_site'], 'identity selector must follow observation guard')
    def identity_branch(label,target,short,near):
        address=base+len(code)
        displacement=target-address-2
        if -128<=displacement<128:
            emit(label,short+struct.pack('<b',displacement))
        else:
            emit(label,near+struct.pack('<i',target-address-len(near)-4))
    rip('identity_select_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('identity_select_frame_length',b'\xbe'+struct.pack('<I',160))
    require(base+len(code)==s['initial_task_identity_select_call_site'] and
            s['initial_task_identity_select_call_return']==s['initial_task_identity_select_call_site']+5,
            'identity selector call boundary changed')
    emit('identity_select_call',b'\xe8'+struct.pack('<i',s[author.IDENTITY_SELECT]-s['initial_task_identity_select_call_return']),
         target=s[author.IDENTITY_SELECT])
    emit('identity_select_full64_zero',bytes.fromhex('48 85 c0'))
    identity_branch('identity_select_legacy',s['getrusage_select_arguments_site'],b'\x74',b'\x0f\x84')
    require(base+len(code)==s['initial_task_identity_select_legacy_guard_return'], 'identity zero guard boundary changed')
    emit('identity_select_full64_one',bytes.fromhex('48 83 f8 01'))
    identity_branch('identity_select_unknown',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['initial_task_identity_select_owned_guard_return']==s['initial_task_identity_frame_arguments_site'],
            'identity full-u64 one guard boundary changed')
    rip('identity_owned_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('identity_owned_frame_length',b'\xbe'+struct.pack('<I',160))
    rip('identity_owned_process',bytes.fromhex('48 8d 15'),s['system_context']+79280)
    emit('identity_owned_process_length',b'\xb9'+struct.pack('<I',32))
    rip('identity_owned_record',bytes.fromhex('4c 8d 05'),s['initial_task_identity_owner'])
    emit('identity_owned_record_length',bytes.fromhex('41 b9')+struct.pack('<I',256))
    require(base+len(code)==s['initial_task_identity_frame_call_site'] and
            s['initial_task_identity_frame_call_return']==s['initial_task_identity_frame_call_site']+5,
            'identity frame call boundary changed')
    emit('identity_owned_call',b'\xe8'+struct.pack('<i',s[author.IDENTITY_FRAME]-s['initial_task_identity_frame_call_return']),
         target=s[author.IDENTITY_FRAME])
    emit('identity_owned_full64_status',bytes.fromhex('48 85 c0'))
    identity_branch('identity_owned_unknown_status',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['initial_task_identity_frame_status_guard_return'], 'identity full-u64 status guard boundary changed')
    identity_branch('identity_owned_completion',s['bridge_call_return'],b'\xeb',b'\xe9')
    require(base+len(code)==s['initial_task_identity_transport_end']==s['getrusage_select_arguments_site'],
            'identity route did not resume the complete retained nochild route')
"""

def stack_proof():
    return transform(retained.STACK.read_bytes(), [
        ("author_disk_init_getrusage_nochild_runtime_v1","author_disk_init_initial_task_identity_runtime_v1",1),
        ("heptakernel.disk-init-getrusage-nochild-v1-","heptakernel.disk-init-initial-task-identity-v1-",2),
        ("len(rows)==len(bound_objects)==108","len(rows)==len(bound_objects)==109",1),
        ("full 108-object image","full 109-object image",1),
        ("    require(base+len(code)==s['getrusage_select_arguments_site'], 'selector must follow observation guard')",
         STACK_INSERT+"    require(base+len(code)==s['getrusage_select_arguments_site'], 'selector must follow identity delegation')",1),
        ("SYSCALL_START_EXPORT,author.SELECT_EXPORT,author.EXPORT):",
         "SYSCALL_START_EXPORT,author.SELECT_EXPORT,author.EXPORT,author.IDENTITY_SELECT,author.IDENTITY_FRAME):",1),
        ("    dispatch=None\n",
         "    identity_select=analyzer.function(s[author.IDENTITY_SELECT])\n"
         "    identity_frame=analyzer.function(s[author.IDENTITY_FRAME])\n"
         "    require(identity_select['return_sites']>0 and identity_frame['return_sites']>0, 'identity owner must return')\n"
         "    dispatch=None\n",1),
        ("        bridge_call=debt+8+bridge['bytes'],",
         "        bridge_call=debt+8+bridge['bytes'],\n"
         "        identity_selector=debt+8+identity_select['bytes'],\n"
         "        identity_frame=debt+8+identity_frame['bytes'],",1),
        ("        bridge_transitive_bound_bytes=bridge['bytes'],",
         "        bridge_transitive_bound_bytes=bridge['bytes'],\n"
         "        identity_selector_transitive_bound_bytes=identity_select['bytes'],\n"
         "        identity_frame_transitive_bound_bytes=identity_frame['bytes'],\n"
         "        identity_status_full64_zero_required=True,identity_process_bytes=32,identity_owner_bytes=256,",1),
    ])

def callback_proof():
    return transform(retained.CALLBACK.read_bytes(), [
        ("author_disk_init_getrusage_nochild_runtime_v1","author_disk_init_initial_task_identity_runtime_v1",1),
        ("check_disk_init_getrusage_nochild_v1_stack","check_disk_init_initial_task_identity_v1_stack",1),
        ("heptakernel.disk-init-getrusage-nochild-v1-","heptakernel.disk-init-initial-task-identity-v1-",1),
    ])

def bootcall_proof():
    return transform(retained.BOOTCALL.read_bytes(), [
        ("runtime105 bootcall proof with explicit 105-to-108 inventory","runtime108 bootcall proof with explicit 108-to-109 inventory",1),
        ("Getrusage runtime108","Initial identity runtime109",1),
        ('before["object_inventory_count"] == 105 and after["object_inventory_count"] == 108',
         'before["object_inventory_count"] == 108 and after["object_inventory_count"] == 109',1),
        ("heptakernel.disk-init-getrusage-nochild-retained-bootcall.v1","heptakernel.disk-init-initial-task-identity-retained-bootcall.v1",1),
    ])

def observer_proof():
    return transform(retained.OBSERVER.read_bytes(), [
        ("author_disk_init_getrusage_nochild_runtime_v1","author_disk_init_initial_task_identity_runtime_v1",1),
        ("getrusage source provenance","initial identity source provenance",1),
        ("Getrusage observer binding","Initial identity observer binding",1),
    ])

ENTRY_INSERT = r"""            assert tail == s["user_entry_begin_guard_return"] == s["initial_task_identity_boot_arguments_site"]
            arguments = bytearray(rel32(b"\x48\x8d\x3d", tail, s["runtime_state"]))
            arguments += b"\xbe" + struct.pack("<I", 512)
            arguments += rel32(b"\x48\x8d\x15", tail+len(arguments), s["system_context"]+79280)
            arguments += b"\xb9" + struct.pack("<I", 32)
            arguments += rel32(b"\x4c\x8d\x05", tail+len(arguments), s["initial_task_identity_owner"])
            arguments += b"\x41\xb9" + struct.pack("<I", 256)
            identity_called = s["initial_task_identity_boot_call_site"]
            identity_returned = s["initial_task_identity_boot_call_return"]
            assert len(arguments) == 37 and tail+len(arguments) == identity_called
            assert identity_returned == identity_called+5
            identity_guard = b"\x48\x85\xc0" + rel32(b"\x0f\x85", identity_returned+3, s["fatal_status"])
            records.extend((("identity-boot-arguments",tail,bytes(arguments)),
                ("identity-boot-call",identity_called,rel32(b"\xe8",identity_called,s[identity_author.IDENTITY_BOOT])),
                ("identity-boot-full64-status",identity_returned,identity_guard)))
            tail = identity_returned+len(identity_guard)
            assert tail == s["initial_task_identity_boot_guard_return"] == s["initial_task_identity_original_frame_site"]
"""

def entry_proof():
    return transform((ROOT/"tools/disk_init_user_entry_binding_v1.py").read_bytes(), [
        ('import disk_init_memory_commit_binding_v1 as memory',
         'import disk_init_memory_commit_binding_v1 as memory\nimport author_disk_init_initial_task_identity_runtime_v1 as identity_author',1),
        ('heptakernel.disk-init-user-entry-runtime-binding.v1','heptakernel.disk-init-initial-task-identity-entry-binding.v1',1),
        ('            assert tail == s["user_entry_begin_guard_return"]\n',ENTRY_INSERT,1),
        ('    author.check()\n','    author.check()\n    identity_author.check()\n',1),
        ('        originals.append((path, raw))',
         '        process, _ = memory._initial_loaded_memory(parsed, raw, s["system_context"]+79280, 32)\n'
         '        record, _ = memory._initial_loaded_memory(parsed, raw, s["initial_task_identity_owner"], 4096)\n'
         '        assert process == bytes(32) and record == bytes(4096)\n'
         '        assert base+512 <= s["system_context"]+79280 < s["system_context"]+79312 <= s["system_context_end"]\n'
         '        assert s["initial_task_identity_owner"] == s["initial_task_identity_page"]\n'
         '        assert s["initial_task_identity_owner_end"] == s["initial_task_identity_owner"]+256\n'
         '        assert s["initial_task_identity_page_end"] == s["initial_task_identity_owner"]+4096\n'
         '        originals.append((path, raw))',1),
        ('ordered_call_sites=[s["user_entry_begin_call_site"], s["enter_call_site"], s["user_entry_return_call_site"]]',
         'ordered_call_sites=[s["user_entry_begin_call_site"], s["initial_task_identity_boot_call_site"], s["enter_call_site"], s["user_entry_return_call_site"]]',1),
        ('retained_original_transport_calls=27, new_transport_calls=2, total_transport_calls=29,',
         'retained_original_transport_calls=29, new_transport_calls=1, total_transport_calls=30,\n'
         '                identity_boot_export=identity_author.IDENTITY_BOOT,identity_machine_argument_words=6,\n'
         '                identity_boot_root_bytes=[512,32,256],identity_boot_root_modes=["read","read","mut"],\n'
         '                identity_boot_root_addresses=[base,s["system_context"]+79280,s["initial_task_identity_owner"]],\n'
         '                identity_full64_success_required=True,identity_record_zero_initialized=True,\n'
         '                identity_initialized_after_entry_begin_and_before_user=True,complete_image_transport_calls=34,',1),
    ])

def reservation_proof():
    return transform((ROOT/"tools/disk_init_getrusage_nochild_reservation_v1.py").read_bytes(), [
        ('heptakernel.disk-init-getrusage-nochild-workspace-reservation.v1',
         'heptakernel.disk-init-initial-task-identity-workspace-reservation.v1',1),
        ('        row=receipts[str(path)]',
         '        matches=[row for original,row in receipts.items() if original.endswith("/"+name)]\n'
         '        assert len(matches)==1,("original source receipt is ambiguous",name)\n'
         '        row=matches[0]\n'
         '        assert Path(row["path"]).read_bytes()==raw,("original source bytes differ",name)',1),
        ('        result[name]=dict(row)',
         '        result[name]=dict(original=row,current=dict(path=str(path),bytes=len(raw),sha256=sha(raw)))',1),
        ('    first,last=workspace["old_kernel_end"],workspace["new_kernel_end"]\n'
         '    assert first==s["getrusage_nochild_pages"] and last==s["__kernel_end"]==first+8192',
         '    first,last=workspace["retained_runtime105_end"],workspace["new_kernel_end"]\n'
         '    assert first==s["getrusage_nochild_pages"] and last==s["__kernel_end"]==first+12288\n'
         '    assert s["getrusage_nochild_pages_end"]==s["initial_task_identity_page"]==workspace["old_kernel_end"]==first+8192\n'
         '    assert s["initial_task_identity_page_end"]==last and s["initial_task_identity_owner_end"]==first+8192+256',1),
        ('    for address in (first,first+4096):','    for address in range(first,last,4096):',1),
        ('        startup_borrow_bytes=184240,startup_borrow_is_kernel_reservation=False,',
         '        retained_getrusage_workspace=[first,first+8192],identity_page=[first+8192,last],\n'
         '        identity_owner=[first+8192,first+8192+256],identity_page_padding_bytes=3840,\n'
         '        startup_borrow_bytes=184240,startup_borrow_is_kernel_reservation=False,',1),
    ])

def contract():
    return dict(schema="heptakernel.disk-init-initial-task-identity-runtime-abi.v1",
        original_native_objects=108,appended_native_objects=1,total_native_objects=109,
        component_source=str(component.SOURCE),component_sha256=sha((ROOT/component.SOURCE).read_bytes()),
        component_exports=list(component.EXPORTS),complete_ordinary_abi_records=4,external_relocations=0,
        boot=dict(source=str(BOOT.relative_to(ROOT)),sha256=sha(boot()),calls=34,
                  retained_calls=31,new_calls=3,complete_runtime108_source_inverse=True,
                  after="user_entry_begin_guard_return",before="native_enter_user",
                  export=IDENTITY_BOOT,root_bytes=[512,32,256],
                  process_offset=79280,record_magic_published_last=True),
        routing=dict(syscalls=[39,186,110],normalization="low32",selector=IDENTITY_SELECT,
                     frame=IDENTITY_FRAME,delegation=SELECT_EXPORT,
                     full_u64_zero_before_retained_callback=True,retained_getrusage98=True,
                     user_supplied_identity_authority=False),
        storage=dict(original_system_context_bytes=122880,original_startup_borrow_bytes=184240,
                     retained_getrusage_pages=2,new_identity_pages=1,new_identity_bytes=256,
                     padding_bytes=3840,reuse_original_padding=False,append_after_complete_runtime108=True),
        stack=dict(capacity_multiple=3,additional_reserve_bytes=4096,boot_bytes=65536,
                   syscall_bytes=262144,irq_bytes=262144,fault_bytes=16384),
        scope=dict(initial_single_task_only=True,multi_task_or_SMP_authority=False,
                   cpu_time_produced=False,guest_qualified=False,default_runtime_adopted=False,
                   full_linux_acceptance="HOLD"))

def check_originals():
    return dict(retained_runtime108=retained.check(),identity_component=component.check(ROOT))

def render():
    retained.check()
    component.check(ROOT)
    return {BOOT:boot(),LINKER:linker_template(),STACK:stack_proof(),CALLBACK:callback_proof(),
            BOOTCALL:bootcall_proof(),OBSERVER:observer_proof(),ENTRY:entry_proof(),
            RESERVATION:reservation_proof(),
            ABI:(json.dumps(contract(),sort_keys=True,indent=2)+"\n").encode()}

def check():
    original=retained.check()
    component_check=component.check(ROOT)
    generated=render()
    for path,raw in generated.items():
        assert path.read_bytes()==raw,path
        assert raw.endswith(b"\n") and not raw.endswith(b"\n\n"),path
    return dict(schema="heptakernel.disk-init-initial-task-identity-runtime-source.v1",
        status="SOURCE_BOUND",retained_runtime108=original,identity_component=component_check,
        generated={str(p.relative_to(ROOT)):identity(p) for p in generated},
        native_objects=109,retained_native_objects=108,appended_native_objects=1,
        assembly_calls=34,full64_selector_and_frame_and_boot_status_guards=True,
        original_context_bytes=122880,retained_getrusage_pages=2,additional_identity_pages=1,
        complete_predecessor_source_inverses=True,guest_executions=0,
        default_runtime_adopted=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.write:
        for path,raw in render().items():
            with path.open("xb") as stream:stream.write(raw)
    print(json.dumps(check(),sort_keys=True))

if __name__=="__main__":
    main()
