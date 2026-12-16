#!/usr/bin/env python3
"""Independent ordinary-byte source-model campaign for inactive init-owner metadata.

Only the three closed metadata exports are interpreted by a frozen Python HIA
model. The coordinator and original provider are never interpreted, stubbed,
compiled, loaded, linked or called. Publisher cases assume, rather than execute,
the original provider's success and use an explicitly synthetic postcondition.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import types

MODEL_PIN = {"bytes":44786,"sha256":"df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
             "git_blob":"17640f77dd5ccaeb1a67042ca2006145cf1b286d"}
PREFLIGHT = "native_disk_init_task_owner_preflight"
PUBLISH = "native_disk_init_task_owner_publish"
RETIRE = "native_disk_init_task_owner_retire"
EXPORTS = (PREFLIGHT,PUBLISH,RETIRE)
U64_MAX = (1 << 64) - 1
KERNEL_LOW = 0x100000
KERNEL_HIGH = 6156288
STACK_BYTES = 262144
USER_CODE = 0x40000000
USER_CODE_END = USER_CODE + 4096
USER_RSP = 1073753920
MAGIC = int.from_bytes(b"HIATOW01","little")
GUARD = 32

SOURCE_PINS = json.loads(r'''{
  "compatibility/disk-init-task-owner-abi.json": {
    "bytes": 18177,
    "sha256": "620ebe5c130addf6cd00beac0ac6a3b460371f01bf4c941faf081ee8c9c9b2b2",
    "git_blob": "f27505b15b3914081ab7afa8bf740e6e37a23b51"
  },
  "compatibility/disk-init-task-owner-static-proof.json": {
    "bytes": 37660,
    "sha256": "89e96977d259ecc23881bf036a483bd2963e82a217137624913d830593083f8d",
    "git_blob": "d15503ceadc35466f5ef442fb9dbcb6175018379"
  },
  "docs/disk-init-task-owner.md": {
    "bytes": 15573,
    "sha256": "ac36b6ec64349399aa82c543148626696d5426664ef45be1337d8b5b4c25a2f4",
    "git_blob": "c9fac9d499cfae9e56d3876761e98fdceed3e9f5"
  },
  "src/disk_init_task_owner.hepta": {
    "bytes": 29656,
    "sha256": "3d3ed671fda131876993f23323fd3974901a471d6d07f4ef87236f383ed8aa5c",
    "git_blob": "5594894c1e37ddae5c0b8bfe52c1730364e10817"
  },
  "src/disk_init_task_owner_start.hepta": {
    "bytes": 1661,
    "sha256": "c5bc0c9574c1a6732c6857a0a95e2ef1b0409b18f17cfc4229b4ae7aee912ebd",
    "git_blob": "b0731a039bda3c4bbcaae14934fcb1fccb514571"
  },
  "tools/author_disk_init_task_owner.py": {
    "bytes": 89742,
    "sha256": "8c3bac10b7497a497a753b902eeecff9e30a7e2eab0f25b798bb2ca7c22e8794",
    "git_blob": "7d93de6884e25b7c4770a192772cfd1a9dcc2c59"
  },
  "arch/x86_64/disk_init_boot.S": {
    "bytes": 22101,
    "sha256": "6f7a99506b8b09f75a577c0a24078073077e515ff686ba341ab2f99e5a71ea0f",
    "git_blob": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5"
  },
  "compatibility/disk-init-callback-observe-abi.json": {
    "bytes": 2398,
    "sha256": "5038c0aeae0eced90cafd81b15b9ff823a0eb46b70e75febab99248a347713cf",
    "git_blob": "3bdfb0cced9e5ea0268ae9d312409208fda64da8"
  },
  "compatibility/disk-init-context-start-abi.json": {
    "bytes": 1879,
    "sha256": "e23530a47b3565c9b3c5cb0ab48caa5b0f8bb2f2f67a9d82ec8b97fee4a82899",
    "git_blob": "2ab0485d96776538045a60bfb50c7d5ddfcc9502"
  },
  "compatibility/disk-init-exit-publish-abi.json": {
    "bytes": 2040,
    "sha256": "478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121",
    "git_blob": "53846bd15d75648c3eaea9d0e3de4e8abd656353"
  },
  "compatibility/disk-init-user-context-abi.json": {
    "bytes": 3203,
    "sha256": "6a7f7b7f97bbec20efa2851737ac8c3f6646f075966c66566a9cfa9afc6820b5",
    "git_blob": "2c000c03318e167ca5d43b0ce44298250f16b912"
  },
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "src/disk_init_callback_observe.hepta": {
    "bytes": 5660,
    "sha256": "492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287",
    "git_blob": "da12aaf08afc353e030d48fc2fdebb13d1dd4b9b"
  },
  "src/disk_init_context_start.hepta": {
    "bytes": 5360,
    "sha256": "a6c42a597a325d8ea8a4a365c7fec35c2e50c3f49ca3b77282ecf838e3d53048",
    "git_blob": "8f7cba8d3a6d1f0301041acc056d7a5f0c64f0d7"
  },
  "src/disk_init_exec_start.hepta": {
    "bytes": 7916,
    "sha256": "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957",
    "git_blob": "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6"
  },
  "src/disk_init_user_context.hepta": {
    "bytes": 16663,
    "sha256": "6667fdca8812dfa71fdeeb2200d0aee1ddcf7cdd586d7ef84fc2cec9bf995bb3",
    "git_blob": "7f0989ec96c25358a83a5104fb25cdef1fbd599f"
  },
  "src/x86_vfs_frame_bridge.hepta": {
    "bytes": 154519,
    "sha256": "3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778",
    "git_blob": "708348358e4854bbc9d9db8bd04e4dc107337e72"
  },
  "tools/build_disk_init_runtime.py": {
    "bytes": 132238,
    "sha256": "e9e556c9c5028faa12814b818227d9de5391484802adf27ca9c97d59e4cb9032",
    "git_blob": "24d28b92b8632e2453de290613e2b689262e2bad"
  }
}''')
REVIEW_PIN = {"bytes":14363,"sha256":"e38a79f40023842a985bb14d117c685222365ee897d44098af54e858d9a84e79","git_blob":"5be32608300e0af51a5d67399f079e3699d40599"}



def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")


def word_bytes(values):
    return b"".join(struct.pack("<Q",value) for value in values)


def unpack(raw):
    require(len(raw)%8 == 0,"oracle word shape")
    return tuple(struct.unpack("<"+"Q"*(len(raw)//8),raw))


def replace_word(raw, index, value):
    require(type(value) is int and 0 <= value <= U64_MAX,"oracle u64")
    result=bytearray(raw)
    struct.pack_into("<Q",result,index*8,value)
    return bytes(result)


def disjoint(a, a_size, b, b_size):
    return a+a_size <= b or b+b_size <= a


def outside(point, start, size):
    return point < start or point >= start+size


def request_valid(raw):
    if len(raw) != 80:
        return False
    version,lo,hi,callback,stack,top,context,reserved,irq_callback,irq_state=unpack(raw)
    if not (version==2 and reserved==0 and lo==KERNEL_LOW
            and lo < hi <= KERNEL_HIGH and hi%4096==0):
        return False
    if not (lo <= stack < top <= hi and top-stack==STACK_BYTES
            and stack%16==0 and top%16==0
            and lo <= context < hi and context+192<=hi and context%16==0
            and lo <= irq_state < hi and irq_state+256<=hi and irq_state%16==0):
        return False
    ranges=((stack,STACK_BYTES),(context,192),(irq_state,256))
    if not all(disjoint(a,n,b,m) for i,(a,n) in enumerate(ranges) for b,m in ranges[i+1:]):
        return False
    return all(lo <= point < hi and all(outside(point,a,n) for a,n in ranges)
               for point in (callback,irq_callback))


def late_geometry_valid(raw):
    # Reached only after the independently modeled original request admission.
    _,_,hi,callback,stack,top,context,_,irq_callback,irq_state=unpack(raw)
    return (context+1280<=hi and disjoint(context,1280,stack,top-stack)
            and outside(callback,context,1280) and outside(irq_callback,context,1280)
            and disjoint(context,1280,irq_state,256))


def startup_valid(late):
    values=unpack(late[464:552])
    if len(values)!=11:
        return False
    entry,phoff,phentsize,phnum,stack,stack_entry,phdr,stack_phentsize,stack_phnum,rsp,published=values
    return (USER_CODE <= entry < USER_CODE_END and stack_entry==entry
            and (phoff,phentsize,phnum,stack,phdr,stack_phentsize,stack_phnum,rsp,published)
            == (64,56,2,0x40002000,0x40000040,56,2,USER_RSP,192))


def preflight_expected(request,late,owner):
    if tuple(map(len,(request,late,owner))) != (80,1280,128):
        return 1
    if not request_valid(request):
        return 2
    if not late_geometry_valid(request):
        return 7
    if not startup_valid(late):
        return 3
    if any(late[:200]):
        return 4
    if any(owner):
        return 5
    if any(late[1264:1280]):
        return 6
    return 0


def baseline(entry=USER_CODE+64,context=0x180000,stack=0x200000,
             callback=0x110000,irq_callback=0x112000,irq_state=0x300000):
    request=word_bytes((2,KERNEL_LOW,KERNEL_HIGH,callback,stack,stack+STACK_BYTES,
                        context,0,irq_callback,irq_state))
    late=bytearray(1280)
    late[464:552]=word_bytes((entry,64,56,2,0x40002000,entry,0x40000040,56,2,USER_RSP,192))
    owner=bytes(128)
    require(preflight_expected(request,bytes(late),owner)==0,"invalid baseline fixture")
    return request,bytes(late),owner


def conditional_provider_fixture(request,late,owner):
    """Construct a stated provider-success postcondition, never execute a provider."""
    require(preflight_expected(request,late,owner)==0,"conditional publisher lacks preflight fixture")
    q=unpack(request)
    startup=unpack(late[464:552])
    context=word_bytes((q[3],q[5],q[8],q[9])+((0,)*15)
                       +(startup[0],67,514,startup[9],59))
    require(len(context)==192,"synthetic original context extent")
    after=bytearray(late)
    after[:192]=context
    after[1264:1280]=word_bytes((1,0))
    require(bytes(after[192:1264])==late[192:1264],"synthetic provider changed retained region")
    assumption={
        "kind":"CONDITIONAL_SYNTHETIC_PROVIDER_SUCCESS_POSTCONDITION",
        "actual_provider_calls":0,"actual_provider_success_observed":False,
        "assumed_full_u64_provider_result":0,
        "preflight_oracle_status":0,
        "preflight_late_hex":late.hex(),"preflight_owner_hex":owner.hex(),
        "synthetic_context192_hex":context.hex(),
        "description":"Only the metadata publisher is interpreted. This data recipe does not discharge the actual-provider execution or runtime binding obligation."}
    return (request,bytes(after),owner),assumption


def published_expected(request,late):
    q=unpack(request)
    entry=struct.unpack_from("<Q",late,464)[0]
    rsp=struct.unpack_from("<Q",late,536)[0]
    return word_bytes((MAGIC,1,1,1,1,1,0,0,q[6],q[4],q[5],q[6]+192,
                       q[3],q[6]+32,entry,rsp))


def owner_format_valid(raw):
    if len(raw)!=128:
        return False
    magic,version,state,inc,tid,tgid,ppid,parent,context,stack,top,slot,callback,frame,entry,rsp=unpack(raw)
    if (magic,version,state,inc,tid,tgid,ppid,parent)!=(MAGIC,1,1,1,1,1,0,0):
        return False
    if not (KERNEL_LOW<=context<=KERNEL_HIGH-1280 and context%16==0
            and KERNEL_LOW<=stack<top<=KERNEL_HIGH and stack%16==0 and top%16==0):
        return False
    return (top-stack==STACK_BYTES and slot==context+192 and frame==context+32
            and disjoint(context,1280,stack,STACK_BYTES)
            and KERNEL_LOW<=callback<KERNEL_HIGH
            and outside(callback,context,1280) and outside(callback,stack,STACK_BYTES)
            and USER_CODE<=entry<USER_CODE_END and rsp==USER_RSP)


def terminal_valid(raw):
    if len(raw)!=32:
        return False
    state,status,number,cleanup=unpack(raw)
    return (number in (60,231) and status<=255
            and ((state==1 and cleanup==0) or (state==2 and cleanup!=0)))


def retire_expected(expected,terminal,current):
    if tuple(map(len,(expected,terminal,current)))!=(128,32,128):
        return 1,current
    if not owner_format_valid(expected):
        return 8,current
    if expected!=current:
        return 9,current
    if not terminal_valid(terminal):
        return 10,current
    return 0,replace_word(current,2,2)


def model_expected(export,roots,assumption=None):
    if export==PREFLIGHT:
        return preflight_expected(*roots),None
    if export==PUBLISH:
        require(assumption is not None and assumption["actual_provider_calls"]==0
                and assumption["actual_provider_success_observed"] is False,
                "publisher assumption receipt required")
        original_late=bytes.fromhex(assumption["preflight_late_hex"])
        original_owner=bytes.fromhex(assumption["preflight_owner_hex"])
        reconstructed,expected_assumption=conditional_provider_fixture(roots[0],original_late,original_owner)
        require(tuple(roots)==reconstructed and assumption==expected_assumption,
                "publisher fixture differs from declared conditional postcondition")
        return 0,published_expected(roots[0],roots[1])
    require(export==RETIRE,"only three metadata exports permitted")
    return retire_expected(*roots)


def make_case(name,phase,export,roots,assumption=None,layout=None):
    roots=tuple(bytes(raw) for raw in roots)
    status,output=model_expected(export,roots,assumption)
    row={"name":name,"phase":phase,"export":export,"roots":roots,
         "expected_status":status,"expected_output":output,"assumption":assumption}
    if layout is not None:
        row["layout"]=layout
    return row


def preflight_cases():
    request,late,empty=baseline()
    yield make_case("preflight/baseline","preflight",PREFLIGHT,(request,late,empty))
    for index in range(10):
        for bit in range(64):
            changed=replace_word(request,index,unpack(request)[index]^(1<<bit))
            yield make_case(f"preflight/request-word-{index}-bit-{bit}","request-bits",
                            PREFLIGHT,(changed,late,empty))
    for index in range(11):
        for bit in range(64):
            changed=bytearray(late)
            offset=464+index*8
            value=struct.unpack_from("<Q",changed,offset)[0]^(1<<bit)
            struct.pack_into("<Q",changed,offset,value)
            yield make_case(f"preflight/startup-word-{index}-bit-{bit}","startup-bits",
                            PREFLIGHT,(request,bytes(changed),empty))
    for index in range(200):
        changed=bytearray(late)
        changed[index]=1<<(index%8)
        yield make_case(f"preflight/context-slot-byte-{index}","context-zero",
                        PREFLIGHT,(request,bytes(changed),empty))
    for index in range(128):
        changed=bytearray(empty)
        changed[index]=1<<(index%8)
        yield make_case(f"preflight/owner-byte-{index}","owner-zero",
                        PREFLIGHT,(request,late,bytes(changed)))
    for index in range(1264,1280):
        changed=bytearray(late)
        changed[index]=1<<(index%8)
        yield make_case(f"preflight/observation-byte-{index}","observation-zero",
                        PREFLIGHT,(request,bytes(changed),empty))
    for salt in (1,91,255):
        changed=bytearray(late)
        for first,last in ((200,464),(552,1264)):
            for index in range(first,last):
                changed[index]=(salt+index*19)&255
        yield make_case(f"preflight/unobserved-late-salt-{salt}","ignored-late",
                        PREFLIGHT,(request,bytes(changed),empty))
    q=unpack(request)
    boundaries={
        1:(0,KERNEL_LOW-1,KERNEL_LOW,KERNEL_LOW+1,U64_MAX),
        2:(0,KERNEL_LOW,KERNEL_LOW+1,KERNEL_LOW+4096,KERNEL_HIGH-4096,KERNEL_HIGH,KERNEL_HIGH+4096,U64_MAX),
        3:(KERNEL_LOW-1,KERNEL_LOW,q[6]-1,q[6],q[6]+191,q[6]+192,q[6]+1279,q[6]+1280,q[4],q[5]-1,q[5],KERNEL_HIGH-1,KERNEL_HIGH,U64_MAX),
        4:(0,KERNEL_LOW,q[6]-STACK_BYTES,q[6]+192,q[6]+1280,q[5]-1,q[5],U64_MAX),
        5:(0,q[4]-1,q[4],q[4]+STACK_BYTES-16,q[4]+STACK_BYTES,q[4]+STACK_BYTES+16,KERNEL_HIGH,U64_MAX),
        6:(0,KERNEL_LOW,KERNEL_LOW+1,q[4]-1280,q[4]-1264,q[4]-192,q[4],q[5],KERNEL_HIGH-1280,KERNEL_HIGH-1264,KERNEL_HIGH-192,KERNEL_HIGH,U64_MAX-1279,U64_MAX),
        8:(KERNEL_LOW-1,KERNEL_LOW,q[6]-1,q[6],q[6]+191,q[6]+192,q[6]+1279,q[6]+1280,KERNEL_HIGH-1,KERNEL_HIGH,U64_MAX),
        9:(0,KERNEL_LOW,q[6]-256,q[6]-240,q[6]+192,q[6]+256,q[6]+1280,KERNEL_HIGH-256,KERNEL_HIGH-240,U64_MAX),
    }
    for index,values in boundaries.items():
        for value in values:
            yield make_case(f"preflight/geometry-{index}-{value}","geometry-boundaries",PREFLIGHT,
                            (replace_word(request,index,value),late,empty))
    for stack in (q[6]+192,q[6]+1264,q[6]+1280):
        moved=list(q)
        moved[4],moved[5]=stack,stack+STACK_BYTES
        yield make_case(f"preflight/whole-late-stack-{stack}","whole-late-order",PREFLIGHT,
                        (word_bytes(moved),late,empty))
    for root_no,original in enumerate((request,late,empty)):
        for length in (0,len(original)-1,len(original)+1):
            roots=[request,late,empty]
            roots[root_no]=(original+b"\xC7")[:length]
            yield make_case(f"preflight/shape-{root_no}-{length}","shape",PREFLIGHT,roots)
    bad_late=bytearray(late)
    bad_late[0]=1
    bad_late[1264]=1
    dirty=bytes([0x39])*128
    bad_startup=bytearray(bad_late)
    bad_startup[464:466]=b"\xFF\xFF"
    precedence=[
        ("shape-first",request[:-1],bytes(bad_startup),dirty),
        ("request-first",replace_word(request,0,0),bytes(bad_startup),dirty),
        ("whole-late-before-startup",replace_word(request,3,q[6]+192),bytes(bad_startup),dirty),
        ("startup-before-empty",request,bytes(bad_startup),dirty),
        ("context-before-owner",request,bytes(bad_late),dirty),
        ("owner-before-observation",request,late[:1264]+word_bytes((1,1)),dirty),
        ("observation-last",request,late[:1264]+word_bytes((1,1)),empty)]
    for name,r,l,o in precedence:
        yield make_case("preflight/precedence-"+name,"refusal-precedence",PREFLIGHT,(r,l,o))
    shared=bytearray(late)
    shared[640:720]=request
    alias_roots=(bytes(shared[640:720]),bytes(shared),bytes(shared[0:128]))
    alias_layout={"allocation_payloads":[bytes(shared)],
                  "views":[(0,640,80,False),(0,0,1280,False),(0,0,128,False)]}
    yield make_case("preflight/overlapping-readonly-success","readonly-alias",PREFLIGHT,
                    alias_roots,layout=alias_layout)


def publisher_cases():
    for context in (0x180000,0x190000,0x280000,KERNEL_HIGH-1280):
        for stack in (0x200000,0x400000):
            for entry in (USER_CODE,USER_CODE+64,USER_CODE+4095):
                for callback in (KERNEL_LOW,0x110000):
                    before=baseline(entry=entry,context=context,stack=stack,callback=callback)
                    roots,assumption=conditional_provider_fixture(*before)
                    yield make_case(f"publish/conditional-{context}-{stack}-{entry}-{callback}",
                                    "conditional-publish",PUBLISH,roots,assumption)


def retire_cases():
    request,late,empty=baseline()
    post,_=conditional_provider_fixture(request,late,empty)
    owner=published_expected(post[0],post[1])
    require(owner_format_valid(owner),"independent published fixture invalid")
    terminal=word_bytes((1,23,60,0))
    yield make_case("retire/baseline-cleanup-success16","retire",RETIRE,(owner,terminal,owner))
    for index in range(128):
        changed=bytearray(owner)
        changed[index]^=1<<(index%8)
        yield make_case(f"retire/stale-current-byte-{index}","stale-all-128-bytes",RETIRE,
                        (owner,terminal,bytes(changed)))
    for index in range(16):
        for bit in range(64):
            altered=replace_word(owner,index,unpack(owner)[index]^(1<<bit))
            yield make_case(f"retire/record-word-{index}-bit-{bit}","record-field-bits",RETIRE,
                            (altered,terminal,altered))
    forged=replace_word(owner,14,USER_CODE+128)
    yield make_case("retire/synthetic-format-consistent-not-authority","authority-boundary",RETIRE,
                    (forged,terminal,forged))
    for name,altered in (
        ("zero",bytes(128)),("tombstone",replace_word(owner,2,2)),
        ("pid-zero",replace_word(owner,4,0)),("parent-positive",replace_word(owner,6,1)),
        ("incarnation-max",replace_word(owner,3,U64_MAX)),
        ("state-max",replace_word(owner,2,U64_MAX))):
        yield make_case("retire/expected-"+name,"fixed-init-identity",RETIRE,(altered,terminal,altered))
    for index in range(4):
        for bit in range(64):
            changed=replace_word(terminal,index,unpack(terminal)[index]^(1<<bit))
            yield make_case(f"retire/terminal-word-{index}-bit-{bit}","terminal-bits",RETIRE,
                            (owner,changed,owner))
    for number in (60,231):
        for status in (0,1,127,255):
            valid=word_bytes((1,status,number,0))
            yield make_case(f"retire/cleanup-success16-{number}-{status}","terminal-success16",RETIRE,
                            (owner,valid,owner))
        for cleanup in (1,2,255,1<<63,U64_MAX):
            for status in (0,255):
                valid=word_bytes((2,status,number,cleanup))
                yield make_case(f"retire/cleanup-failure18-{number}-{status}-{cleanup}",
                                "terminal-failure18",RETIRE,(owner,valid,owner))
    for state in (0,1,2,3,U64_MAX):
        for cleanup in (0,1,U64_MAX):
            for number in (0,60,231,232):
                edge=word_bytes((state,256,number,cleanup))
                yield make_case(f"retire/terminal-limit-{state}-{cleanup}-{number}","terminal-boundaries",
                                RETIRE,(owner,edge,owner))
    for root_no,original in enumerate((owner,terminal,owner)):
        for length in (0,len(original)-1,len(original)+1):
            roots=[owner,terminal,owner]
            roots[root_no]=(original+b"\xB3")[:length]
            yield make_case(f"retire/shape-{root_no}-{length}","shape",RETIRE,roots)
    stale=bytearray(owner)
    stale[120]^=1
    for name,roots in [
        ("shape-first",(bytes(127),bytes(31),bytes(127))),
        ("expected-before-stale-terminal",(bytes(128),bytes(32),bytes(stale))),
        ("stale-before-terminal",(owner,bytes(32),bytes(stale))),
        ("terminal-last",(owner,bytes(32),owner))]:
        yield make_case("retire/precedence-"+name,"refusal-precedence",RETIRE,roots)
    alias_roots=(owner,owner[16:48],owner)
    alias_layout={"allocation_payloads":[owner,owner],
                  "views":[(0,0,128,False),(0,16,32,False),(1,0,128,True)]}
    yield make_case("retire/overlapping-readonly-invalid-terminal","readonly-alias",RETIRE,
                    alias_roots,layout=alias_layout)


def ordinary_cases():
    yield from preflight_cases()
    yield from publisher_cases()
    yield from retire_cases()


def contract_cases():
    request,late,empty=baseline()
    post,_=conditional_provider_fixture(request,late,empty)
    owner=published_expected(post[0],post[1])
    terminal=word_bytes((1,23,60,0))
    yield {"name":"contract/expected-current-full-overlap","phase":"caller-contract-alias",
           "export":RETIRE,"allocation_payloads":[owner,terminal],
           "views":[(0,0,128,False),(1,0,32,False),(0,0,128,True)],
           "expected_contract_refusal":True}
    overlap=owner+owner[:16]
    yield {"name":"contract/expected-current-partial-overlap","phase":"caller-contract-alias",
           "export":RETIRE,"allocation_payloads":[overlap,terminal],
           "views":[(0,0,128,False),(1,0,32,False),(0,16,128,True)],
           "expected_contract_refusal":True}
    yield {"name":"contract/terminal-current-overlap","phase":"caller-contract-alias",
           "export":RETIRE,"allocation_payloads":[owner,owner],
           "views":[(0,0,128,False),(1,16,32,False),(1,0,128,True)],
           "expected_contract_refusal":True}


def read_bound(path,pin):
    require(path.is_file() and not path.is_symlink(),"missing regular frozen input: "+str(path))
    raw=path.read_bytes()
    require(identity(raw)==pin,"frozen input identity differs: "+str(path))
    return raw


def bind_sources(root,model_path,review_path):
    root=root.resolve()
    pinned={name:dict(row) for name,row in SOURCE_PINS.items()}
    inputs={name:read_bound(root/name,pin) for name,pin in sorted(pinned.items())}
    core=read_bound(model_path,MODEL_PIN)
    review=read_bound(review_path,REVIEW_PIN)
    r=json.loads(review)
    # The exact review bytes are pinned. The review is a source-only approval,
    # never a provider-execution or runtime qualification credential.
    require("STATIC_SOURCE_REVIEW_PASS" in review.decode("ascii"),"review verdict missing")
    source=inputs["src/disk_init_task_owner.hepta"]
    abi=json.loads(inputs["compatibility/disk-init-task-owner-abi.json"])
    require(abi["source_sha256"]==identity(source)["sha256"],"ABI/source identity")
    require(source.splitlines()[0]==b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf",
            "model supports only the frozen link-views metadata profile")
    require(not any(line.startswith(b"import ") for line in source.splitlines()),"metadata import forbidden")
    coordinator=inputs["src/disk_init_task_owner_start.hepta"]
    require(coordinator.splitlines()[0]==b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
            and coordinator.count(b"\nimport ")==3,"coordinator source closure changed")
    for entry,(name,roots,params) in zip(abi["exports"],(
        (PREFLIGHT,[80,1280,128],["readbuf","readbuf","readbuf"]),
        (PUBLISH,[80,1280,128],["readbuf","readbuf","mutbuf"]),
        (RETIRE,[128,32,128],["readbuf","readbuf","mutbuf"]))):
        require(entry["name"]==name and entry["root_bytes"]==roots
                and entry["parameters"]==params and entry["result"]=="u32","metadata ABI shape")
    return inputs,core,review


def load_model(raw,path):
    require(identity(raw)==MODEL_PIN,"model bytes must be verified before loading")
    name="heptakernel_init_owner_frozen_source_model"
    require(name not in sys.modules,"unexpected prior model module")
    module=types.ModuleType(name)
    module.__file__=str(path)
    module.__package__=""
    sys.modules[name]=module
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module


def guards(number):
    return (bytes((number*29+i*17+13)&255 for i in range(GUARD)),
            bytes((number*37+i*11+201)&255 for i in range(GUARD)))


def allocations(payloads):
    result=[]
    for number,payload in enumerate(payloads):
        prefix,suffix=guards(number)
        result.append(bytearray(prefix+bytes(payload)+suffix))
    return result


def materialize(case):
    layout=case.get("layout")
    if layout is None:
        payloads=case["roots"]
        specs=[(i,0,len(raw),case["export"]!=PREFLIGHT and i==2)
               for i,raw in enumerate(payloads)]
    else:
        payloads=layout["allocation_payloads"]
        specs=layout["views"]
    stores=allocations(payloads)
    desc=[(a,GUARD+offset,length,mutable) for a,offset,length,mutable in specs]
    require(tuple(bytes(stores[a][start:start+length]) for a,start,length,_ in desc)==case["roots"],
            "materialized source roots differ from oracle fixtures")
    return stores,desc


def allocation_rows(stores):
    rows=[]
    for number,storage in enumerate(stores):
        raw=bytes(storage)
        prefix,suffix=guards(number)
        require(raw[:GUARD]==prefix and raw[-GUARD:]==suffix,"preexisting allocation guard mismatch")
        rows.append({"allocation":number,"bytes":len(raw),"hex":raw.hex(),"identity":identity(raw),
                     "guard_side_bytes":GUARD,"prefix_hex":raw[:GUARD].hex(),"suffix_hex":raw[-GUARD:].hex()})
    return rows


def serializable_case(case):
    row={k:v for k,v in case.items() if k not in {"roots","expected_output","layout"}}
    row["roots_hex"]=[raw.hex() for raw in case["roots"]]
    row["expected_output_hex"]=None if case["expected_output"] is None else case["expected_output"].hex()
    if "layout" in case:
        row["layout"]={"allocation_payloads_hex":[x.hex() for x in case["layout"]["allocation_payloads"]],
                       "views":case["layout"]["views"]}
    return row


def write_checked(path,raw):
    require(not path.exists(),"artifact already exists: "+str(path))
    path.parent.mkdir(parents=True,exist_ok=True)
    try:
        path.write_bytes(raw)
        require(path.read_bytes()==raw,"artifact write readback differs")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


class Campaign:
    def __init__(self,core,program,output):
        self.core,self.program,self.output=core,program,output
        self.attempt_file=(output/"attempts.jsonl").open("xb")
        self.case_file=(output/"cases.jsonl").open("xb")
        self.attempt_hash,self.case_hash=hashlib.sha256(),hashlib.sha256()
        self.attempt_bytes,self.case_bytes=0,0
        self.attempts,self.returns,self.contract_refusals=0,0,0
        self.status_counts,self.phase_counts,self.export_counts=Counter(),Counter(),Counter()
        self.names=set()
        self.largest_steps,self.largest_depth=0,0
        self.full_allocation_bytes,self.full_root_bytes,self.readonly_bytes,self.guard_bytes=0,0,0,0
        self.success_stores,self.refusal_returns=0,0
        self.conditional_publisher_cases=0
        self.sequence_rows=[]

    def append(self,which,row):
        raw=json_bytes(row)
        stream=self.attempt_file if which=="attempt" else self.case_file
        digest=self.attempt_hash if which=="attempt" else self.case_hash
        stream.write(raw)
        stream.flush()
        digest.update(raw)
        if which=="attempt":
            self.attempt_bytes+=len(raw)
        else:
            self.case_bytes+=len(raw)

    def check(self,case,external=None,contract=False,sequence=None):
        require(case["name"] not in self.names,"duplicate case name")
        self.names.add(case["name"])
        if external is not None:
            stores,desc=external
        elif contract:
            stores=allocations(case["allocation_payloads"])
            desc=[(a,GUARD+offset,length,mutable) for a,offset,length,mutable in case["views"]]
        else:
            stores,desc=materialize(case)
        require(len({id(storage) for storage in stores})==len(stores),"duplicate storage list entries")
        before=[bytes(storage) for storage in stores]
        roots=tuple(before[a][start:start+length] for a,start,length,_ in desc)
        require(all(start>=GUARD and length<=len(before[a])-GUARD-start
                    for a,start,length,_ in desc),"view must stay inside guarded payload")
        if not contract:
            require(roots==case["roots"],"actual roots differ from case")
            wanted,output=model_expected(case["export"],roots,case.get("assumption"))
            require(wanted==case["expected_status"] and output==case["expected_output"],
                    "case oracle changed")
        else:
            wanted,output=None,None
        expected_alloc=[bytearray(raw) for raw in before]
        if output is not None:
            a,start,length,_=desc[2]
            require(len(output)==length,"expected output extent")
            expected_alloc[a][start:start+length]=output
        before_rows=allocation_rows(stores)
        views=[self.core.View(stores[a],start,length,mutable,"root"+str(i))
               for i,(a,start,length,mutable) in enumerate(desc)]
        machine=self.core.Machine(self.program)
        attempt={"index":self.attempts,"case":case["name"],"phase":case["phase"],
                 "export":case["export"],"expected_contract_refusal":contract,
                 "expected_status":wanted,"before_identities":[identity(raw) for raw in before]}
        self.append("attempt",attempt)
        self.attempts+=1
        actual=None
        observed_contract=False
        try:
            try:
                actual=machine.call_export(case["export"],views)
            except self.core.ContractRefusal as error:
                require(contract,"unexpected caller-contract refusal: "+str(error))
                observed_contract=True
                require(not machine.function_entries and machine.steps==0,
                        "alias refusal must precede source entry")
            else:
                require(not contract,"forbidden mutable alias entered component")
                require(type(actual) is int and actual==wanted,"component status differs: "+case["name"])
            after=[bytes(storage) for storage in stores]
            require(after==[bytes(raw) for raw in expected_alloc],
                    "complete allocation bytes differ: "+case["name"])
            for i,(a,start,length,mutable) in enumerate(desc):
                if not mutable:
                    require(after[a][start:start+length]==roots[i],"readonly input changed")
            after_rows=allocation_rows(stores)
            must_preserve=contract or case["export"]==PREFLIGHT or actual!=0
            if must_preserve:
                require(not machine.write_counts and after==before,"refusal/readonly case performed a store")
            else:
                a,start,length,mutable=desc[2]
                region=(0,128) if case["export"]==PUBLISH else (16,24)
                expected_positions=set(range(start+region[0],start+region[1]))
                require(dict(machine.write_counts)=={"root2":region[1]-region[0]}
                        and machine.write_positions=={"root2":expected_positions},
                        "success write count/positions differ")
            if not contract and actual==1:
                require(not machine.read_counts and not machine.write_counts,"shape refusal touched payload")
            receipt=machine.receipt()
            row={"index":attempt["index"],"case":case["name"],"phase":case["phase"],
                 "export":case["export"],"expected_status":wanted,"observed_status":actual,
                 "contract_refused_before_source_entry":observed_contract,
                 "views":[{"root":i,"allocation":a,"start":start,"length":length,
                           "mutable":mutable,"label":"root"+str(i)} for i,(a,start,length,mutable) in enumerate(desc)],
                 "allocations_before":before_rows,"allocations_after":after_rows,
                 "roots_before_hex":[raw.hex() for raw in roots],
                 "expected_mutable_output_hex":None if output is None else output.hex(),
                 "conditional_publisher_assumption":case.get("assumption"),
                 "complete_allocation_bytes_compared":sum(map(len,before)),
                 "complete_root_bytes_compared":sum(map(len,roots)),
                 "readonly_bytes_compared":sum(length for _,_,length,mut in desc if not mut),
                 "guard_bytes_compared":len(stores)*GUARD*2,
                 "complete_bytes_and_guards_verified":True,"source_model":receipt,
                 "sequence":sequence}
            self.append("case",row)
            self.phase_counts[case["phase"]]+=1
            self.export_counts[case["export"]]+=1
            if contract:
                self.contract_refusals+=1
            else:
                self.returns+=1
                self.status_counts[str(actual)]+=1
                self.refusal_returns+=int(actual!=0)
            self.largest_steps=max(self.largest_steps,machine.steps)
            self.largest_depth=max(self.largest_depth,machine.depth_peak)
            self.full_allocation_bytes+=sum(map(len,before))
            self.full_root_bytes+=sum(map(len,roots))
            self.readonly_bytes+=row["readonly_bytes_compared"]
            self.guard_bytes+=row["guard_bytes_compared"]
            self.success_stores+=sum(machine.write_counts.values())
            self.conditional_publisher_cases+=int(case["export"]==PUBLISH)
            if sequence is not None:
                self.sequence_rows.append({"sequence":sequence,"case":case["name"],
                    "case_index":attempt["index"],"status":actual,
                    "owner_before_hex":roots[2].hex(),
                    "owner_after_hex":after[desc[2][0]][desc[2][1]:desc[2][1]+desc[2][2]].hex(),
                    "same_owner_allocation_retained":True})
            if self.attempts%100==0:
                (self.output/"progress.json").write_bytes(json_bytes(self.summary()))
            return row
        except BaseException as error:
            failure={"case":attempt,"reason":type(error).__name__+": "+str(error),
                     "allocations_before":before_rows,
                     "allocations_after_hex":[bytes(storage).hex() for storage in stores],
                     "views":desc,"observed_status":actual,"source_model":machine.receipt()}
            (self.output/"failure-case.json").write_bytes(json_bytes(failure))
            raise

    def summary(self):
        return {"component_export_source_model_attempts":self.attempts,
                "component_export_source_model_returns":self.returns,
                "caller_contract_refusals_before_source_entry":self.contract_refusals,
                "ordinary_refusal_returns":self.refusal_returns,
                "status_counts":dict(sorted(self.status_counts.items())),
                "phase_counts":dict(sorted(self.phase_counts.items())),
                "export_counts":dict(sorted(self.export_counts.items())),
                "conditional_publisher_cases":self.conditional_publisher_cases,
                "largest_case_steps":self.largest_steps,"largest_case_depth":self.largest_depth,
                "full_allocation_bytes_compared":self.full_allocation_bytes,
                "full_root_bytes_compared":self.full_root_bytes,
                "readonly_bytes_compared":self.readonly_bytes,"guard_bytes_compared":self.guard_bytes,
                "successful_byte_stores":self.success_stores}

    def close_and_verify(self):
        self.attempt_file.close()
        self.case_file.close()
        for path,amount,digest in (
            (self.output/"attempts.jsonl",self.attempt_bytes,self.attempt_hash.hexdigest()),
            (self.output/"cases.jsonl",self.case_bytes,self.case_hash.hexdigest())):
            raw=path.read_bytes()
            require(len(raw)==amount and hashlib.sha256(raw).hexdigest()==digest,
                    "stream complete byte readback differs")
        require(self.attempts==self.returns+self.contract_refusals,"unaccounted source-model attempt")


def persistent_sequences(campaign):
    for tag,state,cleanup,number in (("cleanup-success16",1,0,60),("cleanup-failure18",2,U64_MAX,231)):
        request,late,empty=baseline()
        post,assumption=conditional_provider_fixture(request,late,empty)
        stores=allocations(post)
        owner_storage=stores[2]
        original_owner_storage=owner_storage
        desc=[(i,GUARD,len(raw),i==2) for i,raw in enumerate(post)]
        first=make_case("sequence/"+tag+"/conditional-publish","persistent-sequence",PUBLISH,post,assumption)
        campaign.check(first,external=(stores,desc),sequence=tag)
        expected_live=published_expected(post[0],post[1])
        require(bytes(owner_storage[GUARD:-GUARD])==expected_live,"persistent initial owner")
        terminal=word_bytes((state,255,number,cleanup))
        steps=[
            ("malformed-terminal",expected_live,word_bytes((0,255,number,cleanup)),10),
            ("stale-expected",replace_word(expected_live,14,USER_CODE+128),terminal,9),
            ("zero-expected",bytes(128),terminal,8),
            ("shape-expected",expected_live[:-1],terminal,1),
            ("retire",expected_live,terminal,0),
            ("repeat-old-snapshot",expected_live,terminal,9),
            ("retired-snapshot",replace_word(expected_live,2,2),terminal,8)]
        for name,expected,terminal_input,wanted in steps:
            require(owner_storage is original_owner_storage,"persistent owner allocation replaced")
            current=bytes(owner_storage[GUARD:-GUARD])
            roots=(expected,terminal_input,current)
            case=make_case("sequence/"+tag+"/"+name,"persistent-sequence",RETIRE,roots)
            require(case["expected_status"]==wanted,"persistent oracle stage")
            fresh=allocations(roots)
            fresh[2]=owner_storage
            shape=[(i,GUARD,len(raw),i==2) for i,raw in enumerate(roots)]
            campaign.check(case,external=(fresh,shape),sequence=tag)
        require(bytes(owner_storage[GUARD:-GUARD])==replace_word(expected_live,2,2),
                "persistent retirement changed unexpected fields")
        roots=(request,late,bytes(owner_storage[GUARD:-GUARD]))
        retry=make_case("sequence/"+tag+"/preflight-after-retirement","persistent-sequence",PREFLIGHT,roots)
        require(retry["expected_status"]==5,"retired owner cannot be zero-target initialization")
        fresh=allocations(roots)
        fresh[2]=owner_storage
        desc=[(i,GUARD,len(raw),False) for i,raw in enumerate(roots)]
        campaign.check(retry,external=(fresh,desc),sequence=tag)


def verify_trace(path):
    """Re-read the full saved transcript with integer/byte oracles; no HIA calls."""
    statuses,phases,exports=Counter(),Counter(),Counter()
    count,returns,refusals,byte_count,guard_count=0,0,0,0,0
    seen=set()
    with path.open("rb") as stream:
        for raw in stream:
            row=json.loads(raw)
            require(row["index"]==count and row["case"] not in seen,"trace order/duplicate")
            seen.add(row["case"])
            before=[bytes.fromhex(a["hex"]) for a in row["allocations_before"]]
            after=[bytes.fromhex(a["hex"]) for a in row["allocations_after"]]
            require(len(before)==len(after),"trace allocation count")
            for number,(first,last) in enumerate(zip(before,after)):
                prefix,suffix=guards(number)
                require(len(first)==len(last) and first[:GUARD]==last[:GUARD]==prefix
                        and first[-GUARD:]==last[-GUARD:]==suffix,"trace guards")
                for observed,raw_bytes in ((row["allocations_before"][number],first),
                                           (row["allocations_after"][number],last)):
                    require(observed["identity"]==identity(raw_bytes) and observed["bytes"]==len(raw_bytes),
                            "trace complete allocation identity")
            views=row["views"]
            require(len(views)==3,"trace three-view shape")
            require([v["mutable"] for v in views]==([False,False,False] if row["export"]==PREFLIGHT else [False,False,True]),"trace public view permissions")
            roots=[]
            for i,view in enumerate(views):
                a,start,length=view["allocation"],view["start"],view["length"]
                require(view["root"]==i and view["label"]=="root"+str(i)
                        and type(view["mutable"]) is bool and 0<=a<len(before)
                        and GUARD<=start and 0<=length<=len(before[a])-GUARD-start,"trace view bounds")
                roots.append(before[a][start:start+length])
            require([value.hex() for value in roots]==row["roots_before_hex"],"trace roots")
            aliases=any(a["allocation"]==b["allocation"]
                        and a["start"]<b["start"]+b["length"] and b["start"]<a["start"]+a["length"]
                        and (a["mutable"] or b["mutable"])
                        for i,a in enumerate(views) for b in views[i+1:])
            receipt=row["source_model"]
            if row["contract_refused_before_source_entry"]:
                require(aliases and before==after and row["observed_status"] is None
                        and row["expected_status"] is None and receipt["steps"]==0
                        and not receipt["function_entries"] and not receipt["buffer_byte_reads"]
                        and not receipt["buffer_byte_writes"],"trace caller-contract refusal")
                refusals+=1
            else:
                require(not aliases,"trace ordinary case violates mutable contract")
                wanted,output=model_expected(row["export"],tuple(roots),row["conditional_publisher_assumption"])
                require(row["expected_status"]==row["observed_status"]==wanted,"trace oracle status")
                require(row["expected_mutable_output_hex"]==(None if output is None else output.hex()),
                        "trace independent expected output")
                expected=[bytearray(value) for value in before]
                if output is not None:
                    v=views[2]
                    require(len(output)==v["length"],"trace output extent")
                    expected[v["allocation"]][v["start"]:v["start"]+v["length"]]=output
                require(after==[bytes(value) for value in expected],"trace complete output replay")
                if wanted!=0 or row["export"]==PREFLIGHT:
                    require(not receipt["buffer_byte_writes"] and before==after,"trace refusal writes")
                else:
                    start=views[2]["start"]
                    lo,hi=(0,128) if row["export"]==PUBLISH else (16,24)
                    require(receipt["buffer_byte_writes"]=={"root2":hi-lo}
                            and receipt["written_positions"]=={"root2":list(range(start+lo,start+hi))},
                            "trace exact success stores")
                if wanted==1:
                    require(not receipt["buffer_byte_reads"],"trace shape refusal reads")
                returns+=1
                statuses[str(wanted)]+=1
            require(row["complete_allocation_bytes_compared"]==sum(map(len,before))
                    and row["complete_root_bytes_compared"]==sum(map(len,roots))
                    and row["guard_bytes_compared"]==len(before)*2*GUARD,
                    "trace byte count")
            for v,root in zip(views,roots):
                if not v["mutable"]:
                    require(after[v["allocation"]][v["start"]:v["start"]+v["length"]]==root,
                            "trace readonly root changed")
            phases[row["phase"]]+=1
            exports[row["export"]]+=1
            count+=1
            byte_count+=sum(map(len,before))
            guard_count+=len(before)*2*GUARD
    return {"rows":count,"component_returns":returns,"contract_refusals":refusals,
            "status_counts":dict(sorted(statuses.items())),"phase_counts":dict(sorted(phases.items())),
            "export_counts":dict(sorted(exports.items())),"allocation_bytes_replayed":byte_count,
            "guard_bytes_replayed":guard_count,"full_before_after_hex_replayed":True,
            "component_or_provider_calls_during_trace_replay":0}


def inventory_tree(root):
    return {str(path.relative_to(root)):identity(path.read_bytes())
            for path in sorted(root.rglob("*")) if path.is_file() and path.name!="report.json"}


def reread_inputs(root,inputs,model_path,core_raw,review_path,review_raw,own_path,own_raw):
    for name,raw in inputs.items():
        require((root/name).read_bytes()==raw,"source changed during campaign: "+name)
    require(model_path.read_bytes()==core_raw,"frozen model changed")
    require(review_path.read_bytes()==review_raw,"review changed")
    require(own_path.read_bytes()==own_raw,"driver changed")


def prepare_fixtures(output):
    counts,phases=Counter(),Counter()
    total=0
    digest=hashlib.sha256()
    path=output/"fixtures.jsonl"
    with path.open("xb") as stream:
        for case in ordinary_cases():
            raw=json_bytes(serializable_case(case))
            stream.write(raw)
            digest.update(raw)
            counts[str(case["expected_status"])]+=1
            phases[case["phase"]]+=1
            total+=1
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==digest.hexdigest(),"fixture complete write readback")
    contracts=[{**{k:v for k,v in case.items() if k!="allocation_payloads"},
                "allocation_payloads_hex":[value.hex() for value in case["allocation_payloads"]]}
               for case in contract_cases()]
    write_checked(output/"contract-fixtures.json",json_bytes(contracts))
    return {"ordinary_prepared_cases":total,"expected_status_counts":dict(sorted(counts.items())),
            "phase_counts":dict(sorted(phases.items())),"caller_contract_cases":len(contracts),
            "planned_persistent_sequences":2,"planned_persistent_sequence_calls":18,
            "fixture_file":identity(raw),"source_model_calls":0,"model_module_loaded":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",type=Path,required=True)
    parser.add_argument("--model",type=Path,required=True)
    parser.add_argument("--source-review",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--prepare-only",action="store_true")
    args=parser.parse_args()
    require(sys.flags.isolated==1,"run driver with Python -I")
    root=args.source_root.resolve()
    model_path=args.model.resolve()
    review_path=args.source_review.resolve()
    output=args.output.resolve()
    own_path=Path(__file__).resolve()
    own_raw=own_path.read_bytes()
    require(not output.exists(),"output directory must be fresh")
    output.mkdir(parents=True)
    campaign=None
    model_loaded=False
    base={"schema":"heptakernel.disk-init-task-owner-source-model.v1",
          "source_basis_commit":"a5565fa78522b6c6a9664196ef91a9d376ded00f",
          "source_root":str(root),"output_root":str(output),
          "driver":{"path":str(own_path),**identity(own_raw)},
          "execution_scope":{"native_subject_entries":0,"native_compilers":0,"linkers":0,
                             "emitted_native_libraries_loaded":0,"prelink_entries":0,
                             "guest_runs":0,"privileged_operations":0,
                             "coordinator_source_model_calls":0,"original_context_provider_calls":0,
                             "provider_doubles_used":False,"runtime_activation":False},
          "limits":[
              "Only the closed metadata exports run in the fixed Python source model; there is no native behavior claim.",
              "Conditional publisher inputs are explicit synthetic provider-success postconditions. The actual provider call remains unexecuted.",
              "Address values, fixed PID1 and valid metadata do not establish actual allocation/task/MM authority.",
              "Readonly stability, exclusive mutation and valid view extents are model/caller assumptions; no concurrency or atomic publication is qualified.",
              "Retirement changes metadata only. Cleanup-success16/failure18 are terminal-record classifications, not executed bridge returns.",
              "Current-task resolution, real boot/exit/exec wiring, physical effects and architectural returns remain unqualified."]}
    try:
        inputs,core_raw,review_raw=bind_sources(root,model_path,review_path)
        base.update(source_inputs={name:identity(raw) for name,raw in inputs.items()},
                    source_input_count=len(inputs),
                    model={"path":str(model_path),**identity(core_raw)},
                    source_review={"path":str(review_path),**identity(review_raw)})
        if args.prepare_only:
            details=prepare_fixtures(output)
            report={**base,"status":"FIXTURES_PREPARED_ONLY","preparation":details,
                    "component_export_source_model_attempts":0,
                    "component_export_source_model_returns":0}
        else:
            core=load_model(core_raw,model_path)
            model_loaded=True
            program=core.parse_program(inputs["src/disk_init_task_owner.hepta"])
            require(program.exports==EXPORTS and program.structure["imports"]==0
                    and program.structure["functions"]==13 and program.structure["blocks"]==57
                    and program.structure["statements"]==567 and program.structure["internal_call_sites"]==81,
                    "closed metadata model structure")
            campaign=Campaign(core,program,output)
            for case in ordinary_cases():
                campaign.check(case)
            for case in contract_cases():
                campaign.check(case,contract=True)
            persistent_sequences(campaign)
            campaign.close_and_verify()
            summary=campaign.summary()
            require(set(summary["status_counts"])=={str(i) for i in range(11)},"all component statuses must be covered")
            require(summary["caller_contract_refusals_before_source_entry"]==3
                    and len(campaign.sequence_rows)==18,"alias and persistent sequence inventory")
            replay=verify_trace(output/"cases.jsonl")
            require(replay["rows"]==summary["component_export_source_model_attempts"]
                    and replay["component_returns"]==summary["component_export_source_model_returns"]
                    and replay["status_counts"]==summary["status_counts"]
                    and replay["phase_counts"]==summary["phase_counts"]
                    and replay["export_counts"]==summary["export_counts"]
                    and replay["allocation_bytes_replayed"]==summary["full_allocation_bytes_compared"]
                    and replay["guard_bytes_replayed"]==summary["guard_bytes_compared"],
                    "independent saved transcript replay mismatch")
            write_checked(output/"persistent-sequences.json",json_bytes(campaign.sequence_rows))
            (output/"progress.json").write_bytes(json_bytes(summary))
            report={**base,**summary,"status":"SOURCE_MODEL_CHECKS_PASS",
                    "source_structure":program.structure,
                    "model_loaded_from_same_verified_bytes":True,"cached_model_code_used":False,
                    "complete_raw_case_transcript":True,"raw_transcript":identity((output/"cases.jsonl").read_bytes()),
                    "native_attempt_ledger_present":False,
                    "source_model_attempt_ledger":identity((output/"attempts.jsonl").read_bytes()),
                    "persistent_sequences":2,"persistent_sequence_calls":18,
                    "persistent_sequence_receipt":identity((output/"persistent-sequences.json").read_bytes()),
                    "full_transcript_replay":replay}
        reread_inputs(root,inputs,model_path,core_raw,review_path,review_raw,own_path,own_raw)
        artifacts=inventory_tree(output)
        require(inventory_tree(output)==artifacts,"final artifact inventory changed")
        report.update(all_source_model_driver_review_bytes_reread=True,
                      complete_artifact_readback=True,artifact_inventory=artifacts,
                      host_python={"version":sys.version,"executable":sys.executable},
                      full_linux_acceptance="HOLD")
        raw=json_bytes(report)
        write_checked(output/"report.json",raw)
        require((output/"report.json").read_bytes()==raw and inventory_tree(output)==artifacts,
                "final report/artifact byte readback")
        print(json.dumps({key:report[key] for key in (
            "status","component_export_source_model_attempts","component_export_source_model_returns",
            "caller_contract_refusals_before_source_entry","status_counts","largest_case_steps",
            "largest_case_depth","execution_scope") if key in report},sort_keys=True))
        return 0
    except BaseException as error:
        # Remove any not-fully-verified PASS before secondary I/O can fail again.
        path=output/"report.json"
        path.unlink(missing_ok=True)
        secondary_errors=[]
        if campaign is not None:
            for stream in (campaign.attempt_file,campaign.case_file):
                if not stream.closed:
                    for operation in (stream.flush,stream.close):
                        try:
                            operation()
                        except BaseException as stream_error:
                            secondary_errors.append(type(stream_error).__name__+": "+str(stream_error))
        try:
            artifacts_after_failure=inventory_tree(output)
        except BaseException as inventory_error:
            artifacts_after_failure={}
            secondary_errors.append(type(inventory_error).__name__+": "+str(inventory_error))
        failed={**base,"status":"FAILED","error":type(error).__name__+": "+str(error),
                "model_module_loaded":model_loaded,
                "observed_partial_counts":campaign.summary() if campaign is not None else {},
                "artifact_inventory":artifacts_after_failure,
                "secondary_io_errors":secondary_errors}
        try:
            raw=json_bytes(failed)
            write_checked(path,raw)
        except BaseException:
            path.unlink(missing_ok=True)
        print(json.dumps({"status":"FAILED","error":failed["error"]},sort_keys=True))
        return 1


if __name__=="__main__":
    raise SystemExit(main())
