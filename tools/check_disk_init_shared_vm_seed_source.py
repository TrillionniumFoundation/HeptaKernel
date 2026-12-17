#!/usr/bin/env python3
"""Bounded source-model qualification for the inactive shared VM pre-init seed.

The only interpreted program is the frozen seed HIA. Ordinary bytearrays and
an independent integer/ELF oracle are used. No initializer/provider is called,
substituted or credited. --prepare-only creates fixtures without loading the
source interpreter or calling any HIA entry.
"""
from __future__ import annotations
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import time
import types

SOURCE = "src/disk_init_shared_vm_seed.hepta"
CORE = "tools/check_mm_policy_source_model.py"
EXPORT = "native_disk_init_shared_vm_seed"
MAX = (1 << 64) - 1
KERNEL_LOW, KERNEL_HIGH = 1048576, 6156288
OWNERS_BYTES, GUARD = 65600, 32
HEAP_MIN, HEAP_END = 0x40008000, 0x40048000
SOURCE_PINS = json.loads(r'''{
  "arch/x86_64/disk_init_boot.S": {
    "bytes": 22101,
    "git_blob": "1d47d0f3d0ad61a241a55cf111b840a7236d21a5",
    "sha256": "6f7a99506b8b09f75a577c0a24078073077e515ff686ba341ab2f99e5a71ea0f"
  },
  "compatibility/disk-init-shared-vm-coordinator-contract.json": {
    "bytes": 10785,
    "git_blob": "80652761c06583c9b2c590777d1b789b06f7a1c4",
    "sha256": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c"
  },
  "compatibility/disk-init-shared-vm-seed-abi.json": {
    "bytes": 16619,
    "git_blob": "5c0196869bb4c6440c5cbe38f9187684728dcc77",
    "sha256": "fdb5da3774fc625f608ead6fe77c4876e6da89b6f498ffef7a43f59009526e4e"
  },
  "compatibility/disk-init-shared-vm-seed-static-proof.json": {
    "bytes": 14974,
    "git_blob": "e184c5422f2469f1588e5b727daa3b301e625b7f",
    "sha256": "0de7669a8129968aa8371b1ef32498579ef5b28f94c88623306a68a25922c63a"
  },
  "compatibility/disk-init-shared-vm-v2.json": {
    "bytes": 3484,
    "git_blob": "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a",
    "sha256": "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  },
  "docs/disk-init-shared-vm-seed.md": {
    "bytes": 7639,
    "git_blob": "dfb83ca0e85e27fc184bb3581b7c5e51e447aaef",
    "sha256": "3bdcd877f1fd4b12265511425eeb612918e0b8bd4aa148930227e8f2174edc2b"
  },
  "src/disk_init_anon_coordinator.hepta": {
    "bytes": 112335,
    "git_blob": "76a1f7b18442f0e85dc0532e9eaa0b3b91f0084d",
    "sha256": "d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504"
  },
  "src/disk_init_elf_accounting.hepta": {
    "bytes": 32146,
    "git_blob": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752",
    "sha256": "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543"
  },
  "src/disk_init_exec_start.hepta": {
    "bytes": 7916,
    "git_blob": "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6",
    "sha256": "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957"
  },
  "src/disk_init_pages_start.hepta": {
    "bytes": 7841,
    "git_blob": "1d6e03448a029216574193e904b46768afa24413",
    "sha256": "f3321b2672f7a9138caed72f316acca07eb1ed7a7065df2548f8731991cbd505"
  },
  "src/disk_init_shared_vm_coordinator.hepta": {
    "bytes": 194048,
    "git_blob": "6b55d9d7baa7cb4a9b60c09351446335a36e4700",
    "sha256": "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba"
  },
  "src/disk_init_shared_vm_seed.hepta": {
    "bytes": 54706,
    "git_blob": "55575752a972bad512dfb0aec52dc80260ca6d60",
    "sha256": "386827d27d1348e06662ff5b9ba66661fe0471d503868f9e34a78b8aaee56e8b"
  },
  "tools/author_disk_init_shared_vm_seed.py": {
    "bytes": 39907,
    "git_blob": "67b004dd1b1f779663ead988133b0fc53b050927",
    "sha256": "1bf8ad47979cefd660c059b863f7e5c58b081707bcb78b0b5f78a89521854989"
  },
  "tools/build_disk_init_runtime.py": {
    "bytes": 132238,
    "git_blob": "24d28b92b8632e2453de290613e2b689262e2bad",
    "sha256": "e9e556c9c5028faa12814b818227d9de5391484802adf27ca9c97d59e4cb9032"
  },
  "tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
  }
}''')
SOURCE_REVIEW_PIN = {"bytes":5932,"git_blob":"c90e3a2cad7c755b21633da6f9e91b5b2bc42b1d","sha256":"eaa182c71618132587fd0c68433f73c519cc8c2981aafe3d984ff057c4cafa70"}
WRITE_OFFSETS = (184,192,200,208,216,240,224,232,1168,1176,1184,1192,1200,8,0)
WRITTEN = frozenset(i for at in WRITE_OFFSETS for i in range(at,at+8))
ZERO_INTERVALS = ((256,4096),(8192,40960))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")


def read_pin(path, pin):
    require(path.is_file() and not path.is_symlink(), "not a regular input: "+str(path))
    raw=path.read_bytes()
    require(identity(raw)==pin, "frozen input differs: "+str(path))
    return raw


def write_checked(path, raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(raw)
    require(path.read_bytes()==raw, "written bytes differ: "+str(path))


def inventory(output):
    result={}
    for path in sorted(output.rglob("*")):
        require(not path.is_symlink(), "symlink in output")
        if path.is_file() and path.relative_to(output).as_posix()!="report.json":
            result[path.relative_to(output).as_posix()]=identity(path.read_bytes())
    return result


def load_core(raw, path):
    require(identity(raw)==SOURCE_PINS[CORE], "unverified interpreter")
    name="_heptakernel_seed_frozen_source_model_17640"
    require(name not in sys.modules, "interpreter module name already used")
    module=types.ModuleType(name)
    module.__file__=str(path)
    module.__package__=""
    sys.modules[name]=module
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module


def u(raw, at, width=8):
    require(0 <= at and at+width <= len(raw), "oracle read outside complete input")
    return int.from_bytes(raw[at:at+width],"little")


def set_uint(raw, at, value, width=8):
    require(type(value) is int and 0<=value<(1<<(8*width)), "fixture integer width")
    result=bytearray(raw)
    require(0<=at and at+width<=len(result), "fixture store bounds")
    result[at:at+width]=value.to_bytes(width,"little")
    return bytes(result)


def overlap(a, an, b, bn):
    return a < b+bn and b < a+an


def config_valid(raw):
    """Independent bounded integer relation; numeric addresses are not authority."""
    if len(raw)!=OWNERS_BYTES:
        return False
    w=struct.unpack_from("<32Q",raw)
    ks,ke,paging,context,pool,claim=w[2],w[3],w[4],w[8],w[16],w[18]
    fixed={0:int.from_bytes(b"HKVMC001","little"),1:1,2:KERNEL_LOW,
           9:40960,12:0x40200000,13:64,14:0xc01000,15:0x4000000,
           17:12288,19:12288,20:4096,21:544,22:4096}
    if any(w[index]!=value for index,value in fixed.items()) or any(w[23:32]):
        return False
    if not (ks<ke<=KERNEL_HIGH and ke%4096==0):
        return False
    spans=((paging,24576,4096),(context,40960,4096),
           (pool,12288,8),(claim,12288,8))
    if any(not (KERNEL_LOW<=base<=KERNEL_HIGH-size and base%align==0
                and base+size<=ke) for base,size,align in spans):
        return False
    if (w[5],w[6],w[7],w[10],w[11]) != (
            paging+4096,paging+8192,paging+16384,context+32768,context+36864):
        return False
    if any(overlap(a,an,b,bn) for i,(a,an,_) in enumerate(spans)
           for b,bn,_ in spans[i+1:]):
        return False
    return (pool==context+40960 and claim==context+53312
            and context+65600<=ke
            and not overlap(paging,24576,context,65600))


def elf_admission(raw):
    """ELF values decoded with struct/integers, not the HIA evaluator or helpers."""
    n=len(raw)
    if n<64:return 1
    if raw[:4]!=b"\x7fELF":return 2
    if raw[4:7]!=b"\x02\x01\x01" or raw[7] not in (0,3) or any(raw[8:16]):return 3
    kind,machine,version=struct.unpack_from("<HHI",raw,16)
    if kind not in (2,3) or machine!=62 or version!=1:return 4
    eh,phent,count=struct.unpack_from("<HHH",raw,52)
    if eh!=64 or phent!=56 or not 1<=count<=128:return 5
    entry=u(raw,24)
    if not 4096<=entry<(1<<47):return 7
    phoff=u(raw,32)
    if phoff<64 or phoff>n or phoff%8 or count*56>n-phoff:return 6
    loads=[]
    entry_found=False
    for index in range(count):
        fields=struct.unpack_from("<IIQQQQQQ",raw,phoff+56*index)
        typ,flags,offset,va,unused_pa,filesz,memsz,align=fields
        if typ!=1:
            if typ==3:return 12
            continue
        if flags&~7 or flags&2 and flags&1:return 9
        if not (memsz>0 and filesz<=memsz and 4096<=va<(1<<47)
                and memsz<=(1<<47)-va and offset<=n and filesz<=n-offset):return 10
        if offset%4096!=va%4096:return 10
        if align>1 and (align&(align-1) or va%align!=offset%align):return 10
        loads.append((va,memsz))
        entry_found=entry_found or bool(flags&1 and va<=entry<va+filesz)
    if not loads:return 8
    if not entry_found:return 11
    for i,(base,size) in enumerate(loads):
        first,last=base//4096,(base+size-1)//4096
        for other,other_size in loads[:i]:
            if first<=(other+other_size-1)//4096 and other//4096<=last:return 13
    return 0


def elf_fixed_profile(raw):
    if (u(raw,32),u(raw,54,2),u(raw,56,2))!=(64,56,2):return 64
    expected=((16,2,2),(64,4,1),(68,4,5),(72,8,0),(80,8,0x40000000),
              (104,8,4096),(120,4,1),(124,4,6),(128,8,4096),
              (136,8,0x40004000),(160,8,16384))
    if any(u(raw,at,width)!=value for at,width,value in expected) or u(raw,96)<176:return 65
    return 0


def expected(image, owners, ceiling):
    require(type(ceiling) is int and 0<=ceiling<=MAX, "oracle requires an admitted u64")
    if not 176<=len(image)<=65536 or len(owners)!=OWNERS_BYTES:return 128,owners,[]
    if not config_valid(owners):return 129,owners,[]
    if any(any(owners[start:end]) for start,end in ZERO_INTERVALS):return 130,owners,[]
    status=elf_admission(image)
    if status:return status,owners,[]
    status=elf_fixed_profile(image)
    if status:return status,owners,[]
    code_start,code_size,data_start,data_size=(u(image,at) for at in (80,104,136,160))
    code_end,data_end=code_start+code_size,data_start+data_size
    minimum=(max(code_end,data_end)+4095)//4096*4096
    arena_end=minimum+64*4096
    require((code_start,code_end,data_start,data_end,minimum,arena_end)==(
        0x40000000,0x40001000,0x40004000,HEAP_MIN,HEAP_MIN,HEAP_END), "accepted range oracle")
    if not minimum<=ceiling<=arena_end:return 131,owners,[]
    words=(752,8736,16928,2048,24576,5184,minimum,arena_end,
           code_start,code_end,data_start,data_end,ceiling,2,int.from_bytes(b"HKVMC002","little"))
    out=bytearray(owners)
    events=[]
    for at,value in zip(WRITE_OFFSETS,words):
        word=value.to_bytes(8,"little")
        out[at:at+8]=word
        events.extend((at+i,octet) for i,octet in enumerate(word))
    return 0,bytes(out),events


def fixture_image(length=8192,code_filesz=512,data_filesz=512,entry=0x400000b0):
    require(length>=176, "base fixture must hold both program headers")
    raw=bytearray((i*13+29)&255 for i in range(length))
    raw[:64]=bytes(64)
    raw[:16]=b"\x7fELF\x02\x01\x01"+bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH",raw,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into("<IIQQQQQQ",raw,64,1,5,0,0x40000000,0,code_filesz,4096,4096)
    struct.pack_into("<IIQQQQQQ",raw,120,1,6,4096,0x40004000,0,data_filesz,16384,4096)
    return bytes(raw)


def fixture_owners(paging=0x200000,context=0x300000,end=KERNEL_HIGH,pattern=37):
    raw=bytearray(OWNERS_BYTES)
    for first,last in ((4096,8192),(40960,65600)):
        raw[first:last]=bytes(((i*pattern+19)&255) for i in range(first,last))
    words=[int.from_bytes(b"HKVMC001","little"),1,KERNEL_LOW,end,paging,paging+4096,
           paging+8192,paging+16384,context,40960,context+32768,context+36864,
           0x40200000,64,0xc01000,0x4000000,context+40960,12288,context+53312,
           12288,4096,544,4096]+[0]*9
    struct.pack_into("<32Q",raw,0,*words)
    return bytes(raw)


def item(name, phase, image, owners, ceiling=HEAP_END, status=None):
    return {"name":name,"phase":phase,"image":image,"owners":owners,
            "ceiling":ceiling,"manual_status":status}


def static_source_check(inputs,review_raw):
    raw=inputs[SOURCE];text=raw.decode("ascii")
    require(text.startswith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
                            "exports("+EXPORT+")\n"), "frozen public header")
    require(not re.search(r"(?m)^(extern|import)",text), "unexpected source import")
    require((len(re.findall(r"(?m)^fn ",text)),len(re.findall(r"(?m)^block ",text)),
             len(re.findall(r" = call\(",text)))==(15,85,114), "frozen source structure")
    public=text.split("\nfn seed_zero_range",1)[0]
    commit=public.split("block commit(",1)[1].split("\nblock ELF_refusal",1)[0]
    env={}
    offsets=[]
    values=[]
    for line in commit.splitlines()[1:]:
        match=re.fullmatch(r'  (\w+):(usize|u64) = const\(\) \{"value":(\d+)\}',line)
        if match:env[match[1]]=int(match[3])
        match=re.fullmatch(r'  \w+:u32 = call\(commit_owners,(\w+),(\w+)\) \{"function":"elf_accounting_store64"\}',line)
        if match:
            require(match[1] in env, "writer destination must be literal")
            offsets.append(env[match[1]])
            values.append(env.get(match[2],match[2]))
    require(tuple(offsets)==WRITE_OFFSETS and len(set(WRITTEN))==120, "exact writer order")
    require(values==[752,8736,16928,2048,24576,5184,"commit_minimum","commit_arena_end",
                     "commit_code_start","commit_code_end","commit_data_start","commit_data_end",
                     "commit_ceiling",2,int.from_bytes(b"HKVMC002","little")], "writer values")
    require(public.count('"function":"elf_accounting_store64"')==15, "no other public write site")
    writer=text[text.index("fn elf_accounting_store64("):]
    abi=json.loads(inputs["compatibility/disk-init-shared-vm-seed-abi.json"])
    pin=abi["copied_functions"]["elf_accounting_store64"]
    require(identity(writer.encode())=={k:pin[k] for k in ("bytes","sha256","git_blob")}, "original byte writer")
    require(abi["imports"]==[] and abi["source_structure"]["functions"]==15
            and abi["source_sha256"]==identity(raw)["sha256"], "source/ABI mismatch")
    require(json.loads(review_raw)["status"]=="PASS", "source review must pass")
    supported={"bit.and","bit.or","bool.and","bool.or","buffer.len","buffer.load","buffer.store",
               "call","compare.eq","compare.ge","compare.gt","compare.le","compare.lt","compare.ne",
               "const","int.add.wrap","int.cast","int.mul.wrap","int.shl.checked","int.shr.checked",
               "int.sub.wrap","select"}
    require(set(abi["operators"])==supported, "unreviewed source operator")
    return {"source_identity":identity(raw),"functions":15,"blocks":85,"internal_call_sites":114,
            "writer_word_offsets":offsets,"writer_word_count":15,"writer_distinct_bytes":120,
            "version_then_magic_last_by_frozen_source":True,
            "unchanged_core_profile_operators_supported":True,
            "HIA_entries_during_static_check":0}


def ordinary_cases():
    image,owners=fixture_image(),fixture_owners()
    yield item("baseline","ordinary",image,owners,status=0)
    for ceiling in (HEAP_MIN,HEAP_MIN+1,HEAP_END-1):
        yield item(f"normal/ceiling/{ceiling}","success-boundaries",image,owners,ceiling,0)
    for name,raw in (
        ("minimum-file-and-code",fixture_image(4096,176,0,0x400000af)),
        ("maximum-file",fixture_image(65536)),
        ("all-data-is-BSS",fixture_image(data_filesz=0)),
        ("all-data-is-file",fixture_image(20480,data_filesz=16384)),
        ("entry-first-file-byte",fixture_image(entry=0x40000000)),
        ("entry-last-file-byte",fixture_image(entry=0x400001ff)),
        ("Linux-OSABI",set_uint(image,7,3,1)),
        ("code-align-zero",set_uint(image,112,0)),
        ("code-align-one",set_uint(image,112,1)),
        ("data-align-zero",set_uint(image,168,0)),
        ("data-align-one",set_uint(image,168,1)),
        ("ignored-physical-addresses",set_uint(set_uint(image,88,MAX),144,MAX)),
        ("ignored-section-offset",set_uint(image,40,MAX))):
        yield item("normal/"+name,"success-boundaries",raw,owners,status=0)
    # A changed file payload must not change the ranges; no payload instruction is run.
    content=bytearray(image);content[176:4096]=bytes([0xa5])*(4096-176)
    content[4608:]=bytes([0x5a])*(len(content)-4608)
    yield item("normal/file-content-is-data","success-boundaries",bytes(content),owners,status=0)
    preserved=bytearray(owners)
    for first,last in ((4096,8192),(40960,65600)):preserved[first:last]=bytes([255])*(last-first)
    yield item("scope/excluded-owners-not-authenticated","preserved-regions",image,bytes(preserved),status=0)

    for length in (0,1,63,64,175,176,4095,4096,65536,65537):
        raw=(image+bytes(max(0,length-len(image))))[:length]
        yield item(f"shape/image/{length}","root-shape",raw,owners,status=128 if length<176 or length>65536 else None)
    for length in (0,1,255,256,65599,65601,65728):
        raw=(owners+bytes(max(0,length-len(owners))))[:length]
        yield item(f"shape/owners/{length}","root-shape",image,raw,MAX,128)
    for label,raw in (("zero",bytes(OWNERS_BYTES)),("ones",bytes([255])*OWNERS_BYTES)):
        yield item("config/"+label,"configuration",image,raw,status=129)
    for index in range(32):
        before=u(owners,index*8)
        for bit in range(64):
            yield item(f"config/word-{index}/bit-{bit}","all-config-word-bits",
                       image,set_uint(owners,index*8,before^(1<<bit)))

    for end in (0,KERNEL_LOW-1,KERNEL_LOW,KERNEL_LOW+1,KERNEL_LOW+4096,
                0x310000,0x311000,KERNEL_HIGH-4096,KERNEL_HIGH-1,KERNEL_HIGH,
                KERNEL_HIGH+1,KERNEL_HIGH+4096,MAX):
        yield item(f"geometry/kernel-end/{end}","numeric-boundaries",image,set_uint(owners,24,end))
    for field in (32,64,128,144):
        for value in (0,1,KERNEL_LOW-1,KERNEL_LOW,KERNEL_HIGH-1,KERNEL_HIGH,MAX-1,MAX):
            yield item(f"geometry/field-{field}/{value}","numeric-boundaries",image,set_uint(owners,field,value))
    for paging in (KERNEL_LOW,KERNEL_LOW+1,0x2fa000,0x2ff000,0x300000,
                   0x310000,0x311000,KERNEL_HIGH-24576,KERNEL_HIGH-24576+1):
        coherent=fixture_owners(paging=paging)
        yield item(f"geometry/coherent-paging/{paging}","coordinated-geometry",image,coherent)
    highest_context=((KERNEL_HIGH-65600)//4096)*4096
    for context in (KERNEL_LOW,KERNEL_LOW+1,0x1f0000,0x200000,0x206000,
                    highest_context-4096,highest_context,highest_context+1,highest_context+4096):
        coherent=fixture_owners(context=context)
        yield item(f"geometry/coherent-context/{context}","coordinated-geometry",image,coherent)
    for name,paging,context in (
        ("touch-before",0x200000,0x206000),
        ("one-page-overlap-before",0x200000,0x205000),
        ("64-byte-envelope-overlap-after",0x310000,0x300000),
        ("first-page-disjoint-after",0x311000,0x300000)):
        yield item("geometry/"+name,"envelope-boundaries",image,fixture_owners(paging=paging,context=context))
    # Coherent numeric relocation can pass; it still does not authenticate a physical allocation.
    yield item("scope/coherent-invented-numeric-addresses","authority-boundary",
               image,fixture_owners(paging=0x140000,context=0x500000),status=0)

    zero_points=sorted(set((256,257,359,360,367,368,375,383,384,751,752,815,816,
        943,944,975,976,1167,1168,1199,1200,1207,1208,1215,1216,1279,1280,4094,4095,
        8192,8193,8735,8736,9279,9280,16383,16384,16927,16928,17471,17472,20479,
        20480,24575,24576,29791,29792,32767,32768,36863,36864,40958,40959)))
    for at in zero_points:
        require(any(first<=at<last for first,last in ZERO_INTERVALS), "zero fixture outside interval")
        yield item(f"zero-interval/byte-{at}","zero-region-boundaries",
                   image,set_uint(owners,at,128,1),MAX,130)
    for first,last in ZERO_INTERVALS:
        for at in (first,last-1):
            for octet in (1,255):
                yield item(f"zero-interval/edge-{at}/value-{octet}","zero-region-octets",
                           image,set_uint(owners,at,octet,1),status=130)

    # Every valid u64 ceiling bit is tested; MAX is an address, never RLIM_INFINITY here.
    for bit in range(64):
        yield item(f"ceiling/bit-{bit}","full-width-ceiling",image,owners,HEAP_MIN^(1<<bit))
    for value in (0,1,HEAP_MIN-1,HEAP_MIN,HEAP_MIN+1,HEAP_END-1,HEAP_END,HEAP_END+1,MAX-1,MAX):
        yield item(f"ceiling/boundary/{value}","ceiling-boundaries",image,owners,value)
    yield item("ceiling/byte-limit-is-not-an-address","units",image,owners,262144,131)

    # Header and LOAD values are decoded independently; these are byte-array fixtures only.
    for at in range(4):
        yield item(f"ELF/magic/{at}","ELF-header",set_uint(image,at,image[at]^1,1),owners,status=2)
    for at in (4,5,6,8,9,10,11,12,13,14,15):
        yield item(f"ELF/ident/{at}","ELF-header",set_uint(image,at,image[at]^1,1),owners,status=3)
    for value in (1,255):
        yield item(f"ELF/OSABI/{value}","ELF-header",set_uint(image,7,value,1),owners,status=3)
    for at,width,values in (
        (16,2,(0,1,2,3,4,65535)),(18,2,(0,3,62,65535)),(20,4,(0,1,2,(1<<32)-1)),
        (52,2,(0,63,64,65,65535)),(54,2,(0,55,56,57,65535)),
        (56,2,(0,1,2,128,129,65535))):
        for value in values:
            raw=set_uint(image,at,value,width)
            if at==56 and value==128:
                enlarged=bytearray(fixture_image(16384))
                enlarged[176:64+128*56]=bytes(64+128*56-176)
                raw=set_uint(bytes(enlarged),56,128,2)
            yield item(f"ELF/header-{at}/{value}","ELF-header-boundaries",raw,owners)
    for entry in (0,4095,4096,0x3fffffff,0x40000000,0x400001ff,0x40000200,
                  (1<<47)-1,1<<47,MAX):
        yield item(f"ELF/entry/{entry}","ELF-entry-boundaries",set_uint(image,24,entry),owners)
    for phoff in (0,63,64,65,len(image)-112,len(image),MAX):
        yield item(f"ELF/phoff/{phoff}","ELF-header-bounds",set_uint(image,32,phoff),owners)
    shifted=bytearray(image);shifted[72:184]=image[64:176]
    struct.pack_into("<Q",shifted,32,72)
    yield item("ELF/accepted-general-header-rejected-fixed","ELF-fixed-profile",bytes(shifted),owners,status=64)
    yield item("ELF/ET_DYN-rejected-fixed","ELF-fixed-profile",set_uint(image,16,3,2),owners,status=65)
    yield item("ELF/valid-code-flags-rejected-fixed","ELF-fixed-profile",set_uint(image,68,1,4),owners,status=65)
    yield item("ELF/valid-data-flags-rejected-fixed","ELF-fixed-profile",set_uint(image,124,4,4),owners,status=65)
    no_load=set_uint(set_uint(image,64,0,4),120,0,4)
    yield item("ELF/no-LOAD","ELF-admission",no_load,owners,status=8)
    yield item("ELF/interpreter","ELF-admission",set_uint(image,120,3,4),owners,status=12)
    yield item("ELF/no-executable-entry","ELF-admission",set_uint(image,68,4,4),owners,status=11)
    yield item("ELF/page-overlap","ELF-admission",set_uint(image,136,0x40000000),owners,status=13)
    for at in (68,124):
        for flags in (0,1,2,3,4,5,6,7,8,(1<<32)-1):
            yield item(f"ELF/flags-{at}/{flags}","ELF-LOAD-flags",set_uint(image,at,flags,4),owners)
    for at in (112,168):
        for alignment in (0,1,2,3,4095,4096,8192,1<<63,MAX):
            yield item(f"ELF/alignment-{at}/{alignment}","ELF-LOAD-alignment",
                       set_uint(image,at,alignment),owners)
    for at in (72,80,104,128,136,160):
        old=u(image,at)
        for value in sorted(set((0,1,old-1 if old else 0,old,old+1,(1<<47)-1,1<<47,MAX))):
            yield item(f"ELF/geometry-{at}/{value}","ELF-LOAD-geometry",set_uint(image,at,value),owners)
    for size in (0,175,176,4096,4097,MAX):
        raw=set_uint(image,96,size)
        if 0<size<=4096:raw=set_uint(raw,24,0x40000000+min(size-1,175))
        yield item(f"ELF/code-filesz/{size}","ELF-file-vs-BSS",raw,owners)
    for size in (0,1,16384,16385,MAX):
        yield item(f"ELF/data-filesz/{size}","ELF-file-vs-BSS",
                   set_uint(fixture_image(20480),152,size),owners)
    for length in (4095,4096,4097,4607,4608,65535,65536):
        for filesz in (0,512):
            raw=fixture_image(max(length,176),data_filesz=filesz)
            yield item(f"ELF/file-bound/{length}/{filesz}","ELF-whole-file-boundaries",raw,owners)

    bad_image=set_uint(image,0,0,1)
    bad_config=set_uint(owners,8,2)
    nonempty=set_uint(owners,256,1,1)
    yield item("priority/shape-before-all","refusal-priority",bad_image[:175],bad_config,MAX,128)
    yield item("priority/config-before-nonempty-ELF-ceiling","refusal-priority",
               bad_image,set_uint(bad_config,256,1,1),MAX,129)
    yield item("priority/nonempty-before-ELF-ceiling","refusal-priority",bad_image,nonempty,MAX,130)
    yield item("priority/ELF-before-ceiling","refusal-priority",bad_image,owners,MAX,2)
    yield item("priority/ELF-sizes-before-entry","refusal-priority",
               set_uint(set_uint(image,54,0,2),24,0),owners,MAX,5)
    yield item("priority/ELF-entry-before-bounds","refusal-priority",
               set_uint(set_uint(image,24,0),32,MAX),owners,MAX,7)
    yield item("priority/ELF-flags-before-geometry","refusal-priority",
               set_uint(set_uint(image,68,7,4),104,0),owners,MAX,9)
    yield item("priority/fixed-header-before-ceiling","refusal-priority",
               set_uint(image,56,1,2),owners,MAX,64)
    yield item("priority/fixed-layout-before-ceiling","refusal-priority",
               set_uint(image,16,3,2),owners,MAX,65)


def contract_cases():
    # Aliasing is an interpreter caller-contract refusal, not a source status.
    for name,image_at,image_size,owners_at in (
        ("same-start",32,8192,32),
        ("image-inside-mutable",32+4096,8192,32),
        ("partial-overlap",32,8192,32+4096)):
        size=max(image_at+image_size,owners_at+OWNERS_BYTES)+GUARD
        raw=bytes((i*11+7)&255 for i in range(size))
        yield {"name":"alias/"+name,"phase":"caller-contract-alias",
               "allocation":raw,"image_span":(image_at,image_size),
               "owners_span":(owners_at,OWNERS_BYTES),"ceiling":HEAP_END}


def persistent_plan():
    return (("first-seed",0),("repeat-v2-config",129),
            ("shape-before-already-seeded",128),("repeat-with-invalid-ceiling",129))


def validate_fixture(case):
    status,out,events=expected(case["image"],case["owners"],case["ceiling"])
    if case["manual_status"] is not None:
        require(status==case["manual_status"],"manual numerical expectation differs: "+case["name"])
    require((status!=0 and out==case["owners"] and not events) or
            (status==0 and len(events)==120 and {at for at,_ in events}==WRITTEN),
            "oracle output/write-set: "+case["name"])
    return status,out,events


class RootStore:
    """Lossless raw allocations, compressed separately and addressed by SHA256."""
    def __init__(self,output):
        self.output=output
        self.seen={}

    def put(self,raw):
        raw_id=identity(raw)
        key=raw_id["sha256"]
        if key in self.seen:
            require(self.seen[key]["raw"]==raw_id, "raw identity collision")
            return self.seen[key]
        relative="roots/"+key+".bin.gz"
        compressed=gzip.compress(raw,mtime=0)
        write_checked(self.output/relative,compressed)
        require(gzip.decompress((self.output/relative).read_bytes())==raw, "root compression readback")
        row={"path":relative,"raw":raw_id,"compressed":identity(compressed)}
        self.seen[key]=row
        return row

    def read(self,row):
        relative="roots/"+row["raw"]["sha256"]+".bin.gz"
        require(row["path"]==relative,"noncanonical saved root path")
        compressed=(self.output/relative).read_bytes()
        require(identity(compressed)==row["compressed"],"saved compressed root differs")
        raw=gzip.decompress(compressed)
        require(identity(raw)==row["raw"],"saved complete raw root differs")
        return raw


def guards(label):
    seed=7 if label=="image" else 101
    return (bytes((seed+i*3)&255 for i in range(GUARD)),
            bytes((seed+113-i*5)&255 for i in range(GUARD)))


def allocation(payload,label):
    prefix,suffix=guards(label)
    return bytearray(prefix+payload+suffix)


def scope():
    return {"interpreted_HIA_program":"only original inactive seed "+SOURCE_PINS[SOURCE]["git_blob"],
            "interpreter_source":SOURCE_PINS[CORE],
            "new_compiler_invocations":0,"native_subject_entries":0,"native_prelink_entries":0,
            "native_libraries_loaded":0,"guest_runs":0,"privileged_operations":0,
            "actual_initializer_or_provider_calls":0,"initializer_or_provider_doubles":0,
            "runtime_route_installed":False,"actual_pointer_or_image_authority_established":False,
            "live_publication_or_books_initialized":False,"physical_effects_observed":False,
            "ordinary_Python_bytearrays_only":True,"full_linux_acceptance":"HOLD"}


def observe_call(core,machine,values,enabled):
    """Observe the unchanged Python access_event frame; do not replace an operation.

    Profiling reads frame locals after buffer.store and before the original
    access_event body. All events are hashed again and writes are retained in
    order. No code/bytecode/global of the core or model is patched.
    """
    writes=[]
    reads=0
    observed_hash=hashlib.sha256()
    target=core.Machine.access_event.__code__
    require(sys.getprofile() is None,"an unrelated Python profiler is active")
    def observer(frame,event,arg):
        nonlocal reads
        if event!="call" or frame.f_code is not target:return
        loc=frame.f_locals
        require(loc["self"] is machine,"unexpected interpreter in profile interval")
        kind,view,position,value=loc["kind"],loc["view"],loc["position"],loc["value"]
        absolute=view.start+position
        observed_hash.update(f"{kind}:{view.label}:{absolute}:{value}\n".encode("ascii"))
        if kind=="write":
            writes.append((view.label,absolute,value))
        else:
            require(kind=="read","unknown frozen event kind")
            reads+=1
    if enabled:sys.setprofile(observer)
    try:
        result=machine.call_export(EXPORT,values)
    finally:
        if enabled:sys.setprofile(None)
    receipt=machine.receipt()
    if enabled:
        require(observed_hash.hexdigest()==receipt["access_event_sha256"],"observer omitted/reordered an event")
        require(reads==sum(machine.read_counts.values()) and len(writes)==sum(machine.write_counts.values()),
                "observer event count differs from unchanged core")
    return result,writes,{"enabled":enabled,"core_namespace_and_methods_not_replaced":True,
                         "observed_access_event_sha256":observed_hash.hexdigest() if enabled else None,
                         "read_events_observed":reads if enabled else 0}


def prepare(output,store):
    counts,phases=Counter(),Counter()
    names=set()
    rows=0
    with (output/"fixtures.jsonl").open("wb") as stream:
        for index,case in enumerate(ordinary_cases()):
            require(case["name"] not in names,"duplicate fixture name")
            names.add(case["name"])
            status,out,events=validate_fixture(case)
            row={"index":index,"name":case["name"],"phase":case["phase"],"kind":"ordinary",
                 "image":store.put(case["image"]),"owners":store.put(case["owners"]),
                 "ceiling":case["ceiling"],"expected_status":status,"expected_owners":store.put(out),
                 "expected_ordered_byte_writes":events,"manual_status":case["manual_status"]}
            stream.write(encoded(row))
            counts[str(status)]+=1;phases[case["phase"]]+=1;rows+=1
    contracts=[]
    for case in contract_cases():
        contracts.append({k:v for k,v in case.items() if k!="allocation"} |
                         {"allocation":store.put(case["allocation"]),"expected":"pre-entry ContractRefusal"})
    write_checked(output/"contract-fixtures.json",encoded(contracts))
    write_checked(output/"persistent-plan.json",encoded({
        "owner_storage_reused_without_reset":True,"steps":persistent_plan(),
        "first_image":store.put(fixture_image()),"first_owners":store.put(fixture_owners())}))
    # Full saved-fixture replay invokes only the independent oracle.
    saved=(output/"fixtures.jsonl").read_bytes().splitlines()
    require(len(saved)==rows,"saved fixture row count")
    for line,case in zip(saved,ordinary_cases()):
        row=json.loads(line);wanted,out,events=validate_fixture(case)
        require(row["name"]==case["name"] and row["phase"]==case["phase"]
                and row["ceiling"]==case["ceiling"],"fixture inventory replay")
        require(store.read(row["image"])==case["image"] and store.read(row["owners"])==case["owners"]
                and store.read(row["expected_owners"])==out and row["expected_status"]==wanted
                and row["expected_ordered_byte_writes"]==[list(x) for x in events],"full fixture byte replay")
    return {"status":"FIXTURES_PREPARED_WITHOUT_HIA_EXECUTION","ordinary_fixture_count":rows,
            "expected_status_counts":dict(sorted(counts.items())),
            "phase_counts":dict(sorted(phases.items())),"caller_contract_fixtures":len(contracts),
            "persistent_steps_planned":len(persistent_plan()),"unique_raw_roots":len(store.seen),
            "interpreter_modules_loaded":0,"component_export_source_model_attempts":0,
            "component_export_source_model_returns":0,"full_saved_fixture_replay":True}


def expected_row_sequence():
    for case in ordinary_cases():yield "ordinary",case
    for case in contract_cases():yield "contract",case
    for number,(name,status) in enumerate(persistent_plan()):
        yield "persistent",{"number":number,"name":"persistent/"+name,"phase":"persistent-one-allocation",
                            "manual_status":status}


def replay(output):
    """Read only saved full roots/rows. This function does not load the HIA model."""
    store=RootStore(output)
    counts,phases=Counter(),Counter()
    rows=returns=contracts=whole_bytes=readonly_bytes=write_count=0
    expected_iterator=iter(expected_row_sequence())
    persistent_owner=None
    with gzip.open(output/"cases.jsonl.gz","rb") as stream, (output/"attempts.jsonl").open("rb") as attempts:
        for line in stream:
            row=json.loads(line)
            try:kind,case=next(expected_iterator)
            except StopIteration:raise ValueError("extra saved case")
            attempt_line=attempts.readline()
            require(bool(attempt_line),"attempt ledger missing row")
            attempt=json.loads(attempt_line)
            require(row["attempt"]==attempt and attempt["index"]==rows,"full attempt row projection")
            require(attempt["kind"]==kind and attempt["name"]==case["name"]
                    and attempt["phase"]==case["phase"],"case inventory/order")
            phases[case["phase"]]+=1
            before=[store.read(ref) for ref in attempt["allocations_before"]]
            after=[store.read(ref) for ref in row["allocations_after"]]
            require(row["whole_allocation_bytes_compared"]==sum(map(len,before)),"full allocation count")
            whole_bytes+=sum(map(len,before))
            receipt=row["source_model"]
            if kind=="contract":
                require(before==after==[case["allocation"]],"alias full allocation preservation")
                require(attempt["image_span"]==list(case["image_span"])
                        and attempt["owners_span"]==list(case["owners_span"]),"alias spans")
                require(row["caller_contract_refused"] is True and row["observed_status"] is None
                        and receipt["steps"]==0 and not receipt["function_entries"]
                        and not receipt["buffer_byte_writes"] and not row["ordered_byte_writes"],
                        "alias refusal happened after source entry")
                contracts+=1
            else:
                if kind=="persistent":
                    image=fixture_image()
                    if case["number"]==2:image=image[:175]
                    if persistent_owner is None:persistent_owner=fixture_owners()
                    owners=persistent_owner
                    ceiling=MAX if case["number"]==3 else HEAP_END
                else:image,owners,ceiling=case["image"],case["owners"],case["ceiling"]
                wanted,out,events=expected(image,owners,ceiling)
                if case["manual_status"] is not None:
                    require(wanted==case["manual_status"],"manual replay status")
                require(attempt["ceiling"]==ceiling and attempt["expected_status"]==wanted,"saved input scalar/status")
                require(before==[bytes(allocation(image,"image")),bytes(allocation(owners,"owners"))],
                        "full saved fixture allocations")
                require(after==[before[0],bytes(allocation(out,"owners"))],"complete allocation/output replay")
                require(row["observed_status"]==wanted and row["caller_contract_refused"] is False,
                        "saved model return differs")
                require(attempt["payload_spans"]==[[GUARD,GUARD+len(image)],[GUARD,GUARD+len(owners)]]
                        and attempt["distinct_Python_allocations"] is True,"ordinary root span/identity")
                require(row["readonly_payload_bytes_compared"]==len(image),"readonly byte count")
                readonly_bytes+=len(image)
                if wanted:
                    require(not receipt["buffer_byte_writes"] and not receipt["written_positions"]
                            and not row["ordered_byte_writes"],"refusal has stores")
                    require(receipt["function_entries"].get("elf_accounting_store64",0)==0,"refusal called writer")
                else:
                    wanted_positions=[GUARD+position for position in sorted(WRITTEN)]
                    observed_events=[["owners",GUARD+position,value] for position,value in events]
                    require(row["ordered_byte_writes"]==observed_events,"saved exact ordered writes")
                    require(receipt["buffer_byte_writes"]=={"owners":120}
                            and receipt["written_positions"]=={"owners":wanted_positions}
                            and receipt["function_entries"]["elf_accounting_store64"]==15,
                            "saved exact 15-word publication")
                    observer=row["write_order_observer"]
                    require(observer["enabled"] and observer["observed_access_event_sha256"]==receipt["access_event_sha256"],
                            "saved write observer binding")
                    require(events[-16:]==[(8+i,v) for i,v in enumerate((2).to_bytes(8,"little"))]+
                            [(i,v) for i,v in enumerate(b"HKVMC002")],"version/magic order")
                    write_count+=120
                if kind=="persistent":persistent_owner=out
                counts[str(wanted)]+=1;returns+=1
            require(row["initializer_or_provider_calls"]==0 and row["actual_owner_authority_observed"] is False,
                    "scope attribution")
            rows+=1
        require(not attempts.readline(),"extra attempt ledger row")
    try:next(expected_iterator)
    except StopIteration:pass
    else:raise ValueError("missing saved case")
    return {"rows":rows,"source_model_returns":returns,"pre_entry_contract_refusals":contracts,
            "status_counts":dict(sorted(counts.items())),"phase_counts":dict(sorted(phases.items())),
            "whole_allocation_bytes_replayed":whole_bytes,"readonly_payload_bytes_replayed":readonly_bytes,
            "ordered_byte_writes_replayed":write_count,"complete_case_and_attempt_inventory":True,
            "all_saved_root_bytes_and_compressed_identities_verified":True,"HIA_entries_during_replay":0}


def expected_owner_reads(owners,status):
    if status==128:return 0
    if status==129:return 296
    count=296
    for first,last in ZERO_INTERVALS:
        count+=next((i+1 for i,octet in enumerate(owners[first:last]) if octet),last-first)
    return count


def campaign(core,program,output,store,state):
    counts,phases=Counter(),Counter()
    attempted=returns=contracts=whole_bytes=readonly_bytes=stores=0
    largest_steps=largest_depth=0
    persistent_storage=None
    persistent_reference=None
    raw_trace=(output/"cases.jsonl.gz").open("wb")
    trace=gzip.GzipFile(filename="",fileobj=raw_trace,mode="wb",mtime=0)
    attempts=(output/"attempts.jsonl").open("wb")
    state["streams"]=[trace,raw_trace,attempts]
    method_before=core.Machine.access_event
    core_class_before=core.Machine
    persistent_rows=[]
    try:
        for index,(kind,case) in enumerate(expected_row_sequence()):
            machine=core.Machine(program)
            if kind=="contract":
                storages=[bytearray(case["allocation"])]
                image_at,image_len=case["image_span"]
                owner_at,owner_len=case["owners_span"]
                values=(core.View(storages[0],image_at,image_len,False,"image"),
                        core.View(storages[0],owner_at,owner_len,True,"owners"),case["ceiling"])
                wanted=None;image=b"";owners=b"";events=[]
                attempt={"index":index,"kind":kind,"name":case["name"],"phase":case["phase"],
                         "ceiling":case["ceiling"],"image_span":list(case["image_span"]),
                         "owners_span":list(case["owners_span"]),"expected":"pre-entry ContractRefusal"}
            else:
                if kind=="persistent":
                    image=fixture_image()
                    if case["number"]==2:image=image[:175]
                    if persistent_storage is None:
                        persistent_storage=allocation(fixture_owners(),"owners")
                        persistent_reference=persistent_storage
                    require(persistent_storage is persistent_reference,"persistent allocation replaced")
                    owners=bytes(persistent_storage[GUARD:-GUARD])
                    ceiling=MAX if case["number"]==3 else HEAP_END
                    owner_storage=persistent_storage
                    wanted,out,events=expected(image,owners,ceiling)
                else:
                    image,owners,ceiling=case["image"],case["owners"],case["ceiling"]
                    wanted,out,events=validate_fixture(case)
                    owner_storage=allocation(owners,"owners")
                if case["manual_status"] is not None:
                    require(wanted==case["manual_status"],"manual source case expectation")
                storages=[allocation(image,"image"),owner_storage]
                require(storages[0] is not storages[1],"ordinary Python roots overlap")
                values=(core.View(storages[0],GUARD,len(image),False,"image"),
                        core.View(storages[1],GUARD,len(owners),True,"owners"),ceiling)
                attempt={"index":index,"kind":kind,"name":case["name"],"phase":case["phase"],
                         "ceiling":ceiling,"expected_status":wanted,
                         "payload_spans":[[GUARD,GUARD+len(image)],[GUARD,GUARD+len(owners)]],
                         "distinct_Python_allocations":True}
            before=[bytes(storage) for storage in storages]
            attempt["allocations_before"]=[store.put(raw) for raw in before]
            state["last_attempt"]=attempt
            state["last_machine"]=machine
            state["last_storages"]=storages
            # Persist intent and complete original roots before entering the source model.
            attempts.write(encoded(attempt));attempts.flush()
            attempted+=1;state["attempts"]=attempted
            if kind=="contract":
                try:machine.call_export(EXPORT,values)
                except core.ContractRefusal:
                    require(machine.steps==0 and not machine.function_entries
                            and not machine.write_counts,"alias refusal must precede source entry")
                else:raise ValueError("overlapping mutable root was not refused")
                observed=None;ordered=[];observer={"enabled":False}
                contracts+=1
            else:
                observed,ordered,observer=observe_call(core,machine,values,wanted==0)
                require(type(observed) is int and observed==wanted,"source return differs: "+case["name"])
                require(machine.read_counts.get("owners",0)==expected_owner_reads(owners,wanted),
                        "configuration/zero-range read order differs: "+case["name"])
                if wanted in (128,129,130):
                    require(machine.read_counts.get("image",0)==0,"early refusal read ELF")
                if wanted==0:
                    require(ordered==[("owners",GUARD+at,value) for at,value in events],
                            "exact word/byte publication order differs")
                    require(machine.write_counts==Counter({"owners":120})
                            and machine.write_positions=={"owners":{GUARD+at for at in WRITTEN}}
                            and machine.function_entries["elf_accounting_store64"]==15,
                            "source did not write exactly 15 complete words")
                    require(ordered[-8:]==[("owners",GUARD+i,value) for i,value in enumerate(b"HKVMC002")],
                            "magic is not the final ordered word")
                else:
                    require(not machine.write_counts and not machine.write_positions
                            and machine.function_entries.get("elf_accounting_store64",0)==0,
                            "ordinary refusal performed a store")
                returns+=1;state["returns"]=returns
                counts[str(observed)]+=1
            after=[bytes(storage) for storage in storages]
            if kind=="contract":
                require(after==before,"contract refusal changed complete allocation")
            else:
                require(after==[before[0],bytes(allocation(out,"owners"))],
                        "complete image/owners/guards differ: "+case["name"])
                if kind=="persistent":
                    require(storages[1] is persistent_reference,"persistent root identity changed")
                    persistent_rows.append({"name":case["name"],"status":observed,
                        "owner_object_identity_unchanged":True,
                        "owner_before":identity(before[1]),"owner_after":identity(after[1])})
                readonly_bytes+=len(image);stores+=len(ordered)
            row={"attempt":attempt,"observed_status":observed,"caller_contract_refused":kind=="contract",
                 "allocations_after":[store.put(raw) for raw in after],
                 "guard_side_bytes":GUARD,"whole_allocation_bytes_compared":sum(map(len,before)),
                 "readonly_payload_bytes_compared":0 if kind=="contract" else len(image),
                 "ordered_byte_writes":ordered,"write_order_observer":observer,"source_model":machine.receipt(),
                 "initializer_or_provider_calls":0,"actual_owner_authority_observed":False}
            trace.write(encoded(row))
            state["completed_rows"]+=1
            phases[case["phase"]]+=1
            whole_bytes+=sum(map(len,before))
            largest_steps=max(largest_steps,machine.steps)
            largest_depth=max(largest_depth,machine.depth_peak)
            if index%50==0:
                trace.flush();raw_trace.flush()
                write_checked(output/"progress.json",encoded({
                    "status":"RUNNING_SOURCE_MODEL","attempts":attempted,"returns":returns,
                    "contract_refusals":contracts,"last_completed":case["name"],
                    "elapsed_seconds":round(time.monotonic()-state["started"],3)}))
        trace.close();raw_trace.close();attempts.close()
        state["streams"]=[]
    finally:
        # This is observer restoration only; it cannot add or change source behavior.
        if sys.getprofile() is not None:sys.setprofile(None)
    require(core.Machine is core_class_before and core.Machine.access_event is method_before,
            "frozen interpreter class or access observer implementation changed")
    write_checked(output/"persistent-sequence.json",encoded({
        "one_owner_bytearray_reused":True,"steps":persistent_rows,
        "source_success_is_only_seed_preparation":True}))
    replayed=replay(output)
    require(replayed["rows"]==attempted and replayed["source_model_returns"]==returns
            and replayed["pre_entry_contract_refusals"]==contracts
            and replayed["status_counts"]==dict(sorted(counts.items()))
            and replayed["phase_counts"]==dict(sorted(phases.items()))
            and replayed["whole_allocation_bytes_replayed"]==whole_bytes
            and replayed["readonly_payload_bytes_replayed"]==readonly_bytes
            and replayed["ordered_byte_writes_replayed"]==stores,"complete raw trace replay")
    return {"status":"SOURCE_MODEL_CHECKS_PASS","component_export_source_model_attempts":attempted,
            "component_export_source_model_returns":returns,"pre_entry_contract_refusals":contracts,
            "status_counts":dict(sorted(counts.items())),"phase_counts":dict(sorted(phases.items())),
            "largest_case_steps":largest_steps,"largest_case_depth":largest_depth,
            "whole_allocation_bytes_compared":whole_bytes,"readonly_payload_bytes_compared":readonly_bytes,
            "guard_bytes_compared":returns*4*GUARD,
            "ordered_byte_stores_observed":stores,"all_ordinary_refusals_have_zero_stores":True,
            "all_successes_write_exactly_15_words_120_bytes_once":True,
            "all_successes_version_then_magic_last_observed":True,
            "external_Python_profile_observer_only_on_expected_success":True,
            "original_core_method_objects_preserved":True,"full_saved_transcript_replay":replayed,
            "raw_cases":identity((output/"cases.jsonl.gz").read_bytes()),
            "raw_attempts":identity((output/"attempts.jsonl").read_bytes()),
            "persistent_steps":len(persistent_rows),"unique_raw_roots":len(store.seen),
            "unreachable_original_ELF_code1": "public minimum176 rejects shape before original minimum64"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",required=True,type=Path)
    parser.add_argument("--source-review",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--mode",choices=("prepare","model"),default="prepare")
    args=parser.parse_args()
    source_root=args.source_root.resolve()
    output=args.output.resolve()
    require(not output.exists(),"fresh output directory required")
    output.mkdir(parents=True)
    own=Path(__file__).resolve()
    own_raw=own.read_bytes()
    base={"schema":"heptakernel.shared-vm-seed-source-model.v1","driver":identity(own_raw),
          "mode":args.mode,"execution_scope":scope(),"status":"INCOMPLETE"}
    state={"streams":[],"last_attempt":None,"last_machine":None,"last_storages":None,
           "attempts":0,"returns":0,"completed_rows":0,"started":time.monotonic()}
    try:
        inputs={name:read_pin(source_root/name,pin) for name,pin in SOURCE_PINS.items()}
        review_raw=read_pin(args.source_review.resolve(),SOURCE_REVIEW_PIN)
        source_check=static_source_check(inputs,review_raw)
        base.update({"source_inputs":{name:identity(raw) for name,raw in sorted(inputs.items())},
                     "source_review":identity(review_raw),"source_static_binding":source_check})
        for name,raw in inputs.items():write_checked(output/"inputs"/name,raw)
        write_checked(output/"inputs"/"driver.py",own_raw)
        write_checked(output/"inputs"/"source-review.json",review_raw)
        store=RootStore(output)
        if args.mode=="prepare":
            result=prepare(output,store)
        else:
            core=load_core(inputs[CORE],source_root/CORE)
            program=core.parse_program(inputs[SOURCE])
            require(tuple(program.exports)==(EXPORT,),"interpreted export changed")
            require(len(program.functions)==15,"interpreted source function set")
            result=campaign(core,program,output,store,state)
            result["source_structure"]=program.structure
        for name,raw in inputs.items():
            require((source_root/name).read_bytes()==raw,"source changed: "+name)
            require((output/"inputs"/name).read_bytes()==raw,"source snapshot changed: "+name)
        require(args.source_review.resolve().read_bytes()==review_raw
                and (output/"inputs"/"source-review.json").read_bytes()==review_raw,"source review changed")
        require(own.read_bytes()==own_raw and (output/"inputs"/"driver.py").read_bytes()==own_raw,"driver changed")
        artifacts=inventory(output)
        require(inventory(output)==artifacts,"complete artifact directory changed")
        report={**base,**result,"artifact_inventory":artifacts,
                "complete_source_driver_review_and_artifact_readback":True,
                "actual_source_author_or_provider_executions":0,
                "source_inputs_count":len(inputs),"synthetic_metadata_is_not_trusted_kernel_authority":True}
        raw=encoded(report)
        write_checked(output/"report.json",raw)
        require((output/"report.json").read_bytes()==raw and inventory(output)==artifacts,
                "final receipt/artifact readback")
        summary={key:report[key] for key in ("status","mode","component_export_source_model_attempts",
                                              "component_export_source_model_returns")}
        if args.mode=="prepare":summary.update({key:report[key] for key in (
            "ordinary_fixture_count","expected_status_counts","caller_contract_fixtures","persistent_steps_planned")})
        else:summary.update({key:report[key] for key in (
            "status_counts","largest_case_steps","ordered_byte_stores_observed","pre_entry_contract_refusals")})
        print(json.dumps(summary,sort_keys=True))
        return 0
    except BaseException as error:
        # Remove an unverified PASS before any secondary stream/inventory I/O.
        receipt=output/"report.json"
        receipt.unlink(missing_ok=True)
        if sys.getprofile() is not None:sys.setprofile(None)
        secondary=[]
        for stream in state["streams"]:
            for operation in (stream.flush,stream.close):
                try:operation()
                except BaseException as extra:secondary.append(type(extra).__name__+": "+str(extra))
        try:artifacts=inventory(output)
        except BaseException as extra:
            artifacts={};secondary.append(type(extra).__name__+": "+str(extra))
        failure={**base,"status":"FAILED","error":type(error).__name__+": "+str(error),
                 "source_model_attempts":state["attempts"],"source_model_returns":state["returns"],
                 "completed_rows":state["completed_rows"],"last_attempt":state["last_attempt"],
                 "last_source_model":None if state["last_machine"] is None else state["last_machine"].receipt(),
                 "last_allocations_after_hex":None if state["last_storages"] is None else
                    [bytes(storage).hex() for storage in state["last_storages"]],
                 "secondary_io_errors":secondary,"artifact_inventory":artifacts}
        try:write_checked(receipt,encoded(failure))
        except BaseException:receipt.unlink(missing_ok=True)
        print(json.dumps({"status":"FAILED","error":failure["error"]},sort_keys=True))
        return 1


if __name__=="__main__":
    raise SystemExit(main())

