#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPL3 v3 callback capture with an explicitly test-only non-TLS delegate."""
from __future__ import annotations
import argparse,ast,json,os,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("callback capture requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_tls_callback_v3_capture_build_support as native
import disk_init_tls_capture_transport_build_support as transport
import disk_init_tls_callback_v3_oracle as model
import test_disk_init_tls_capture as original
import test_disk_init_tls_frame_host as frame_model
import test_disk_init_tls_set_normal as owner_model
import test_x86_tls_set_commit_normal as harness
from virtio_blk_legacy_support import elf,section_bytes_at
prelink=native.prelink
stack=native.callback.frame.original.stack
sha,identity=native.sha,native.identity
MASK,LIMIT=(1<<64)-1,0x7ffffffff000
BOOT=ROOT/"tests/fixtures/disk_init_tls_callback_v3_capture.S"
LINKER=ROOT/"tests/fixtures/disk_init_tls_callback_v3_capture.ld"
DOC=ROOT/"docs/native-disk-init-tls-callback-v3-capture.md"
SCHEMA="heptakernel.disk-init-tls-callback-v3-capture.v1"
MACHINES=("pc","q35")
COUNT,RETURNS,ROW,HEADER,BOOT_BYTES=15,14,23936,136,9216
HIGH,UC,UD,US,UF,UG=0xffff800000000000,0x40000000,0x40001000,0x40002000,0x40003000,0x40004000
USER_RSP=US+3904
SET_FS,SET_GS=4098,4097
SCOPE=dict(host_subject_calls=0,host_privileged_calls=0,subject_loaded_in_host=False,
 instruction_bytes_rewritten=False,synthetic_syscall_input=False,default_runtime_selected=False,
 complete_default_syscall_bridge_qualified=False,test_delegate_is_generic_syscall_implementation=False,
 complete_process_exit_qualified=False,arbitrary_task_authority_proved=False,
 scheduler_or_two_task_switching_qualified=False,migration_qualified=False,
 interrupt_delivery_qualified=False,nmi_or_nested_entry_qualified=False,
 postwrite_mismatch_recovery_qualified=False,arbitrary_user_tls_mutation_qualified=False,
 production_hardware_qualified=False,full_linux_set_semantics=False,runtime_qualified=False,full_linux_acceptance="HOLD")
def same(actual,expected):
 assert json.dumps(actual,sort_keys=True,separators=(",",":"))==json.dumps(expected,sort_keys=True,separators=(",",":"))
def words(*values):return struct.pack("<"+"Q"*len(values),*(value&MASK for value in values))
def q(raw,at=0,count=1):return list(struct.unpack_from("<"+"Q"*count,raw,at))
def put(raw,at,*values):raw[at:at+8*len(values)]=words(*values)
def checked(row):
    assert identity(row["path"])==row
    return Path(row["path"]).read_bytes()
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def cases():
 return [(158,SET_GS,UG+96,0,UG+96,0),(39,0,0,0,UG+96,0),
  (158,SET_FS,UF+64,UF+64,UG+96,0),(0xffffffff0000009e,0x8000000000001002,UF+128,UF+128,UG+96,0),
  (158,SET_GS,UG+96,UF+128,UG+96,0),(158,SET_FS,LIMIT,UF+128,UG+96,0),
  (39,0,0,UF+128,UG+96,0),(158,SET_GS,0,UF+128,0,0),(158,SET_FS,0,0,0,0),
  (158,SET_GS,UG+256,0,UG+256,0),(158,SET_FS,UF+512,UF+512,UG+256,0),
  (158,SET_GS,MASK,UF+512,UG+256,0),(158,0x1003,0,UF+512,UG+256,0),
  (39,0,0,UF+512,UG+256,0),(60,0,0,UF+512,UG+256,0)]
def header(n):
 return b"HTLCBV03"+words(3,COUNT,ROW,4096,512,160,112,n,4096,24576,4096,BOOT_BYTES,UC,COUNT,RETURNS,1)
def configuration(s):
 return words(model.CONFIG_MAGIC,3,0x100000001,0x200000003,0,0x300000005,s["pml4"],s["gs_descriptor"],
  s["syscall_stack"],s["syscall_top"],UC,UC+4096,US,US+4096)+bytes(4096-112)
def source_paths():
    result=set(native.source_paths())|set(transport.sources())|{BOOT,LINKER,DOC}
    queue=[Path(__file__).resolve()]
    while queue:
        path=queue.pop()
        if path in result:continue
        result.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom):names=[node.module] if node.module else []
            else:continue
            for name in names:
                for base in (ROOT/"tools",ROOT/"tests",ROOT):
                    p=base/Path(*name.split(".")).with_suffix(".py")
                    if p.is_file():
                        if p.resolve() not in result:queue.append(p.resolve())
                        break
    return result
def snapshot(output):
    result={}
    for p in sorted(source_paths()):
        name=str(p.relative_to(ROOT));before=identity(p);dest=output/"inputs"/name
        dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(checked(before))
        result[name]=dict(original=before,saved=identity(dest))
    return result
def reread(rows):
    assert set(rows)=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in rows.items():
        assert identity(ROOT/name)==row["original"]
        assert checked(row["original"])==checked(row["saved"])

def original_objects(component,raw_transport):
 selected=[component["objects"][native.ROLES[i]] for i in component["linked"]["graph"]["order"]]
 return selected+[raw_transport["modules"][role]["object"] for role,_,_,_ in transport.SPECS]
def text_size(raws):
    size=0
    for raw in raws:
        obj=native.elf(raw);sec=obj["sections"][".text"]
        shoff=struct.unpack_from("<Q",raw,40)[0]
        alignment=struct.unpack_from("<Q",raw,shoff+64*sec["index"]+48)[0]
        assert alignment in (1,2,4,8,16)
        size=(size+alignment-1)//alignment*alignment+len(sec["data"])
    return size

def bind_all(raws,linked):
    """The eleven admitted callback objects and four separately qualified terminals."""
    image=native.elf(linked);text=image["sections"][".text"]
    assert struct.unpack_from("<HHI",linked,16)==(2,62,1)
    assert not any(row["name"] and row["section"]==0 for row in image["records"])
    assert not any(row["size"] for row in image["sections"].values() if row["type"] in (4,9))
    metadata={name:b"" for name in prelink.SECTIONS};rows=[];spans=[];exports=set()
    for index,raw in enumerate(raws):
        obj=native.elf(raw);original=obj["sections"][".text"]
        current={name:row for name,row in obj["symbols"].items()
                 if row["section"]==original["index"] and row["info"]==18}
        assert current and not exports.intersection(current);exports.update(current);bases=set()
        for name,row in current.items():
            target=image["symbols"][name]
            assert (target["info"],target["other"],target["section"],target["size"])==(18,0,text["index"],row["size"])
            bases.add(target["value"]-row["value"])
        assert len(bases)==1;base=bases.pop()
        expected=bytearray(original["data"]);rel=obj["sections"].get(".rela.text",dict(data=b""))["data"];relocs=[]
        for at in range(0,len(rel),24):
            offset,info,addend=struct.unpack_from("<QQq",rel,at)
            assert info&0xffffffff==4 and addend==-4 and index<11
            symbol=obj["records"][info>>32];assert symbol["section"]==0
            target=image["symbols"][symbol["name"]]["value"];value=target-4-base-offset
            assert -(1<<31)<=value<1<<31 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            struct.pack_into("<i",expected,offset,value)
            relocs.append(dict(offset=offset,target=symbol["name"],address=target))
        for name in metadata:
            if name in obj["sections"]:metadata[name]+=obj["sections"][name]["data"]
        start=base-text["address"];assert start>=0 and text["data"][start:start+len(expected)]==expected
        spans.append((base,base+len(expected)))
        rows.append(dict(index=index,object_sha256=sha(raw),base=base,text_bytes=len(expected),
            linked_text_sha256=sha(expected),relocations=relocs))
    assert spans==sorted(spans) and all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert exports=={name for name,row in image["symbols"].items() if row["info"]==18}
    for name,data in metadata.items():
        if data:assert image["sections"][name]["data"]==data and image["sections"][name]["flags"]==0
        else:assert name not in image["sections"]
    assert sum(len(r["relocations"]) for r in rows)==18
    return dict(bindings=rows,exports=sorted(exports),metadata_sha256={n:sha(b) for n,b in metadata.items() if b},
        all_fifteen_complete_texts_bound=True,all_metadata_preserved=True,
        only_declared_rel32_fields_changed=True,raw_transport_tls_graph_admission=False)

def loads(raw,parsed):
    rows=[]
    for row in parsed["segments"]:
        if row["type"]!=1:continue
        assert row["address"]==row["physical"] and row["flags"] in (4,5,6)
        assert 0x100000<=row["address"]<row["address"]+row["memory_bytes"]<=0x601000
        b=raw[row["offset"]:row["offset"]+row["file_bytes"]];assert len(b)==row["file_bytes"]
        rows.append(dict(address=row["address"],physical=row["physical"],memory_bytes=row["memory_bytes"],
            file_bytes=len(b),flags=row["flags"],alignment=row["alignment"],sha256=sha(b)))
    rows.sort(key=lambda r:r["address"])
    assert [r["flags"] for r in rows]==[5,6,4]
    assert all(a["address"]+a["memory_bytes"]<=b["address"] for a,b in zip(rows,rows[1:]))
    assert rows[-1]["address"]==0x600000 and rows[-1]["memory_bytes"]==rows[-1]["file_bytes"]==4096
    for sec in parsed["sections"].values():
        if not sec["flags"]&2 or not sec["size"]:continue
        owners=[r for r in parsed["segments"] if r["type"]==1 and r["address"]<=sec["address"]
            and sec["address"]+sec["size"]<=r["address"]+r["memory_bytes"]]
        assert len(owners)==1
        owner=owners[0]
        assert bool(sec["flags"]&1)==bool(owner["flags"]&2)
        if sec["flags"]&4:assert owner["flags"]&1
        if sec["type"]!=8:
            assert raw[owner["offset"]+sec["address"]-owner["address"]:
                owner["offset"]+sec["address"]-owner["address"]+sec["size"]]==sec["data"]
    return rows

def page_table_proof(raw,s):
    assert len(raw)==24576
    actual={name:q(raw,index*4096,512) for index,name in enumerate(("pml4","pdpt","pd","config_pt","user_pd","user_pt"))}
    expected={name:[0]*512 for name in actual}
    expected["pml4"][0]=s["pdpt"]|7;expected["pml4"][256]=s["pdpt"]|3
    expected["pdpt"][0]=s["pd"]|3;expected["pdpt"][1]=s["user_pd"]|7
    expected["pd"]=[i*0x200000|0x83 for i in range(512)]
    expected["pd"][3]=s["config_pt"]|3
    expected["config_pt"][0]=(1<<63)|s["protected_config"]|1
    expected["user_pd"][0]=s["user_pt"]|7
    for i,name in enumerate(("user_page","user_data","user_stack","user_fs","user_gs")):
        expected["user_pt"][i]=s[name]|(5 if i==0 else 7)|(0 if i==0 else 1<<63)
    for name in actual:
        for index,(seen,want) in enumerate(zip(actual[name],expected[name],strict=True)):
            # A is architectural on every present level. D is architectural
            # only on writable leaves; no permission or address bit is ignored.
            leaf=name in ("config_pt","user_pt") or (name=="pd" and index!=3)
            allowed=0x20 if want&1 else 0
            if leaf and want&2:allowed|=0x40
            assert seen&~allowed==want,(name,index,hex(seen),hex(want))
    by_address={s[name]:values for name,values in actual.items()}
    mappings=[]
    for pml,entry0 in enumerate(actual["pml4"]):
        if not entry0&1:continue
        base0=pml<<39
        if pml>=256:base0|=0xffff000000000000
        for pdpi,entry1 in enumerate(by_address[entry0&0x000ffffffffff000]):
            if not entry1&1:continue
            for pdi,entry2 in enumerate(by_address[entry1&0x000ffffffffff000]):
                if not entry2&1:continue
                base=base0+(pdpi<<30)+(pdi<<21)
                path=(entry0,entry1,entry2)
                leaves=[(0,entry2,0x200000)] if entry2&128 else [
                    (i,e,4096) for i,e in enumerate(by_address[entry2&0x000ffffffffff000]) if e&1]
                for pti,entry3,size in leaves:
                    levels=path if size==0x200000 else path+(entry3,)
                    mappings.append(dict(virtual=base+pti*4096,physical=entry3&0x000ffffffffff000,
                        bytes=size,user=all(v&4 for v in levels),writable=all(v&2 for v in levels),
                        executable=not any(v&(1<<63) for v in levels)))
    cfg=[r for r in mappings if r["physical"]<=0x600000<r["physical"]+r["bytes"]]
    assert sorted(r["virtual"] for r in cfg)==[0x600000,HIGH+0x600000]
    assert all(r["physical"]==0x600000 and r["bytes"]==4096 and not r["writable"]
               and not r["user"] and not r["executable"] for r in cfg)
    user=[r for r in mappings if r["user"]]
    assert [r["virtual"] for r in user]==[UC,UD,US,UF,UG]
    assert [r["physical"] for r in user]==[s[n] for n in ("user_page","user_data","user_stack","user_fs","user_gs")]
    assert [r["writable"] for r in user]==[False,True,True,True,True]
    assert [r["executable"] for r in user]==[True,False,False,False,False]
    for name,lo,n in (("sidecar",s["sidecar"],4096),("runtime",s["callback_runtime"],512),
                      ("descriptor",s["gs_descriptor"],16),("syscall-stack",s["syscall_stack"],262144)):
        overlaps=[r for r in user if max(r["physical"],lo)<min(r["physical"]+r["bytes"],lo+n)]
        assert not overlaps,name
    return dict(all_3072_entries_compared=True,complete_tables_sha256=sha(raw),mapping_count=len(mappings),
        config_aliases=cfg,all_config_aliases_supervisor_readonly_nx=True,user_mappings=user,
        no_user_alias_to_protected_config_or_roots=True,only_architectural_accessed_dirty_bits_masked=True)

def image_binding(component,raw_transport,linked,boot):
 raws=list(map(checked,original_objects(component,raw_transport)))
 bound=bind_all(raws,linked);images=(elf(linked),elf(boot));assert [p["bits"] for p in images]==[64,32]
 inventories=[loads(raw,p) for raw,p in zip((linked,boot),images,strict=True)];same(inventories[0],inventories[1])
 maps=[{name:r["value"] for name,r in p["symbols"].items()} for p in images];assert maps[0]==maps[1]
 s=maps[0];n=text_size(raws)
 allocated=[{name:(r["address"],r["size"],r["type"],r["flags"],r["data"]) for name,r in p["sections"].items() if r["flags"]&2} for p in images]
 assert allocated[0]==allocated[1]
 calls=(("tls_initialize_call_site","tls_initialize_call_return","native_disk_init_tls_callback_initialize_v3"),
  ("gs_setup_call","gs_setup_return","native_syscall_gs"),("msr_setup_call","msr_setup_return","native_syscall_setup"),
  ("enter_user_call","enter_user_return","native_enter_user"),
  ("entry_witness_call","entry_witness_return","capture_witness"),
  ("post_witness_call","post_witness_return","capture_witness"),
  ("callback_observe_call","callback_observe_return","native_disk_init_callback_observe"),
  ("tls_route_call","tls_route_return","native_disk_init_tls_callback_route_v3"),
  ("test_delegate_call","test_delegate_return",native.DELEGATE),
  ("tls_finish_call","tls_finish_return","native_disk_init_tls_callback_finish_v3"),
  ("terminal_reentry_call","terminal_reentry_return","native_disk_init_tls_callback_route_v3"))
 for p in images:
  assert p["kind"]==2 and p["entry"]==s["_start"]
  assert not any(r["size"] for r in p["sections"].values() if r["type"] in (4,9))
  for name in prelink.SECTIONS:
   if name in images[0]["sections"]:assert p["sections"][name]["data"]==images[0]["sections"][name]["data"] and p["sections"][name]["flags"]==0
  assert s["subject_text_end"]-s["subject_text_begin"]==n==s["TLS_SUBJECT_BYTES"]
  assert s["protected_config"]==0x600000 and s["protected_config_end"]==0x601000
  assert section_bytes_at(p,s["protected_config"],4096)==configuration(s)
  assert section_bytes_at(p,s["gs_descriptor"],16)==words(s["syscall_callback"],s["syscall_top"])
  assert section_bytes_at(p,s["header"],HEADER)==header(n)
  assert section_bytes_at(p,s["user_cases"],COUNT*48)==b"".join(words(*c) for c in cases())
  assert section_bytes_at(p,s["user_syscall"],2)==b"\x0f\x05" and s["user_after"]==s["user_syscall"]+2
  for begin,end,target in calls:
   assert s[end]==s[begin]+5 and section_bytes_at(p,s[begin],5)==b"\xe8"+struct.pack("<i",s[target]-s[end])
  def lea(prefix,target,at):return prefix+struct.pack("<i",s[target]-at-7)
  def args(stem,expected):
   start=s[stem+"_arguments"];assert start+len(expected)==s[stem+"_call"]
   assert section_bytes_at(p,start,len(expected))==expected
  for stem in ("tls_route","terminal_reentry","tls_finish"):
   start=s[stem+"_arguments"];value=b"\x4c\x89\xf7\xbe"+struct.pack("<I",160)
   target="callback_runtime" if stem=="tls_finish" else "protected_config";length=512 if stem=="tls_finish" else 112
   value+=lea(b"\x48\x8d\x15",target,start+len(value))+b"\xb9"+struct.pack("<I",length)
   value+=lea(b"\x4c\x8d\x05","sidecar",start+len(value))+b"\x41\xb9"+struct.pack("<I",4096);args(stem,value)
  start=s["callback_observe_arguments"];value=lea(b"\x48\x8d\x3d","callback_runtime",start)+b"\xbe"+struct.pack("<I",512)
  value+=lea(b"\x48\x8d\x15","captured_slot",start+len(value))+b"\xb9"+struct.pack("<I",8)
  value+=bytes.fromhex("4d 89 f0 49 89 e1");args("callback_observe",value)
  args("test_delegate",bytes.fromhex("4c 89 f7 be a0 00 00 00"))
  for stem,target in (("entry_witness","witness_buffer"),("post_witness","return_witness")):
   start=s[stem+"_arguments"];args(stem,lea(b"\x48\x8d\x3d",target,start)+bytes.fromhex("48 89 e6"))
  start=s["tls_initialize_arguments"];value=lea(b"\x48\x8d\x3d","protected_config",start)+b"\xbe"+struct.pack("<I",112)
  value+=lea(b"\x48\x8d\x15","sidecar",start+len(value))+b"\xb9"+struct.pack("<I",4096)
  assert start+len(value)==s["tls_initialize_call_site"] and section_bytes_at(p,start,len(value))==value
  witness=section_bytes_at(p,s["capture_witness"],s["read_hardware"]-s["capture_witness"])
  for encoded in ("0f 20 d8","0f 20 c0","0f 20 e0","9c 58","b9 00 01 00 c0 0f 32","b9 01 01 00 c0 0f 32","b9 02 01 00 c0 0f 32","b9 80 00 00 c0 0f 32"):
   assert bytes.fromhex(encoded) in witness
  assert bytes.fromhex("48 89 77 40") in witness
  assert witness.endswith(bytes.fromhex("b9 14 00 00 00 f3 48 a5 c9 c3"))
 extents={name:(s[name],4096) for name in ("pml4","pdpt","pd","config_pt","user_pd","user_pt","idt","user_data","user_stack","user_fs","user_gs","sidecar")}
 extents.update(gs_descriptor=(s["gs_descriptor"],16),callback_runtime=(s["callback_runtime"],512),captured_slot=(s["captured_slot"],8),
  boot_record=(s["boot_record"],BOOT_BYTES),initial_frame=(s["initial_frame"],160),tss=(s["tss"],104),
  callback_count=(s["callback_count"],8),failure_record=(s["failure_record"],16),records=(s["records"],COUNT*ROW),
  subject_before=(s["subject_before"],n),subject_after=(s["subject_after"],n),boot_stack=(s["boot_stack"],65536),
  fault_stack=(s["fault_stack"],16384),syscall_stack=(s["syscall_stack"],262144))
 assert s["sidecar"]%4096==0 and s["sidecar_end"]-s["sidecar"]==4096
 assert [s[name]-s["sidecar"] for name in ("witness_buffer","root_buffer","return_witness")]==[320,640,3200]
 assert s["records_end"]-s["records"]==COUNT*ROW
 assert s["page_tables"]==s["pml4"] and s["page_tables_end"]-s["page_tables"]==24576
 assert [s[x] for x in ("pml4","pdpt","pd","config_pt","user_pd","user_pt")]==list(range(s["pml4"],s["pml4"]+24576,4096))
 assert s["user_page_end"]-s["user_page"]==4096 and s["user_page"]%4096==0
 for name,length in (("boot",65536),("fault",16384),("syscall",262144)):
  assert s[name+"_top"]-s[name+"_stack"]==length and s[name+"_top"]%16==0
 sorted_extents=sorted(extents.values());assert all(a+n<=b for (a,n),(b,_) in zip(sorted_extents,sorted_extents[1:]))
 for name,(address,length) in extents.items():
  assert 0x100000<=address<address+length<0x5df000
  assert sum(r["flags"]==6 and r["address"]<=address and address+length<=r["address"]+r["memory_bytes"] for r in inventories[0])==1,name
 assert s["fixture_functions_start"]<=s["syscall_callback"]<s["fixture_functions_end"]<=s["subject_text_begin"]
 return dict(symbols=s,subject_bytes=n,subject_sha256=sha(section_bytes_at(images[0],s["subject_text_begin"],n)),
  complete_subject_binding=bound,loads=inventories[0],allocated_sections_equal=True,symbols_equal=True,metadata_equal=True,
  fixed_roots={k:dict(address=a,bytes=n) for k,(a,n) in extents.items()},config_image_sha256=sha(configuration(s)),
  protected_config_physical=0x600000,actual_capture_is_qualified_native_lstar=True,assembly_frame_rax_publication=False,
  fixed_config_runtime_sidecar_argument_bytes=True,fixed_caller_rsp_argument_bytes=True,test_delegate_is_generic_syscall_implementation=False)

def measure_stack(component,linked,decoder):
    parsed=elf(linked);s={n:r["value"] for n,r in parsed["symbols"].items()}
    regions=((s["fixture_functions_start"],s["fixture_functions_end"]),(s["subject_text_begin"],s["subject_text_end"]))
    ins={}
    for lo,hi in regions:ins.update(stack.decode(section_bytes_at(parsed,lo,hi-lo),lo,decoder))
    analyzer=stack.Analyzer(ins,regions,s,-1,65536)
    exports={name:analyzer.function(s[name])["bytes"] for name in native.EXPORTS}
    assert exports=={n:r["export_stack_bytes"] for n,r in component["stack"]["exports"].items()}
    callback=analyzer.function(s["syscall_callback"])
    setup=analyzer.function(s["prepare_task"])
    assert callback["return_sites"]==1 and not analyzer.handoff_sites
    targets={s[name] for name in ("native_disk_init_callback_observe","native_disk_init_tls_callback_route_v3","native_disk_init_tls_callback_finish_v3",native.DELEGATE)}
    assert {r["address"] for r in callback["calls"] if r["target"] in targets}=={s[name] for name in ("callback_observe_call","tls_route_call","tls_finish_call","test_delegate_call","terminal_reentry_call")}
    policy=stack.load_policy();assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    # Exact qualified capture allocates 160 bytes before CALL. Its terminal
    # guard and indirect descriptor call are separately fixed by original lock.
    max_callback=160+8+callback["bytes"];max_boot=8+setup["bytes"]
    callback_required=max_callback*3+4096;boot_required=max_boot*3+4096
    assert max(callback_required,boot_required)<=65536 and callback_required<=262144
    return dict(status="PASS",exports=exports,capture_frame_bytes=160,capture_call_return_bytes=8,
        callback_frame_bytes=56,callback_maximum_bytes=max_callback,boot_maximum_bytes=max_boot,
        callback_required_stack_bytes=callback_required,boot_required_stack_bytes=boot_required,
        required_stack_bytes=max(callback_required,boot_required),fixed_boot_stack_bytes=65536,
        fixed_syscall_stack_bytes=262144,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        raw_indirect_target_bound_by_protected_descriptor=True,raw_transport_uses_original_qualification=True,
        generic_indirect_analysis_claimed=False,interrupt_or_nmi_stack_claimed=False,
        functions=[dict(r) for _,r in sorted(analyzer.functions.items())],
        reachable_instructions=len(analyzer.decoded_reachable),trap_sites=sorted(analyzer.trap_sites),
        checker=identity(stack.__file__),policy=identity(stack.POLICY),decoder=identity(decoder))

def initial_runtime():
 raw=bytearray((0x29+29*i)&255 for i in range(512))
 for at,value in ((16,11),(32,0),(40,0),(184,0),(192,0),(200,0)):put(raw,at,value)
 return bytes(raw)
def initialize_model(config):
 status,state=model.initialize_prepare(config,bytes(4096));assert status==0
 status,after,hardware,applied=owner_model.prediction(bytes(32)+state[640:1664]+bytes(64),[0,0,0,0,0],0,1024)
 assert status==0 and hardware==[0,0,0,0,0] and not applied
 result=bytearray(state);result[640:1664]=after[32:1056]
 status,state=model.initialize_finish(config,bytes(result),status);assert status==0
 return state
def frame_for(s,case):
 frame=bytearray(original.frame_for(s,case));put(frame,144,USER_RSP);return bytes(frame)
def witness(s,frame,hardware,generation):
 return words(1,s["pml4"],hardware[2],hardware[1],hardware[0],hardware[3],hardware[4],
  s["syscall_top"]-160,s["syscall_top"]-224,0x46,generation,0,0x80010011,0x20,0xd01,0)+frame
def test_delegate(frame):
 number=q(frame,112)[0]&0xffffffff
 if number==60:return 16,frame
 result=bytearray(frame);put(result,112,11 if number==39 else MASK-37);return 0,bytes(result)
def user_row(case,frame):
 fs,gs=case[3:5];markers={UF+64:0xf5f5000000000040,UF+128:0xf5f5000000000080,UF+512:0xf5f5000000000200,UG+96:0x9595000000000060,UG+256:0x9595000000000100}
 assert (not fs or fs in markers) and (not gs or gs in markers)
 return frame[:120]+words(USER_RSP,514,markers.get(fs,0),markers.get(gs,0),0,0,0,0,0)

def compare_capture(raw,binding,subject_text):
 n=len(subject_text);assert n==binding["subject_bytes"]
 assert len(raw)==HEADER+COUNT*ROW+BOOT_BYTES+4096+24576+4096+2*n
 assert raw[:HEADER]==header(n);at=HEADER+COUNT*ROW
 boot=raw[at:at+BOOT_BYTES];at+=BOOT_BYTES
 cfg=raw[at:at+4096];at+=4096;tables=raw[at:at+24576];at+=24576
 user=raw[at:at+4096];at+=4096
 assert raw[at:at+n]==raw[at+n:]==subject_text
 s=binding["symbols"];assert cfg==configuration(s);proof=page_table_proof(tables,s)
 current=initialize_model(cfg[:112]);runtime=initial_runtime()
 assert boot[256:4352]==bytes(4096) and boot[4352:8448]==current and boot[8448:8960]==runtime
 initial_frame=bytearray(160);put(initial_frame,120,UC,67,514,USER_RSP,59)
 assert boot[8960:9120]==initial_frame and boot[9120:]==bytes(96)
 values=q(boot,0,32);assert values[:4]==[0,0,0,0]
 for start in (4,12):assert values[start:start+8]==[0,0,0,0,0,0x46,24,s["boot_top"]-16]
 assert values[20:]==[0x0030000800000000,0x47700,HIGH+s["native_syscall_capture"],0xd01,0x80010011,0x20,s["pml4"],s["gs_descriptor"],s["protected_config"],s["initial_frame"],s["callback_runtime"],s["sidecar"]]
 hardware=[0,0,s["gs_descriptor"],0,0];generation=0;rows=[];user_expected=bytearray(4096);returned=[]
 put(user_expected,0,RETURNS)
 for index,case in enumerate(cases()):
  offset=HEADER+index*ROW;row=raw[offset:offset+ROW];v=q(row,0,48)
  frame=frame_for(s,case);frame_address=s["syscall_top"]-160;rsp=s["syscall_top"]-224
  assert v[:4]==[index,frame_address,rsp,0] and v[8:11]==list(case[:3])
  assert v[11:14]==[0 if index==0 else frame_address,frame_address,generation]
  registers=[index,s["syscall_top"]-176,0x4444000040404040,0x3333000030303030,frame_address,s["records"]+index*ROW]
  assert v[16:22]==v[22:28]==v[28:34]==registers and v[42:]==[0]*6
  assert row[384:448]==words(*hardware,0x46,8,rsp)
  assert row[576:1088]==runtime and row[23104:23264]==frame
  observed=bytearray(runtime)
  for pos,value in ((16,12),(32,index+1),(184,rsp),(192,frame_address)):put(observed,pos,value)
  observed=bytes(observed);assert row[1088:1600]==observed
  captured=bytearray(current);captured[320:608]=witness(s,frame,hardware,generation)
  assert row[2624:6720]==captured,("entry sidecar",index)
  status,routing=model.enter(frame,cfg[:112],bytes(captured));assert status==0
  code,changed,following,applied=original.frame_prediction(frame,routing[256:320],routing[640:1920],hardware)
  after=bytearray(routing);after[640:1920]=changed[2]
  route,routed=model.route_finish(changed[0],bytes(after),code);assert route==code==v[4] and route in (0,1)
  assert row[6720:10816]==routed and row[23264:23424]==changed[0],("route bytes",index)
  next_generation=generation+int(applied)
  assert q(routed,680)[0]==q(routed,960)[0]==next_generation and v[14:16]==[next_generation,3]
  assert row[448:512]==words(*following,0x46,8,rsp) and following[2:]==[s["gs_descriptor"],0,0]
  before_finish=bytearray(routed);bridge=0;bridged=changed[0]
  if route==1:
   bridge,bridged=test_delegate(changed[0]);put(before_finish,48,bridge);assert v[5]==bridge
  else:assert v[5]==model.code(-115)
  before_finish[3200:3488]=witness(s,bridged,following,next_generation)
  assert row[10816:14912]==before_finish and row[23424:23584]==bridged,("return capture",index)
  status,finishing=model.return_prepare(bridged,observed,bytes(before_finish));assert status==0
  next_runtime=model.expected_runtime(bridged,finishing)
  temp=bytearray(finishing);put(temp,72,bridge)
  status,finished=model.return_finish(bridged,next_runtime,bytes(temp));assert status==v[6]==bridge
  assert row[1600:2112]==next_runtime and row[2112:2624]==next_runtime
  assert row[14912:19008]==row[19008:23104]==finished
  assert row[23584:23744]==row[23744:23904]==bridged and row[23904:]==bytes(32)
  assert row[512:576]==row[272:336]==words(*following,0x46,8,rsp)
  assert q(finished,24)[0]==index+1
  if index<RETURNS:
   assert bridge==0 and v[7]==model.code(-115) and q(finished,16)[0]==1
   returned_row=user_row(case,bridged);assert len(returned_row)==192
   returned.append(returned_row);user_expected[1024+index*192:1024+(index+1)*192]=returned_row
  else:
   assert route==1 and bridge==16 and q(finished,16)[0]==5
   refusal,unchanged=model.enter(bridged,cfg[:112],finished)
   assert refusal==v[7]==model.code(-108) and unchanged==finished
  rows.append(dict(ordinal=index,number=case[0],option=case[1],desired=case[2],route_return=route,
   test_delegate_return=None if route==0 else bridge,finish_return=bridge,terminal_reentry_return=None if index<RETURNS else v[7],
   linux_return=q(bridged,112)[0],generation_before=generation,generation_after=next_generation,applied=applied,
   entry_serial=index+1,fs_before=hardware[0],fs_after=following[0],user_gs_before=hardware[1],user_gs_after=following[1],
   active_kernel_gs=following[2],cr3=s["pml4"],raw_frame=frame_address,callback_rsp=rsp,actual_user_return=index<RETURNS,
   complete_record_sha256=sha(row),complete_frame_before_sha256=sha(frame),complete_frame_after_sha256=sha(bridged)))
  current=finished;runtime=next_runtime;hardware=list(following);generation=next_generation
 user_expected[128:320]=returned[-1];assert user==bytes(user_expected),"independent full CPL3 register/TLS return model"
 assert generation==8 and sum(r["applied"] for r in rows)==8
 assert q(current,16)[0]==5 and q(current,24)[0]==15 and q(runtime,16)[0]==12 and q(runtime,32)[0]==15 and q(runtime,40)[0]==14
 assert rows[0]["option"]==SET_GS and rows[1]["number"]==39 and rows[1]["user_gs_before"]==UG+96
 counters=dict(actual_syscalls=COUNT,actual_user_returns=RETURNS,callback_observations=COUNT,callback_route_calls=COUNT+1,
  callback_finish_calls=COUNT,terminal_cpl0_reentry_refusals=1,test_only_delegations=5,test_only_terminal_delegations=1,
  applied_sets=8,set_fs_applied=4,set_gs_applied=4,linux_range_denials=2,owner_generation_advances=8,entry_serial_advances=15,
  same_base_applied=1,selected_zero_applied=2,high_number_and_option_applied=1,
  actual_legal_fs_reads=sum(bool(c[3]) for c in cases()[:RETURNS]),actual_legal_gs_reads=sum(bool(c[4]) for c in cases()[:RETURNS]),
  complete_sidecar_bytes=(5*COUNT+2)*4096,complete_runtime_bytes=(4*COUNT+1)*512,complete_frame_bytes=(5*COUNT+1)*160,
  captured_hardware_states=4*COUNT+2,read_only_config_pages=1,complete_page_table_entries=3072,complete_user_observation_bytes=4096)
 return dict(**counters,rows=rows,page_table_proof=proof,protected_config_sha256=sha(cfg),boot_record_sha256=sha(boot),
  complete_user_page_sha256=sha(user),complete_subject_before_sha256=sha(raw[at:at+n]),complete_subject_after_sha256=sha(raw[at+n:]),
  all_actual_frames_match_independent_user_program_model=True,all_actual_user_returns_match_independent_return_model=True,
  all_current_cr3_and_active_kernel_gs_match_protected_config=True,
  final_owner_generation=generation,final_entry_serial=15,final_sidecar_phase=5,final_runtime_phase=12,
  config_origin="fixed-loader-image-supervisor-ro-nx-all-aliases-cr0-wp",complete_process_exit_qualified=False,
  terminal_reentry_is_separate_cpl0_call=True,no_additional_subject_calls=True)

def totals(cases_rows):
    keys=[name for name,value in cases_rows[0]["observations"].items() if type(value) is int and not name.startswith("final_")]
    return {name:sum(case["observations"][name] for case in cases_rows) for name in keys}

def negative_controls(capture,binding,subject_text,component,raw_transport,linked,boot):
 cfg=HEADER+COUNT*ROW+BOOT_BYTES;tables=cfg+4096;user=tables+24576;text=user+4096
 changes=[("capture-magic",0,1),("protected-task",cfg+16,1),("protected-cr3",cfg+48,1),
  ("entry-cr3",HEADER+2624+328,1),("entry-active-gs",HEADER+2624+336,1),
  ("entry-kernel-if",HEADER+2624+393,2),("entry-generation",HEADER+2624+400,1),("entry-cr0-wp",HEADER+2624+418,1),
  ("owner-generation",HEADER+2624+680,1),("route-frozen-work",HEADER+6720+1920,1),
  ("route-nonrax-frame",HEADER+23264,1),("return-cr3",HEADER+10816+3208,1),
  ("return-active-gs",HEADER+10816+3216,1),("bridge-high-half",HEADER+10816+52,1),
  ("dispatch-high-half",HEADER+52,1),("finish-runtime-spare",HEADER+1600,1),
  ("finish-state-spare",HEADER+14912+4000,1),("finished-frame",HEADER+23584+112,1),
  ("actual-frame-rip",HEADER+23104+120,1),("actual-frame-rsp",HEADER+23104+144,1),
  ("callee-register",HEADER+176,1),("nontls-current-cr3",HEADER+ROW+2624+328,1),
  ("nontls-ready-phase",HEADER+ROW+2624+16,1),("nontls-hardware-gs",HEADER+ROW+400,1),
  ("terminal-reentry-result",HEADER+14*ROW+56,1),("terminal-reentry-state",HEADER+14*ROW+19008+16,1),
  ("terminal-reentry-hardware",HEADER+14*ROW+288,1),("config-writable",tables+3*4096,2),
  ("config-user",tables+3*4096,4),("config-executable",tables+3*4096+7,128),
  ("readonly-config-dirty",tables+3*4096,64),("readonly-user-code-dirty",tables+5*4096,64),
  ("huge-config-alias",tables+2*4096+24,128),("high-alias-user",tables+256*8,4),
  ("user-return-counter",user,1),("user-fs-read",user+1024+2*192+136,1),
  ("user-gs-read",user+1024+144,1),("returned-user-gpr",user+1024+112,1),("loaded-subject",text,1)]
 rows=[]
 for name,offset,bit in changes:
  changed=bytearray(capture);changed[offset]^=bit
  try:compare_capture(bytes(changed),binding,subject_text)
  except (AssertionError,ValueError,KeyError,struct.error):pass
  else:raise AssertionError("saved observation corruption accepted: "+name)
  rows.append(dict(name=name,kind="saved-observation",offset=offset,xor=bit,original_sha256=sha(capture),changed_sha256=sha(changed),rejected=True))
 p=elf(linked);s=binding["symbols"]
 for name,address in (("entry-witness-rsp-argument",s["entry_witness_arguments"]+7),("route-config-argument",s["tls_route_arguments"]+11),
  ("raw-capture-instruction",s["native_syscall_capture"]),("protected-image-version",s["protected_config"]+8),
  ("descriptor-stack",s["gs_descriptor"]+8)):
  section=next(v for v in p["sections"].values() if v["type"]!=8 and v["address"]<=address<v["address"]+v["size"] and v["flags"]&2)
  offset=section["offset"]+address-section["address"];changed=bytearray(linked);changed[offset]^=1
  try:image_binding(component,raw_transport,bytes(changed),boot)
  except (AssertionError,ValueError,KeyError,struct.error):pass
  else:raise AssertionError("saved image corruption accepted: "+name)
  rows.append(dict(name=name,kind="saved-image",offset=offset,xor=1,original_sha256=sha(linked),changed_sha256=sha(changed),rejected=True))
 assert len(rows)==44 and len({r["name"] for r in rows})==44
 return dict(status="PASS",negative_controls=len(rows),rows=rows,host_subject_calls=0,guest_executions=0,hardware_fault_probes=0,saved_copies_only=True)

def verify_admission(report,component,raw_transport):
    files=report["admission_files"]
    for row in files.values():checked(row)
    raws=[checked(component["objects"][role]) for role in native.ROLES]
    a=report["admission"]
    assert a["object_roles"]==list(native.ROLES) and a["object_sha256"]==[sha(r) for r in raws]
    assert a["seals"]==15 and a["original_objects_sealed_before_gate_and_link"] is True
    assert checked(files["objects.bundle"])==prelink.bundle(raws)
    assert prelink.inspect_order(raws,checked(files["gate-output.bin"]))==a["graph"]==component["linked"]["graph"]
    lock=json.loads(prelink.LOCK.read_bytes())
    assert checked(files["gate.hepta"])==prelink.SOURCE.read_bytes()
    obj=checked(files["gate.o"]);assert checked(files["gate.stdout"])==obj and not checked(files["gate.stderr"])
    assert sha(obj)==lock["object_sha256"]
    text=native.elf(obj)["sections"][".text"]["data"];assert sha(text)==lock["text_sha256"]
    assert native.elf(checked(files["gate.so"]))["sections"][".text"]["data"]==text
    for field in ("source_sha256","object_sha256","compiler_sha256"):assert a["gate"][field]==lock[field]
    assert a["gate"]["lock_sha256"]==sha(prelink.LOCK.read_bytes())
    rt=report["raw_transport_sealing"]
    assert rt==dict(seals=15,objects=[raw_transport["modules"][role]["object"]
        for role,_,_,_ in transport.SPECS],all_original_bytes_reread=True,tls_gate_admission_claimed=False)

def build(output,*,native_report,transport_report,qemu,qemu_binary):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),**SCOPE,commands=[],cases=[])
    def run(label,argv,expected=0,pass_fds=(),timeout=90):
        argv=list(map(str,argv));stem=output/"commands"/label;stem.parent.mkdir(parents=True,exist_ok=True)
        row=dict(label=label,argv=argv,expected_returncode=expected);report["commands"].append(row)
        result=subprocess.run(argv,cwd=ROOT,env=dict(os.environ,LC_ALL="C"),pass_fds=pass_fds,
            capture_output=True,timeout=timeout)
        stem.with_suffix(".stdout").write_bytes(result.stdout);stem.with_suffix(".stderr").write_bytes(result.stderr)
        row.update(returncode=result.returncode,stdout=identity(stem.with_suffix(".stdout")),
            stderr=identity(stem.with_suffix(".stderr")));write_json(stem.with_suffix(".json"),row)
        assert result.returncode==expected,(label,result.returncode,result.stderr[-2000:],result.stdout[:80].hex())
        assert not result.stderr,(label,result.stderr)
        if label in ("assemble","link","convert"):assert not result.stdout
        return row
    try:
        component=native.verify(json.loads(Path(native_report).read_bytes()))
        raw_transport=transport.verify(json.loads(Path(transport_report).read_bytes()))
        for name,path in (("native",native_report),("transport",transport_report)):
            report[name+"_report"]=identity(path);saved=output/(name+"-report.json")
            saved.write_bytes(checked(report[name+"_report"]));report["saved_"+name+"_report"]=identity(saved)
        report["source_inputs"]=snapshot(output)
        tools={name:harness.executable(name) for name in ("as","ld","objcopy","objdump")}
        report["tools"]={name:identity(p) for name,p in tools.items()}
        qemu=harness.executable(qemu);binary=harness.executable(qemu_binary)
        assert sha(binary.read_bytes())==harness.QEMU_SHA256 and binary.read_bytes().startswith(b"\x7fELF")
        version=run("qemu-version",[qemu,"--version"]);version_text=checked(version["stdout"]).decode()
        assert "10.0.13" in version_text
        report["qemu"]=dict(invoker=identity(qemu),binary=identity(binary),version=version_text)
        raw_ids=original_objects(component,raw_transport);raws=list(map(checked,raw_ids));n=text_size(raws)
        observer,linked,boot=(output/name for name in ("observer.o","guest64.elf","guest32.elf"))
        run("assemble",[tools["as"],"--64","--defsym","TLS_SUBJECT_BYTES="+str(n),"-o",observer,BOOT])
        observed=elf(observer.read_bytes())
        assert {name for name,r in observed["symbols"].items() if r["section"]==0}=={
            "native_disk_init_tls_callback_initialize_v3","native_disk_init_callback_observe",
            "native_disk_init_tls_callback_route_v3","native_disk_init_tls_callback_finish_v3",native.DELEGATE,
            "native_syscall_gs","native_syscall_setup","native_syscall_capture","native_enter_user","subject_text_begin"}
        tls=[component["objects"][role] for role in native.ROLES]
        raw_ids=[raw_transport["modules"][role]["object"] for role,_,_,_ in transport.SPECS]
        with prelink.admitted_objects(output/"admission",[r["path"] for r in tls],
            [r["sha256"] for r in tls],component["core_compiler"]["path"]) as admitted:
            with prelink.sealed_objects([Path(r["path"]) for r in raw_ids],[r["sha256"] for r in raw_ids]) as sealed:
                assert admitted["inventory"]==component["linked"]["graph"] and admitted["seals"]==sealed["seals"]==15
                run("link",[tools["ld"],"-nostdlib","--no-undefined","-z","noexecstack","-z","max-page-size=0x1000",
                    "-T",LINKER,"-o",linked,observer,*admitted["paths"],*sealed["paths"]],
                    pass_fds=tuple(admitted["descriptors"])+tuple(sealed["descriptors"]))
                prelink.verify_originals([Path(r["path"]) for r in raw_ids],sealed["payloads"])
        report["admission"]=dict(gate=admitted["gate"],graph=admitted["inventory"],seals=admitted["seals"],
            object_roles=list(native.ROLES),object_sha256=[r["sha256"] for r in tls],
            original_objects_sealed_before_gate_and_link=True)
        report["raw_transport_sealing"]=dict(seals=15,objects=raw_ids,all_original_bytes_reread=True,tls_gate_admission_claimed=False)
        report["admission_files"]={p.name:identity(p) for p in sorted((output/"admission").iterdir()) if p.is_file()}
        run("convert",[tools["objcopy"],"-O","elf32-i386",linked,boot])
        report["observer_object"],report["linked_image"],report["boot_image"]=map(identity,(observer,linked,boot))
        binding=image_binding(component,raw_transport,linked.read_bytes(),boot.read_bytes());report["image_binding"]=binding
        report["guest_stack"]=measure_stack(component,linked.read_bytes(),tools["objdump"])
        parsed=elf(linked.read_bytes());subject=section_bytes_at(parsed,binding["symbols"]["subject_text_begin"],n)
        for machine in MACHINES:
            command=run(machine,harness.qemu_command(qemu,machine,boot),expected=33)
            observation=compare_capture(checked(command["stdout"]),binding,subject)
            report["cases"].append(dict(machine=machine,status="PASS",command_label=machine,
                capture=command["stdout"],observations=observation))
        report["controls"]=negative_controls(checked(report["cases"][0]["capture"]),binding,subject,
            component,raw_transport,linked.read_bytes(),boot.read_bytes())
        report.update(totals=totals(report["cases"]),guest_executions=2,native_gate_calls=1,
            additional_subject_compilations=0,additional_subject_calls_during_replay=0,
            actual_cpl3_callback_capture_return_subset_qualified=True,protected_single_retained_task_binding_qualified=True,
            raw_transport_qualified_separately_from_tls_graph=True,owner_generation_retained_across_syscalls=True,
            non_hia_boot_observer_and_stimulus_retained=True)
        reread(report["source_inputs"]);verify_admission(report,component,raw_transport)
        assert native.verify(json.loads(checked(report["native_report"])))==component
        assert transport.verify(json.loads(checked(report["transport_report"])))==raw_transport
        for row in report["tools"].values():checked(row)
        checked(report["qemu"]["invoker"]);checked(report["qemu"]["binary"])
        inventory={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file()}
        write_json(output/"artifacts.json",inventory)
        report.update(status="PASS",artifacts=identity(output/"artifacts.json"),artifact_files_reread=len(inventory))
        write_json(output/"report.json",report);verify(output/"report.json");return report
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));write_json(output/"report.json",report);raise

def verify(path):
    path=Path(path).resolve();original=path.read_bytes();r=json.loads(original)
    assert r["schema"]==SCHEMA and r["status"]=="PASS" and r["output"]==str(path.parent)
    for name,value in SCOPE.items():assert type(r[name]) is type(value) and r[name]==value
    component=native.verify(json.loads(checked(r["native_report"])))
    raw_transport=transport.verify(json.loads(checked(r["transport_report"])))
    for name in ("native","transport"):assert checked(r[name+"_report"])==checked(r["saved_"+name+"_report"])
    reread(r["source_inputs"]);verify_admission(r,component,raw_transport)
    assert set(r["tools"])=={"as","ld","objcopy","objdump"}
    for row in r["tools"].values():checked(row)
    checked(r["qemu"]["invoker"]);binary=checked(r["qemu"]["binary"])
    assert sha(binary)==harness.QEMU_SHA256 and binary.startswith(b"\x7fELF") and "10.0.13" in r["qemu"]["version"]
    checked(r["observer_object"]);linked,boot=checked(r["linked_image"]),checked(r["boot_image"])
    binding=image_binding(component,raw_transport,linked,boot);assert binding==r["image_binding"]
    same(r["guest_stack"],measure_stack(component,linked,r["tools"]["objdump"]["path"]))
    commands={row["label"]:row for row in r["commands"]}
    assert list(commands)==["qemu-version","assemble","link","convert",*MACHINES]
    for row in commands.values():
        assert row["returncode"]==row["expected_returncode"];checked(row["stdout"]);assert not checked(row["stderr"])
    assert commands["qemu-version"]["argv"]==[r["qemu"]["invoker"]["path"],"--version"]
    assert checked(commands["qemu-version"]["stdout"]).decode()==r["qemu"]["version"]
    n=binding["subject_bytes"]
    assert commands["assemble"]["argv"]==[r["tools"]["as"]["path"],"--64","--defsym",
        "TLS_SUBJECT_BYTES="+str(n),"-o",r["observer_object"]["path"],str(BOOT)]
    prefix=[r["tools"]["ld"]["path"],"-nostdlib","--no-undefined","-z","noexecstack","-z","max-page-size=0x1000",
        "-T",str(LINKER),"-o",r["linked_image"]["path"],r["observer_object"]["path"]]
    argv=commands["link"]["argv"];assert argv[:len(prefix)]==prefix and len(argv)==len(prefix)+15
    handles=argv[len(prefix):];assert len(set(handles))==15 and all(v.startswith("/proc/self/fd/") and v[14:].isdecimal() for v in handles)
    assert commands["convert"]["argv"]==[r["tools"]["objcopy"]["path"],"-O","elf32-i386",r["linked_image"]["path"],r["boot_image"]["path"]]
    for name in ("assemble","link","convert"):
        assert commands[name]["expected_returncode"]==0 and not checked(commands[name]["stdout"])
    subject=section_bytes_at(elf(linked),binding["symbols"]["subject_text_begin"],n)
    assert [case["machine"] for case in r["cases"]]==list(MACHINES)
    for case in r["cases"]:
        assert case["status"]=="PASS" and case["command_label"]==case["machine"]
        command=commands[case["machine"]];assert command["expected_returncode"]==33
        assert command["argv"]==harness.qemu_command(r["qemu"]["invoker"]["path"],case["machine"],r["boot_image"]["path"])
        assert case["capture"]==command["stdout"]
        same(case["observations"],compare_capture(checked(case["capture"]),binding,subject))
    same(r["controls"],negative_controls(checked(r["cases"][0]["capture"]),binding,subject,component,raw_transport,linked,boot))
    same(r["totals"],totals(r["cases"]));same([r["guest_executions"],r["native_gate_calls"]],[2,1])
    assert r["additional_subject_compilations"]==r["additional_subject_calls_during_replay"]==0
    for name in ("actual_cpl3_callback_capture_return_subset_qualified","protected_single_retained_task_binding_qualified",
        "raw_transport_qualified_separately_from_tls_graph","owner_generation_retained_across_syscalls",
        "non_hia_boot_observer_and_stimulus_retained"):assert r[name] is True
    inventory=json.loads(checked(r["artifacts"]))
    names={str(p.relative_to(path.parent)) for p in path.parent.rglob("*") if p.is_file() and p not in (path,path.parent/"artifacts.json")}
    assert set(inventory)==names and len(inventory)==r["artifact_files_reread"]
    for name,row in inventory.items():assert identity(path.parent/name)==row
    assert path.read_bytes()==original
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("native-report","transport-report","qemu","qemu-binary","output","verify"):p.add_argument("--"+name,type=Path)
    a=p.parse_args()
    if a.verify:r=verify(a.verify)
    else:
        assert a.native_report and a.transport_report and a.qemu and a.qemu_binary and a.output
        r=build(a.output,native_report=a.native_report,transport_report=a.transport_report,qemu=a.qemu,qemu_binary=a.qemu_binary)
    print(json.dumps(dict(status=r["status"],guest_executions=r["guest_executions"],
        required_stack_bytes=r["guest_stack"]["required_stack_bytes"],**r["totals"]),sort_keys=True))
if __name__=="__main__":main()
