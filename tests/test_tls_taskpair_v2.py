#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPL3 retained pair: protected dual CR3, nonzero TLS restore and return."""
from __future__ import annotations
import argparse,ast,json,os,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS pair qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import default_task_tls_authority_v2_build_support as native
import tls_taskpair_transport_v2_build_support as transport
import default_task_tls_authority_v2_oracle as authority_model
import tls_taskpair_transfer_v2_oracle as transfer_model
import test_disk_init_tls_capture as common
import test_x86_tls_set_commit_normal as harness
from virtio_blk_legacy_support import elf,section_bytes_at
prelink=native.restore.frame.original.prelink
stack=native.restore.frame.original.stack
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
BOOT=ROOT/"tests/fixtures/tls_taskpair_v2.S"
LINKER=ROOT/"tests/fixtures/tls_taskpair_v2.ld"
DOC=ROOT/"docs/native-tls-taskpair-cpl3-v2.md"
SCHEMA="heptakernel.tls-taskpair-cpl3-v2.v1"
MACHINES=("pc","q35")
COUNT,ROW,HEADER,ALLOCATION=16,32768,136,9936
BEFORE,AFTER,RAW_BEFORE,RAW_AFTER,RESTORED,OBSERVED,AFTER_WITNESS,RETURN_FRAME=512,10448,20384,20544,20704,24288,27872,28000
HIGH,UC,US,UD,UF,UG=0xffff800000000000,0x40000000,0x40002000,0x40004000,0x40005000,0x40006000
ROOTS=(("authority",1408),("owner0",1280),("owner1",1280),("transfer_state",3584),
       ("authority_witness",1520),("transfer_witness",128),("binding_buffer",64))
TABLES=("pml40","pdpt0","pd","config_pt","user_pd0","user_pt0","pml41","pdpt1","user_pd1","user_pt1")
ORDER=((0,0),(0,1),(0,2),(1,0),(1,1),(1,2),(0,3),(0,4),(1,3),(1,4),(0,5),(0,6),(1,5),(1,6),(0,7),(1,7))
SCOPE=dict(host_subject_calls=0,host_privileged_calls=0,subject_loaded_in_host=False,
 instruction_bytes_rewritten=False,synthetic_syscall_input=False,default_runtime_connected=False,
 default_runtime_101_selected=False,full_default_matrix_qualified=False,
 arbitrary_task_authority_proved=False,standalone_binding_authenticates_origin=False,
 migration_qualified=False,interrupt_delivery_qualified=False,nmi_or_nested_entry_qualified=False,
 postwrite_mismatch_recovery_qualified=False,arbitrary_user_tls_mutation_qualified=False,
 production_hardware_qualified=False,full_linux_set_semantics=False,runtime_qualified=False,
 full_linux_acceptance="HOLD")
def words(*values):return struct.pack("<"+"Q"*len(values),*(value&MASK for value in values))
def q(raw,at=0,count=1):return list(struct.unpack_from("<"+"Q"*count,raw,at))
def put(raw,at,*values):raw[at:at+8*len(values)]=words(*values)
def cases(slot):
 fs,gs=(UF+64,UG+96) if slot==0 else (UF+128,UG+256)
 next_fs,next_gs=(UF+512,UG+512) if slot==0 else (UF+768,UG+768)
 return [(158,4097,gs,0,gs,0),(158,4098,fs,fs,gs,0),(24,0,0,fs,gs,0),
  (158,4098,next_fs,next_fs,gs,0),(24,0,0,next_fs,gs,0),
  (158,4097,next_gs,next_fs,next_gs,0),(24,0,0,next_fs,next_gs,0),
  (24 if slot==0 else 0x7fffffff,0,0,next_fs,next_gs,0)]
def header(n):
 return b"HTLPAIR2"+words(2,COUNT,ROW,ALLOCATION,1408,3584,1280,n,24576,40960,4096,8192,UC,7,15,14)
def configuration(s):
 c=words(authority_model.old.CONFIG_MAGIC,1,11,101,22,202,s["pml40"],s["pml41"],
  US+4096,US+4096,UC,UC,UD,UD+256,UC,UC+4096)
 c+=words(s["authority"],s["parent_context"],s["child_context"],s["gs_descriptor"],s["syscall_stack"],s["syscall_top"],
  s["irq_stack"],s["irq_top"],s["fault_stack"],s["fault_top"],s["tss"],32,s["user_data0"],s["user_data0"],1,0)
 c+=words(transfer_model.CMAGIC,2,11,101,301,22,202,402,s["pml40"],s["pml41"],
  s["gs_descriptor"],s["syscall_top"],s["irq_top"],s["fault_top"],32,0)
 return c+bytes(4096-len(c))
def checked(row):
    assert identity(row["path"])==row
    return Path(row["path"]).read_bytes()

def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")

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
    """Eleven admitted objects and five separately qualified whole terminals."""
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
    assert sum(len(r["relocations"]) for r in rows)==21
    return dict(bindings=rows,exports=sorted(exports),metadata_sha256={n:sha(b) for n,b in metadata.items() if b},
        all_sixteen_complete_texts_bound=True,all_metadata_preserved=True,
        only_declared_graph_rel32_fields_changed=True,raw_transport_tls_graph_admission=False)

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


def bind_observer(observer,linked):
 """Bind every allocated assembler byte, allowing only its ELF relocations."""
 original=native.elf(observer);final=elf(linked)
 bases={}
 for name,sec in original["sections"].items():
  if sec["flags"]&2:
   target=".text" if name==".text.boot" else name
   assert target in final["sections"];bases[sec["index"]]=final["sections"][target]["address"]
 result=[]
 for name,sec in original["sections"].items():
  if not sec["flags"]&2 or not sec["size"]:continue
  base=bases[sec["index"]]
  if sec["type"]==8:
   assert name==".bss" and final["sections"][name]["size"]==sec["size"]
   result.append(dict(section=name,address=base,bytes=sec["size"],nobits=True));continue
  data=bytearray(sec["data"]);relocs=[]
  for offset,info,addend in struct.iter_unpack("<QQq",original["sections"].get(".rela"+name,dict(data=b""))["data"]):
   symbol=original["records"][info>>32];kind=info&0xffffffff
   if symbol["section"]==0:value=final["symbols"][symbol["name"]]["value"]
   elif symbol["section"]==0xfff1:value=symbol["value"]
   else:value=bases[symbol["section"]]+symbol["value"]
   value+=addend
   if kind in (2,4):value-=base+offset
   fmt={1:"<Q",2:"<i",4:"<i",10:"<I",11:"<i"}[kind]
   struct.pack_into(fmt,data,offset,value)
   relocs.append(dict(offset=offset,type=kind,symbol=symbol["name"],value=value))
  assert section_bytes_at(final,base,len(data))==data,name
  result.append(dict(section=name,address=base,bytes=len(data),sha256=sha(data),relocations=relocs))
 return dict(allocated_sections=result,complete_allocated_assembler_bytes_bound=True)

def image_binding(component,raw_transport,linked,boot,observer):
 raws=list(map(checked,original_objects(component,raw_transport)));bound=bind_all(raws,linked)
 observer_binding=bind_observer(observer,linked)
 images=(elf(linked),elf(boot));assert [p["bits"] for p in images]==[64,32]
 inventories=[loads(raw,p) for raw,p in zip((linked,boot),images,strict=True)]
 assert inventories[0]==inventories[1]
 maps=[{name:r["value"] for name,r in p["symbols"].items()} for p in images]
 assert maps[0]==maps[1];s=maps[0];n=text_size(raws)
 allocated=[{name:(r["address"],r["size"],r["type"],r["flags"],r["data"])
  for name,r in p["sections"].items() if r["flags"]&2} for p in images]
 assert allocated[0]==allocated[1]
 calls=[
 ("owner0_initialize","native_disk_init_tls_set_initialize"),
 ("owner1_initialize","native_disk_init_tls_set_initialize"),
 ("authority_initialize","native_default_task_init_tls_v2"),
 ("transfer_initialize","native_tls_taskpair_initialize_v2"),
 ("gs_setup","native_syscall_gs"),("msr_setup","native_syscall_setup"),
 ("enter_user","native_enter_user"),("authority_capture","native_default_task_capture_tls_v2"),
 ("transfer_observe","native_tls_taskpair_observe_v2"),
 ("authority_dispatch","native_default_task_dispatch_tls_v2"),
 ("tls_frame","native_disk_init_tls_frame"),("authority_legacy","native_default_task_legacy_finish_tls_v2"),
 ("tls_restore","native_tls_taskpair_restore_v2"),("cr3_switch","native_tls_pair_cr3_switch"),
 ("transfer_activate","native_tls_taskpair_activate_v2"),
 ("authority_selected","native_default_task_selected_frame_tls_v2")]
 for p in images:
  assert p["kind"]==2 and p["entry"]==s["_start"]
  assert not any(r["size"] for r in p["sections"].values() if r["type"] in (4,9))
  for name in prelink.SECTIONS:
   if name in images[0]["sections"]:assert p["sections"][name]["data"]==images[0]["sections"][name]["data"] and p["sections"][name]["flags"]==0
  assert s["subject_text_end"]-s["subject_text_begin"]==n==s["TLS_SUBJECT_BYTES"]
  assert (s["protected_config"],s["protected_config_end"],s["transfer_config"])==(0x600000,0x601000,0x600100)
  assert section_bytes_at(p,s["protected_config"],4096)==configuration(s)
  assert section_bytes_at(p,s["gs_descriptor"],32)==words(s["syscall_callback"],s["syscall_top"],0,0)
  assert section_bytes_at(p,s["header"],HEADER)==header(n)
  for slot in (0,1):assert section_bytes_at(p,s[f"cases{slot}"],384)==b"".join(words(*r) for r in cases(slot))
  assert section_bytes_at(p,s["user_syscall"],2)==b"\x0f\x05" and s["user_after"]==s["user_syscall"]+2
  for stem,target in calls:
   begin,end=s[stem+"_call"],s[stem+"_return"]
   assert end==begin+5 and section_bytes_at(p,begin,5)==b"\xe8"+struct.pack("<i",s[target]-end)
  def lea(prefix,target,at):return prefix+struct.pack("<i",s[target]-at-7)
  for label,parameters in (
    ("authority_selected",(("authority",1408),("transfer_state",3584))),
    ("transfer_initialize",(("transfer_config",128),("transfer_state",3584))),
    ("transfer_observe",(("transfer_witness",128),("transfer_state",3584))),
    ("authority_dispatch",(("authority",1408),("user_data0",4096)))):
   start=s[label+"_arguments"];expected=lea(b"\x48\x8d\x3d",parameters[0][0],start)+b"\xbe"+struct.pack("<I",parameters[0][1])
   expected+=lea(b"\x48\x8d\x15",parameters[1][0],start+len(expected))+b"\xb9"+struct.pack("<I",parameters[1][1])
   assert start+len(expected)==s[label+"_call"] and section_bytes_at(p,start,len(expected))==expected
  start=s["authority_capture_arguments"];expected=b"\x4c\x89\xf7\xbe"+struct.pack("<I",160)
  expected+=lea(b"\x48\x8d\x15","authority_witness",start+len(expected))+b"\xb9"+struct.pack("<I",1520)
  expected+=lea(b"\x4c\x8d\x05","authority",start+len(expected))+b"\x41\xb9"+struct.pack("<I",1408)
  assert start+len(expected)==s["authority_capture_call"] and section_bytes_at(p,start,len(expected))==expected
  start=s["tls_restore_arguments"];expected=b"\x4c\x89\xef\xbe"+struct.pack("<I",1280)+b"\xb9"+struct.pack("<I",1280)
  expected+=lea(b"\x4c\x8d\x05","transfer_state",start+len(expected))+b"\x41\xb9"+struct.pack("<I",3584)
  assert start+len(expected)==s["tls_restore_call"] and section_bytes_at(p,start,len(expected))==expected
 extents={name:(s[name],4096) for name in (*TABLES,"idt","user_data0","user_data1","user_stack0","user_stack1","user_fs0","user_fs1","user_gs0","user_gs1")}
 extents.update(gs_descriptor=(s["gs_descriptor"],32),roots_allocation=(s["roots_allocation"],ALLOCATION),
  boot_record=(s["boot_record"],24576),initial_frames=(s["initial_frames"],320),tss=(s["tss"],104),
  records=(s["records"],COUNT*ROW),subject_before=(s["subject_before"],n),subject_after=(s["subject_after"],n),
  boot_stack=(s["boot_stack"],65536),fault_stack=(s["fault_stack"],16384),
  syscall_stack=(s["syscall_stack"],262144),irq_stack=(s["irq_stack"],262144),
  parent_context=(s["parent_context"],122880),child_context=(s["child_context"],122880))
 at=s["roots_allocation"]
 for name,size in ROOTS:assert s[name]==at+32;at+=size+96
 assert at==s["roots_allocation_end"] and at-s["roots_allocation"]==ALLOCATION
 assert s["records_end"]-s["records"]==COUNT*ROW
 assert s["page_tables"]==s["pml40"] and s["page_tables_end"]-s["page_tables"]==40960
 assert [s[x] for x in TABLES]==list(range(s["pml40"],s["pml40"]+40960,4096))
 assert s["user_page_end"]-s["user_page"]==4096 and s["user_page"]%4096==0
 for name,length in (("boot",65536),("fault",16384),("syscall",262144),("irq",262144)):
  assert s[name+"_top"]-s[name+"_stack"]==length and s[name+"_top"]%16==0
 intervals=sorted(extents.values());assert all(a+n<=b for (a,n),(b,_) in zip(intervals,intervals[1:]))
 for name,(address,length) in extents.items():
  assert 0x100000<=address<address+length<0x600000
  assert sum(r["flags"]==6 and r["address"]<=address and address+length<=r["address"]+r["memory_bytes"] for r in inventories[0])==1,name
 assert s["fixture_functions_start"]<=s["syscall_callback"]<s["fixture_functions_end"]<=s["subject_text_begin"]
 return dict(symbols=s,subject_bytes=n,subject_sha256=sha(section_bytes_at(images[0],s["subject_text_begin"],n)),
  complete_subject_binding=bound,complete_observer_binding=observer_binding,loads=inventories[0],
  allocated_sections_equal=True,symbols_equal=True,metadata_equal=True,
  fixed_roots={k:dict(address=a,bytes=n) for k,(a,n) in extents.items()},config_image_sha256=sha(configuration(s)),
  protected_config_physical=0x600000,actual_capture_is_qualified_native_lstar=True,
  assembly_tls_or_cr3_switch_fallback=False,return_requires_active_transfer_and_logical_selection=True)

def measure_stack(component,linked,decoder):
 parsed=elf(linked);s={n:r["value"] for n,r in parsed["symbols"].items()}
 regions=((s["fixture_functions_start"],s["fixture_functions_end"]),(s["subject_text_begin"],s["subject_text_end"]))
 ins={}
 for lo,hi in regions:ins.update(stack.decode(section_bytes_at(parsed,lo,hi-lo),lo,decoder))
 analyzer=stack.Analyzer(ins,regions,s,-1,65536)
 exports={name:analyzer.function(s[name])["bytes"] for name in native.EXPORTS}
 assert exports=={n:r["export_stack_bytes"] for n,r in component["stack"]["exports"].items()}
 callback=analyzer.function(s["syscall_callback"]);setup=analyzer.function(s["prepare_pair"])
 assert callback["return_sites"]==1 and not analyzer.handoff_sites
 policy=stack.load_policy();assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
 maximum=160+8+callback["bytes"];boot_max=8+setup["bytes"]
 required=maximum*3+4096;boot_required=boot_max*3+4096
 assert max(required,boot_required)<=65536 and required<=262144
 return dict(status="PASS",exports=exports,capture_frame_bytes=160,capture_call_return_bytes=8,
  callback_frame_bytes=56,callback_maximum_bytes=maximum,boot_maximum_bytes=boot_max,
  callback_required_stack_bytes=required,boot_required_stack_bytes=boot_required,
  required_stack_bytes=max(required,boot_required),fixed_boot_stack_bytes=65536,fixed_syscall_stack_bytes=262144,
  minimum_capacity_multiple=3,additional_reserve_bytes=4096,
  raw_indirect_target_bound_by_protected_descriptor=True,raw_transport_uses_original_qualification=True,
  generic_indirect_analysis_claimed=False,interrupt_or_nmi_stack_claimed=False,
  functions=[dict(r) for _,r in sorted(analyzer.functions.items())],
  reachable_instructions=len(analyzer.decoded_reachable),trap_sites=sorted(analyzer.trap_sites),
  checker=identity(stack.__file__),policy=identity(stack.POLICY),decoder=identity(decoder))

def page_table_proof(raw,s):
 assert len(raw)==40960
 actual={name:q(raw,index*4096,512) for index,name in enumerate(TABLES)}
 expected={name:[0]*512 for name in TABLES}
 expected["pd"]=[i*0x200000|0x83 for i in range(512)]
 expected["pd"][3]=s["config_pt"]|3
 expected["config_pt"][0]=(1<<63)|s["protected_config"]|1
 for slot in (0,1):
  expected[f"pml4{slot}"][0]=s[f"pdpt{slot}"]|7
  expected[f"pml4{slot}"][256]=s[f"pdpt{slot}"]|3
  expected[f"pdpt{slot}"][0]=s["pd"]|3
  expected[f"pdpt{slot}"][1]=s[f"user_pd{slot}"]|7
  expected[f"user_pd{slot}"][0]=s[f"user_pt{slot}"]|7
  for index,name in ((0,"user_page"),(2,f"user_stack{slot}"),(4,f"user_data{slot}"),(5,f"user_fs{slot}"),(6,f"user_gs{slot}")):
   expected[f"user_pt{slot}"][index]=s[name]|(5 if index==0 else 7)|(0 if index==0 else 1<<63)
 for name in actual:
  for index,(seen,want) in enumerate(zip(actual[name],expected[name],strict=True)):
   leaf=name in ("config_pt","user_pt0","user_pt1") or name=="pd" and index!=3
   allowed=0x20 if want&1 else 0
   if leaf and want&2:allowed|=0x40
   assert seen&~allowed==want,(name,index,hex(seen),hex(want))
 by_address={s[name]:values for name,values in actual.items()};proofs=[]
 for slot in (0,1):
  mappings=[]
  for pml,entry0 in enumerate(actual[f"pml4{slot}"]):
   if not entry0&1:continue
   base0=pml<<39
   if pml>=256:base0|=0xffff000000000000
   for pdpi,entry1 in enumerate(by_address[entry0&0x000ffffffffff000]):
    if not entry1&1:continue
    for pdi,entry2 in enumerate(by_address[entry1&0x000ffffffffff000]):
     if not entry2&1:continue
     base=base0+(pdpi<<30)+(pdi<<21);path=(entry0,entry1,entry2)
     leaves=[(0,entry2,0x200000)] if entry2&128 else [
      (i,e,4096) for i,e in enumerate(by_address[entry2&0x000ffffffffff000]) if e&1]
     for pti,entry3,size in leaves:
      levels=path if size==0x200000 else path+(entry3,)
      mappings.append(dict(virtual=base+pti*4096,physical=entry3&0x000ffffffffff000,bytes=size,
       user=all(v&4 for v in levels),writable=all(v&2 for v in levels),executable=not any(v&(1<<63) for v in levels)))
  cfg=[r for r in mappings if r["physical"]<=0x600000<r["physical"]+r["bytes"]]
  assert sorted(r["virtual"] for r in cfg)==[0x600000,HIGH+0x600000]
  assert all(r["physical"]==0x600000 and r["bytes"]==4096 and not r["writable"] and not r["user"] and not r["executable"] for r in cfg)
  user=[r for r in mappings if r["user"]]
  assert [r["virtual"] for r in user]==[UC,US,UD,UF,UG]
  assert [r["physical"] for r in user]==[s[n] for n in ("user_page",f"user_stack{slot}",f"user_data{slot}",f"user_fs{slot}",f"user_gs{slot}")]
  assert [r["writable"] for r in user]==[False,True,True,True,True]
  assert [r["executable"] for r in user]==[True,False,False,False,False]
  protected=[("roots",s["roots_allocation"],ALLOCATION),("descriptor",s["gs_descriptor"],32),
   ("syscall-stack",s["syscall_stack"],262144),("irq-stack",s["irq_stack"],262144),
   ("fault-stack",s["fault_stack"],16384),("tables",s["page_tables"],40960),("tss",s["tss"],104),
   ("other-data",s[f"user_data{1-slot}"],4096),("other-fs",s[f"user_fs{1-slot}"],4096),
   ("other-gs",s[f"user_gs{1-slot}"],4096),("other-stack",s[f"user_stack{1-slot}"],4096)]
  for name,lo,n in protected:
   assert not any(max(r["physical"],lo)<min(r["physical"]+r["bytes"],lo+n) for r in user),name
  proofs.append(dict(slot=slot,cr3=s[f"pml4{slot}"],mapping_count=len(mappings),config_aliases=cfg,user_mappings=user))
 return dict(all_5120_entries_compared=True,complete_tables_sha256=sha(raw),roots=proofs,
  all_config_aliases_supervisor_readonly_nx=True,no_user_alias_to_protected_roots_or_other_task_pages=True,
  only_architectural_accessed_dirty_bits_masked=True)

def offset(s,name):return s[name]-s["roots_allocation"]
def get_root(raw,s,name):
 n=dict(ROOTS)[name];at=offset(s,name);return bytes(raw[at:at+n])
def set_root(raw,s,name,value):
 at=offset(s,name);assert len(value)==dict(ROOTS)[name];raw[at:at+len(value)]=value
def initial_allocation(s):
 raw=bytearray((0x29+29*i)&255 for i in range(ALLOCATION))
 for name in ("authority","transfer_state"):set_root(raw,s,name,bytes(dict(ROOTS)[name]))
 for slot in (0,1):
  at=offset(s,f"owner{slot}")
  raw[at+272:at+592]=bytes(320);raw[at+1024:at+1280]=bytes(256)
  raw[at:at+64]=words(1,11 if slot==0 else 22,101 if slot==0 else 202,0,301 if slot==0 else 402,0,s["gs_descriptor"],0)
 return bytes(raw)
def initial_frames():
 f=bytearray(160);put(f,120,UC,67,514,US+4096,59);return bytes(f)*2
def initialize_model(before,s):
 result=bytearray(before);cfg=configuration(s)
 for slot in (0,1):
  work=get_root(result,s,f"owner{slot}")
  status,after,state,applied=common.owner_model.prediction(bytes(32)+work[:1024]+bytes(64),[0,0,0,0,0],0,1024)
  assert status==0 and not applied and state==[0,0,0,0,0]
  set_root(result,s,f"owner{slot}",after[32:1056]+work[1024:])
 status,after=authority_model.prediction("init",(cfg[:256],initial_frames(),get_root(result,s,"authority")))
 assert not status;set_root(result,s,"authority",after[2])
 rows=(cfg[256:384],bytes(128),get_root(result,s,"owner0"),get_root(result,s,"owner1"),get_root(result,s,"transfer_state"))
 status,after=transfer_model.prediction("initialize",rows,(128,3584));assert not status
 set_root(result,s,"transfer_state",after[4]);return bytes(result)
def check_hardware(raw,s,bases,slot,*,boot=False):
 w=q(raw,0,16);fs,gs=bases
 assert w[0:5]==[fs,gs,0 if boot else s["gs_descriptor"],0,0],("TLS hardware",w[:5],bases,slot)
 assert w[5]&1536==0 and w[5]&2==2 and not w[5]&~0x8d7
 assert w[6]==(24 if boot else 8)
 assert w[7]==(s["boot_top"]-16 if boot else s["syscall_top"]-224)
 assert w[8:]==[s[f"pml4{slot}"],s["irq_top"],s["fault_top"],32,0x80010011,0x20,0xd01 if not boot or gs else 0xd00,0]
 return w
def default_witness(hardware,owner,cfg,s):
 h=q(hardware,0,16)
 return words(1,1,h[8],h[9],h[10],h[11],h[2],h[1],h[0],
  s["syscall_top"]-160,s["syscall_top"]-224,h[5],h[3],h[4])+owner+cfg[256:384]
def transfer_witness(hardware,authority,s):
 h=q(hardware,0,16)
 return words(1,0,h[8],h[2],h[0],h[1],h[3],h[4],h[5],h[9],h[10],h[11],
  s["syscall_top"]-160,s["syscall_top"]-224,q(authority,16)[0],q(authority,24)[0])
def transfer_call(operation,current,s,slot):
 rows=(configuration(s)[256:384],get_root(current,s,"transfer_witness"),
  get_root(current,s,"owner0"),get_root(current,s,"owner1"),get_root(current,s,"transfer_state"))
 status,after=transfer_model.prediction(operation,rows,transfer_model.sizes(operation),slot)
 assert status==0,(operation,status)
 set_root(current,s,"transfer_state",after[4]);return after
def restore_model(current,s,slot,hardware):
 transfer_call("prepare",current,s,slot)
 state=bytearray(get_root(current,s,"transfer_state"));put(state,96,0);state[672:704]=hardware[:16]+hardware[24:40]
 set_root(current,s,"transfer_state",bytes(state));transfer_call("snapshot_ready",current,s,slot)
 for operation,is_gs in (("fs_finish",False),("gs_finish",True)):
  state=bytearray(get_root(current,s,"transfer_state"));put(state,88 if is_gs else 80,0)
  at=544 if is_gs else 416;state[at:at+128]=transfer_model.expected_receipt(state,is_gs)
  set_root(current,s,"transfer_state",bytes(state));transfer_call(operation,current,s,slot)
 return bytes(current)
def marker(slot,base,gs=False):
 start=UG if gs else UF
 assert 0<=base-start<4096
 return (0x9500000000000000 if gs else 0xf500000000000000)|(slot<<48)|(base-start)
def user_row(s,slot,case):
 frame=bytearray(common.frame_for(s,case));put(frame,112,0)
 fs,gs=case[3:5]
 return bytes(frame[:120])+words(US+4096,514,marker(slot,fs) if fs else 0,marker(slot,gs,True) if gs else 0,0,0,0,0,0)

def compare_capture(raw,binding,subject):
 n=len(subject);assert n==binding["subject_bytes"]
 assert len(raw)==HEADER+COUNT*ROW+24576+4096+40960+8192+2*n and raw[:HEADER]==header(n)
 s=binding["symbols"];at=HEADER+COUNT*ROW
 boot=raw[at:at+24576];at+=24576
 cfg=raw[at:at+4096];at+=4096;assert cfg==configuration(s)
 tables=raw[at:at+40960];at+=40960;proof=page_table_proof(tables,s)
 users=[raw[at:at+4096],raw[at+4096:at+8192]];at+=8192
 assert raw[at:at+n]==raw[at+n:]==subject
 initial=initial_allocation(s);current=initialize_model(initial,s)
 assert boot[512:10448]==initial and boot[10448:20384]==current
 assert q(boot,0,6)==[0]*6 and 32<=q(boot,48)[0]<=52
 check_hardware(boot[128:256],s,(0,0),0,boot=True)
 check_hardware(boot[256:384],s,(0,s["gs_descriptor"]),0,boot=True)
 assert q(boot,384,3)==[0x0030000800000000,0x47700,HIGH+s["native_syscall_capture"]]
 assert boot[56:128]==bytes(72) and boot[408:512]==bytes(104) and boot[20384:]==bytes(24576-20384)
 rows=[];set_calls=switches=0
 for index,(slot,ordinal) in enumerate(ORDER):
  case=cases(slot)[ordinal];record=raw[HEADER+index*ROW:HEADER+(index+1)*ROW]
  assert record[BEFORE:AFTER]==current,("entire roots before",index)
  expected=bytearray(current);authority=get_root(expected,s,"authority");owner=get_root(expected,s,f"owner{slot}")
  assert q(authority,24)[0]==slot and q(authority,16)[0]==index+1
  hw=record[128:256];check_hardware(hw,s,tuple(q(owner,336,2)),slot)
  frame=common.frame_for(s,case);assert record[RAW_BEFORE:RAW_AFTER]==frame
  expected_header=[index,slot,slot if case[0]!=24 else 1-slot,s["syscall_top"]-160,s["syscall_top"]-224,*case[:3],0,0,0,0,0,0,0,0]
  witness=default_witness(hw,owner,cfg,s);set_root(expected,s,"authority_witness",witness)
  status,cap=authority_model.prediction("capture",(frame,witness,authority));assert not status
  set_root(expected,s,"authority",cap[2])
  if case[0]==24:
   set_root(expected,s,"transfer_witness",transfer_witness(hw,cap[2],s))
   transfer_call("observe",expected,s,slot)
   assert record[OBSERVED:AFTER_WITNESS]==get_root(expected,s,"transfer_state"),("observed",index)
  else:assert record[OBSERVED:AFTER_WITNESS]==bytes(3584)
  status,disp=authority_model.prediction("dispatch",(get_root(expected,s,"authority"),bytes(4096)))
  assert status==0 and disp[1]==bytes(4096);set_root(expected,s,"authority",disp[0])
  raw_after=frame;target=expected_header[2]
  if case[0]==24:
   restore_model(expected,s,slot,hw);switches+=1
   restored=get_root(expected,s,"transfer_state")
   assert record[RESTORED:OBSERVED]==restored and q(restored,16)[0]==6 and q(restored,56)[0]==1
   incoming=get_root(expected,s,f"owner{target}");bases=tuple(q(incoming,336,2))
   check_hardware(record[256:384],s,bases,slot)
   check_hardware(record[384:512],s,bases,target)
   active_witness=transfer_witness(record[384:512],get_root(expected,s,"authority"),s)
   assert record[AFTER_WITNESS:RETURN_FRAME]==active_witness
   set_root(expected,s,"transfer_witness",active_witness)
   transfer_call("activate",expected,s,slot)
  elif case[0]==158:
   set_calls+=1;set_root(expected,s,"binding_buffer",owner[:64])
   state=[q(hw,0)[0],q(hw,8)[0],s["gs_descriptor"],0,0]
   code,finished,following,applied=common.frame_prediction(frame,owner[:64],owner,state)
   assert code==0 and applied and following[2:]==[s["gs_descriptor"],0,0]
   raw_after=finished[0];set_root(expected,s,"binding_buffer",finished[1]);set_root(expected,s,f"owner{slot}",finished[2])
   status,done=authority_model.prediction("legacy_finish",(raw_after,get_root(expected,s,"authority")),bridge=0)
   assert status==0;set_root(expected,s,"authority",done[1])
   check_hardware(record[256:384],s,tuple(following[:2]),slot)
   check_hardware(record[384:512],s,tuple(following[:2]),slot)
  else:
   assert case[0]==0x7fffffff and index==15 and slot==1
   check_hardware(record[256:384],s,tuple(q(owner,336,2)),slot)
   check_hardware(record[384:512],s,tuple(q(owner,336,2)),slot)
  if case[0]!=24:
   assert record[RESTORED:OBSERVED]==bytes(3584) and record[AFTER_WITNESS:RETURN_FRAME]==bytes(128)
  if index<15:
   selected,_=authority_model.prediction("selected_frame",(get_root(expected,s,"authority"),get_root(expected,s,"transfer_state")))
   assert selected==s["authority"]+320+target*160;expected_header[15]=selected
   assert record[RETURN_FRAME:RETURN_FRAME+160]==get_root(expected,s,"authority")[320+target*160:480+target*160]
  else:assert record[RETURN_FRAME:RETURN_FRAME+160]==bytes(160)
  assert q(record,0,16)==expected_header,("header/results",index,q(record,0,16),expected_header)
  assert record[RAW_AFTER:RESTORED]==raw_after
  assert record[AFTER:RAW_BEFORE]==bytes(expected),("entire roots after",index)
  assert record[RETURN_FRAME+160:]==bytes(ROW-RETURN_FRAME-160)
  generations=[q(get_root(expected,s,f"owner{i}"),40)[0] for i in (0,1)]
  for i in (0,1):
   item=get_root(expected,s,f"owner{i}")
   assert q(item,8,4)==[11 if i==0 else 22,101 if i==0 else 202,0,301 if i==0 else 402]
   assert q(item,320)[0]==generations[i]
  rows.append(dict(ordinal=index,slot=slot,user_case=ordinal,number=case[0],option=case[1],desired=case[2],
   logical_selected=target,actual_cr3_before=s[f"pml4{slot}"],actual_cr3_after=s[f"pml4{target}"],
   active_kernel_gs=s["gs_descriptor"],generations=generations,capture_serial=index+2,
   transfer_serial=q(get_root(expected,s,"transfer_state"),24)[0],
   set_applied=case[0]==158,cr3_switch_applied=case[0]==24,capture_terminal_returns=index<15,
   initial_other_task_entry=index==2,complete_roots_before_sha256=sha(current),
   complete_roots_after_sha256=sha(expected),raw_frame_after_sha256=sha(raw_after)))
  current=bytes(expected)
 assert set_calls==8 and switches==7 and generations==[4,4]
 assert q(get_root(current,s,"authority"),16)[0]==17
 assert q(get_root(current,s,"transfer_state"),24)[0]==8 and q(get_root(current,s,"transfer_state"),16)[0]==1
 for slot in (0,1):
  expected=bytearray(4096);put(expected,0,7,slot)
  expected[512:896]=b"".join(words(*c) for c in cases(slot));returned=[]
  for ordinal,case in enumerate(cases(slot)[:7]):
   row=user_row(s,slot,case);assert len(row)==192;returned.append(row)
   expected[1024+ordinal*192:1024+(ordinal+1)*192]=row
  expected[128:320]=returned[-1]
  assert users[slot]==bytes(expected),("complete actual task user page",slot)
 counters=dict(captured_entries=16,capture_terminal_returns=15,initial_boot_user_entries=1,
  initial_other_task_entries=1,completed_user_syscalls=14,pending_final_parent_yields=1,observer_finish_entries=1,
  actual_cr3_switches=7,nonzero_incoming_tls_restores=6,typed_restore_calls=7,restore_applied_receipts=14,
  applied_sets=8,set_fs_applied=4,set_gs_applied=4,generation_advances=8,retained_task_instances=2,
  actual_legal_fs_reads=12,actual_legal_gs_reads=14,resumed_yield_tls_readbacks=6,
  complete_root_and_guard_bytes=2*ALLOCATION*17,complete_guard_and_spare_bytes=2*672*17,
  captured_hardware_states=50,complete_page_table_entries=5120,complete_user_observation_bytes=8192)
 return dict(**counters,rows=rows,page_table_proof=proof,physical_address_bits=q(boot,48)[0],
  protected_config_sha256=sha(cfg),boot_record_sha256=sha(boot),complete_user_pages_sha256=[sha(x) for x in users],
  complete_subject_before_sha256=sha(raw[at:at+n]),complete_subject_after_sha256=sha(raw[at+n:]),
  all_active_kernel_gs_bases_unchanged=True,all_generations_incarnations_epochs_retained=True,
  full_owner_bytes_unchanged_during_restore=True,all_raw_frames_are_actual_cpl3_syscall=True,
  config_origin="fixed-loader-image-all-aliases-supervisor-ro-nx-and-cr0-wp",
  single_bsp_cooperative_exclusion=True,postwrite_partial_failure_recovery_claimed=False,
  no_additional_subject_calls=True)
def totals(cases_rows):
 keys=[name for name,value in cases_rows[0]["observations"].items() if type(value) is int and name!="physical_address_bits"]
 return {name:sum(case["observations"][name] for case in cases_rows) for name in keys}

def negative_controls(capture,binding,subject,component,raw_transport,linked,boot,observer):
 """Mutation of saved copies only; no extra subject calls or guest boots."""
 s=binding["symbols"];cfg=HEADER+COUNT*ROW+24576;tables=cfg+4096;user=tables+40960;text=user+8192
 first=HEADER;switched=HEADER+2*ROW
 aw=offset(s,"authority_witness");tx=offset(s,"transfer_state");o0=offset(s,"owner0");o1=offset(s,"owner1")
 changes=[
 ("capture-magic",0,1),("default-config-task",cfg+16,1),("transfer-config-epoch",cfg+256+32,1),
 ("source-slot",first+8,1),("actual-active-gs",first+128+16,1),
 ("actual-kernel-if",first+128+41,2),("actual-cr0-wp",first+128+98,1),
 ("actual-fs-selector",first+128+24,1),("actual-tss-rsp0",first+128+72,1),
 ("default-witness-cr3",first+AFTER+aw+16,1),("default-witness-incarnation",first+AFTER+aw+128,1),
 ("default-witness-epoch",first+AFTER+aw+144,1),("frozen-owner-generation",switched+RESTORED+1024+320,1),
 ("current-full-fs-return-high32",switched+RESTORED+84,1),
 ("current-full-gs-return-high32",switched+RESTORED+92,1),
 ("restore-fs-applied-receipt",switched+RESTORED+416+32,1),
 ("restore-gs-applied-receipt",switched+RESTORED+544+32,1),
 ("restore-awaiting-cr3-phase",switched+RESTORED+16,1),
 ("activation-actual-cr3",switched+384+64,1),("activation-actual-active-gs",switched+384+16,1),
 ("activation-epoch",switched+AFTER+tx+128+56,1),
 ("activation-capture-serial",switched+AFTER_WITNESS+112,1),
 ("return-active-phase",switched+AFTER+tx+16,1),
 ("returned-frame-pointer",switched+120,1),
 ("returned-user-frame",switched+RETURN_FRAME+112,1),
 ("readonly-owner-incarnation",switched+AFTER+o0+16,1),
 ("readonly-incoming-generation",switched+AFTER+o1+40,1),
 ("root-leading-guard",first+AFTER,1),("owner-spare-tail",first+AFTER+o0+1280,1),
 ("config-page-writable",tables+3*4096,2),("config-page-user",tables+3*4096,4),
 ("config-page-executable",tables+3*4096+7,128),("readonly-config-dirty-bit",tables+3*4096,64),
 ("second-root-address",tables+6*4096,1),
 ("other-task-user-mapping",tables+9*4096+4*8+1,16),
 ("user-fs-readback",user+1024+192+17*8,1),
 ("other-user-gs-readback",user+4096+1024+18*8,1),
 ("returned-gpr",user+1024+112,1),("loaded-subject-byte",text,1)]
 rows=[]
 for name,offset0,bit in changes:
  changed=bytearray(capture);changed[offset0]^=bit
  try:compare_capture(bytes(changed),binding,subject)
  except (AssertionError,ValueError,KeyError,struct.error):pass
  else:raise AssertionError("saved corruption accepted: "+name)
  rows.append(dict(name=name,kind="saved-observation",offset=offset0,xor=bit,
   original_sha256=sha(capture),changed_sha256=sha(changed),rejected=True))
 p=elf(linked)
 for name,address in (("selected-authority-argument",s["authority_selected_arguments"]+3),
  ("capture-witness-argument",s["authority_capture_arguments"]+11),
  ("original-cr3-terminal",s["native_tls_pair_cr3_switch"]),("config-image-version",s["protected_config"]+8),
  ("fixed-gs-descriptor-stack",s["gs_descriptor"]+8)):
  sec=next(v for v in p["sections"].values() if v["type"]!=8 and v["address"]<=address<v["address"]+v["size"] and v["flags"]&2)
  off=sec["offset"]+address-sec["address"];changed=bytearray(linked);changed[off]^=1
  try:image_binding(component,raw_transport,bytes(changed),boot,observer)
  except (AssertionError,ValueError,KeyError,struct.error):pass
  else:raise AssertionError("image corruption accepted: "+name)
  rows.append(dict(name=name,kind="saved-image",offset=off,xor=1,
   original_sha256=sha(linked),changed_sha256=sha(changed),rejected=True))
 assert len(rows)==44 and len({r["name"] for r in rows})==44
 return dict(status="PASS",negative_controls=len(rows),rows=rows,host_subject_calls=0,
  guest_executions=0,hardware_fault_probes=0,saved_copies_only=True)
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
            "native_disk_init_tls_set_initialize","native_default_task_init_tls_v2","native_tls_taskpair_initialize_v2",
            "native_syscall_gs","native_syscall_setup","native_syscall_capture","native_enter_user","subject_text_begin",
            "native_default_task_capture_tls_v2","native_tls_taskpair_observe_v2","native_default_task_dispatch_tls_v2",
            "native_disk_init_tls_frame","native_default_task_legacy_finish_tls_v2","native_tls_taskpair_restore_v2",
            "native_tls_pair_cr3_switch","native_tls_taskpair_activate_v2","native_default_task_selected_frame_tls_v2"}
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
        binding=image_binding(component,raw_transport,linked.read_bytes(),boot.read_bytes(),observer.read_bytes());report["image_binding"]=binding
        report["guest_stack"]=measure_stack(component,linked.read_bytes(),tools["objdump"])
        parsed=elf(linked.read_bytes());subject=section_bytes_at(parsed,binding["symbols"]["subject_text_begin"],n)
        for machine in MACHINES:
            command=run(machine,harness.qemu_command(qemu,machine,boot),expected=33)
            observation=compare_capture(checked(command["stdout"]),binding,subject)
            report["cases"].append(dict(machine=machine,status="PASS",command_label=machine,
                capture=command["stdout"],observations=observation))
        report["controls"]=negative_controls(checked(report["cases"][0]["capture"]),binding,subject,
            component,raw_transport,linked.read_bytes(),boot.read_bytes(),observer.read_bytes())
        report.update(totals=totals(report["cases"]),guest_executions=2,native_gate_calls=1,
            additional_subject_compilations=0,additional_subject_calls_during_replay=0,
            actual_cpl3_retained_pair_subset_qualified=True,protected_dual_root_pair_binding_qualified=True,
            raw_transport_qualified_separately_from_tls_graph=True,owner_generations_preserved_during_restore=True,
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
    binding=image_binding(component,raw_transport,linked,boot,checked(r["observer_object"]));assert binding==r["image_binding"]
    assert r["guest_stack"]==measure_stack(component,linked,r["tools"]["objdump"]["path"])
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
    argv=commands["link"]["argv"];assert argv[:len(prefix)]==prefix and len(argv)==len(prefix)+16
    handles=argv[len(prefix):];assert len(set(handles))==16 and all(v.startswith("/proc/self/fd/") and v[14:].isdecimal() for v in handles)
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
        assert case["observations"]==compare_capture(checked(case["capture"]),binding,subject)
    assert r["controls"]==negative_controls(checked(r["cases"][0]["capture"]),binding,subject,component,raw_transport,linked,boot,checked(r["observer_object"]))
    assert r["totals"]==totals(r["cases"]) and r["guest_executions"]==2 and r["native_gate_calls"]==1
    assert r["additional_subject_compilations"]==r["additional_subject_calls_during_replay"]==0
    for name in ("actual_cpl3_retained_pair_subset_qualified","protected_dual_root_pair_binding_qualified",
        "raw_transport_qualified_separately_from_tls_graph","owner_generations_preserved_during_restore",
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
