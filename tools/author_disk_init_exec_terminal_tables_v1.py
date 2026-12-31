#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author private first-exec terminal tables from the actual pending constructor.

This ordinary data producer does not install physical tables, publish PDPT[1],
consume a lease, retire a translation or commit a current-MM record.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Terminal table source authoring requires assertions")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_exec_terminal_tables_v1.hepta"
ABI=ROOT/"compatibility/disk-init-exec-terminal-tables-v1-abi.json"
EXPORT="native_disk_init_exec_terminal_tables_v1"
PENDING="native_disk_init_current_mm_pending_v1"
CONTEXT_BYTES,WORK_BYTES=122880,522800
PENDING_AT,STAGING_AT,PENDING_END=65600,73792,81984
OUTPUT,OUTPUT_BYTES=81984,16384
PD,PT,ANONYMOUS=OUTPUT+4096,OUTPUT+8192,OUTPUT+12288
PACKET_AT,PACKET_BYTES=132096,390704
SHADOW_AT,SHADOW_BYTES=49152,8192
RECORD_AT=PENDING_AT+6144
MAGIC=int.from_bytes(b"HKXTT001","little")
MASK=(1<<64)-1
PINS={
 "src/disk_init_current_mm_pending_v1.hepta":"1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935",
 "src/disk_init_usercopy_plan.hepta":"0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe",
 "src/disk_init_exec_joint_bound_context_v1.hepta":"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f",
 "src/disk_init_exec_joint_live_context_v1.hepta":"ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3",
 "src/disk_init_exec_shadow_tables_v1.hepta":"42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f",
}
PENDING_ABI_BLOB="d8fc222286f591d633028f0eb9211175fc9aa561"
CALLER_AUTHOR_BLOB="5008a7abe64114035bc50cf150ccee82f0219f98"
LEGACY=("ac_config","ac_numeric","ac_disjoint","ac_state","ac_table_matches","ac_read")
MUTABLE=("cmp_write","cmp_copy")
sha=lambda raw:hashlib.sha256(raw).hexdigest()
blob=lambda raw:hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def functions(raw):
    blocks=re.findall(rb"^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",raw,re.M|re.S)
    bodies=re.findall(rb"^fn [A-Za-z0-9_]+\([^\n]*\n.*?^end\n",raw,re.M|re.S)
    assert len(blocks)==len(set(blocks))==len(bodies)
    return {n.decode():b for n,b in zip(blocks,bodies,strict=True)}

class Writer:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,value):self.lines.append(value)
    def v(self,kind,operation):
        self.serial+=1;name="xtt_v"+str(self.serial)
        self.line("  "+name+":"+kind+" = "+operation);return name
    def c(self,value,kind="u64"):
        return self.v(kind,"const() "+json.dumps({"value":value},separators=(",",":")))
    def op(self,kind,name,*args):return self.v(kind,name+"("+",".join(args)+")")
    def call(self,kind,name,*args):
        return self.v(kind,"call("+",".join(args)+") "+json.dumps({"function":name},separators=(",",":")))
    def all(self,values):
        result=self.c(True,"bool")
        for value in values:result=self.op("bool","bool.and",result,value)
        return result
    def eq(self,left,right):
        return self.op("bool","compare.eq",left,self.c(right) if isinstance(right,int) else right)
    def read(self,root,at):
        return self.call("u64","ttc_read",root,self.c(at),self.c(8))
    def write(self,root,at,value):
        return self.call("u64","xtt_write",root,self.c(at),self.c(value) if isinstance(value,int) else value)
    def borrow(self,kind,root,at,count):
        off=self.c(at,"usize") if isinstance(at,int) else self.op("usize","int.cast",at)
        if not isinstance(at,int):self.lines[-1]+=' {"mode":"wrap"}'
        size=self.c(count,"usize")
        return self.v(kind,("borrow.read_range" if kind=="readbuf" else "borrow.mut_range")+"("+",".join((root,off,size))+")")
    def end(self,view):self.line("  _ = loan.end("+view+")")
    def fill(self,root,at,count):
        off=self.c(at,"usize");size=self.c(count,"usize");zero=self.c(0,"u8")
        self.line("  _ = buffer.fill_range("+",".join((root,off,size,zero))+")")
    def copy(self,root,at,to,count):
        old=self.borrow("readbuf",root,at,count);new=self.borrow("mutbuf",root,to,count)
        self.call("u64","xtt_copy",old,new);self.end(new);self.end(old)
    def result(self):return ("\n".join(self.lines)+"\n").encode()

def entry(t):
    t.line("fn "+EXPORT+"(current0:u64,context0:readbuf,work0:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(current0:u64,context0:readbuf,work0:mutbuf)")
    okay=t.all([t.op("bool","compare.eq",t.op("usize","buffer.len","context0"),t.c(CONTEXT_BYTES,"usize")),
                t.op("bool","compare.eq",t.op("usize","buffer.len","work0"),t.c(WORK_BYTES,"usize"))])
    t.line("  branch "+okay+" construct(current0,context0,work0) invalid()")
    t.line("block construct(current1:u64,context1:readbuf,work1:mutbuf)")
    t.fill("work1",OUTPUT,OUTPUT_BYTES)
    result=t.call("u64",PENDING,"current1","context1","work1")
    t.line("  branch "+t.eq(result,0)+" geometry(context1,work1) forward("+result+")")
    t.line("block geometry(context2:readbuf,work2:mutbuf)")
    okay=t.call("bool","xtt_old_mm","context2")
    t.line("  branch "+okay+" tables(context2,work2) invalid()")
    t.line("block tables(context3:readbuf,work3:mutbuf)")
    t.call("u64","xtt_make","context3","work3")
    t.line("  ret("+t.c(0)+")")
    t.line("block forward(previous:u64)")
    t.line("  ret(previous)")
    t.line("block invalid()")
    t.line("  ret("+t.c(MASK-21)+")")
    t.line("end")

def old_mm(t):
    t.line("fn xtt_old_mm(old_context:readbuf) -> (bool) effects(read,trap) entry(old_start)")
    t.line("block old_start(old_context:readbuf)")
    config=t.call("bool","ttc_config","old_context")
    base=t.read("old_context",64)
    pool=t.borrow("readbuf","old_context",40960,12288)
    claim=t.borrow("readbuf","old_context",53312,12288)
    # The pinned history helper reads only header/book bytes below 12288.
    # Use a disjoint prefix loan; never pass a frozen parent alongside children.
    prefix=t.borrow("readbuf","old_context",0,12288)
    state=t.call("bool","ttc_state",pool,claim,prefix)
    t.end(prefix);t.end(claim);t.end(pool)
    okay=t.all([config,state,
        t.eq(t.read("old_context",128),t.op("u64","int.add.wrap",base,t.c(40960))),
        t.eq(t.read("old_context",144),t.op("u64","int.add.wrap",base,t.c(53312)))])
    t.line("  branch "+okay+" active_table(table_context) old_no()".replace("table_context","old_context"))
    t.line("block active_table(active_context:readbuf)")
    active=t.read("active_context",280)
    # The unchanged state helper already proved active in {0,1}. Each branch
    # uses literal sibling ranges, as required by the original disjoint compiler.
    t.line("  branch "+t.eq(active,0)+" active_a(active_context) active_b(active_context)")
    for label,root,offset in (("active_a","table_a_context",32768),
                              ("active_b","table_b_context",36864)):
        t.line("block "+label+"("+root+":readbuf)")
        book=t.borrow("readbuf",root,8192,544)
        table=t.borrow("readbuf",root,offset,4096)
        okay=t.call("bool","ttc_table_matches",book,table)
        t.end(table);t.end(book)
        t.line("  ret("+okay+")")
    t.line("block old_no()")
    t.line("  ret("+t.c(False,"bool")+")")
    t.line("end")

def make(t):
    t.line("fn xtt_make(source_context:readbuf,output_work:mutbuf) -> (u64) effects(read,write,trap) entry(make_start)")
    t.line("block make_start(source_context:readbuf,output_work:mutbuf)")
    # The provider returned current zero and ended all loans. Its record was
    # freshly produced in the same work allocation from this unique lease.
    view=t.borrow("readbuf","output_work",0,WORK_BYTES)
    execgen=t.read(view,RECORD_AT+64)
    newpd=t.read(view,176);newpt=t.read(view,184)
    t.end(view)
    oldgen=t.read("source_context",8208)
    oldactive=t.read("source_context",280)
    newactive=t.op("u64","bit.and",t.op("u64","int.sub.wrap",execgen,t.c(1)),t.c(1))
    tablea=t.read("source_context",80);tableb=t.read("source_context",88)
    anonymous=t.op("u64","select",t.eq(newactive,0),tablea,tableb)
    pdpt_entry=t.op("u64","bit.or",newpd,t.c(7))
    pd_entry=t.op("u64","bit.or",anonymous,t.c(7))
    t.copy("output_work",SHADOW_AT,PD,SHADOW_BYTES)
    t.write("output_work",PD+8,pd_entry)
    fields={
        8:1,16:OUTPUT_BYTES,24:4096,
        32:t.read("source_context",32),40:t.read("source_context",40),
        48:t.read("source_context",56),56:newpd,64:newpt,
        72:t.read("source_context",64),80:tablea,88:tableb,
        96:oldgen,104:execgen,112:oldactive,120:newactive,128:anonymous,
        136:pdpt_entry,144:pd_entry,152:PENDING_AT,160:RECORD_AT,
        168:SHADOW_AT,176:4096,184:8192,192:12288,200:8,208:1,
    }
    for at,value in fields.items():t.write("output_work",OUTPUT+at,value)
    # All anonymous PTEs and all header padding remain zero from entry clearing.
    # Publish only this private data magic last, never a hardware parent.
    t.write("output_work",OUTPUT,MAGIC)
    t.line("  ret("+t.c(0)+")")
    t.line("end")

def check_source(source):
    fs=functions(source)
    imports=set(re.findall(rb"^import ([A-Za-z0-9_]+)\(",source,re.M))
    calls=set(re.findall(rb'"function":"([A-Za-z0-9_]+)"',source))
    assert imports=={PENDING.encode()}
    assert calls<=set(n.encode() for n in fs)|imports
    assert len(fs)==11
    assert not any(x in source for x in [b"x86.",b"privilege",b"buffer.alloc",b"borrow.address"])
    public=fs[EXPORT]
    assert public.count(('{"function":"'+PENDING+'"}').encode())==1
    assert b"call(current1,context1,work1)" in public
    graphs={}
    for name,body in fs.items():
        blocks=re.findall(rb"^block (\w+)\(([^)]*)\)\n",body,re.M)
        names={x.decode() for x,_ in blocks}
        assert len(names)==len(blocks)
        params=[x.split(b":")[0] for _,ps in blocks for x in ps.split(b",") if x]
        assert len(params)==len(set(params)),name
        chunks=re.split(rb"^block (\w+)\([^)]*\)\n",body,flags=re.M)
        edges={}
        for i in range(1,len(chunks),2):
            targets=[]
            for line in chunks[i+1].splitlines():
                if line.startswith(b"  jump "):targets+=re.findall(rb"^  jump (\w+)\(",line)
                if line.startswith(b"  branch "):targets+=re.findall(rb" (\w+)\(",line)
            edges[chunks[i].decode()]={x.decode() for x in targets}
            assert edges[chunks[i].decode()]<=names
        pending=[re.search(rb"entry\((\w+)\)",body)[1].decode()]
        seen=set()
        while pending:
            name2=pending.pop()
            if name2 in seen:continue
            seen.add(name2);pending.extend(edges[name2]-seen)
        assert seen==names,(name,names-seen)
        graphs[name]=dict(blocks=len(names),all_reachable=True,unique_block_parameters=True)
    return graphs

def compose():
    for path,want in PINS.items():assert sha((ROOT/path).read_bytes())==want,path
    pending_abi=(ROOT/"compatibility/disk-init-current-mm-pending-v1-abi.json").read_bytes()
    assert blob(pending_abi)==PENDING_ABI_BLOB
    contract=json.loads(pending_abi)
    assert contract["export"]==PENDING and contract["machine_argument_words"]==5
    assert contract["workspace"]["candidate"]==[PENDING_AT,STAGING_AT]
    assert contract["workspace"]["private_staging"]==[STAGING_AT,PENDING_END]
    assert contract["workspace"]["packet"]==[PACKET_AT,WORK_BYTES]
    assert contract["workspace"]["capture_ready_offsets"]==[123040,131912]
    caller_author=(ROOT/"tools/author_disk_init_exec_joint_path_reserve_v1.py").read_bytes()
    assert blob(caller_author)==CALLER_AUTHOR_BLOB
    assert b't.clear_ready("pw", CAPTURE_READY)' in caller_author
    assert PENDING_END==OUTPUT and OUTPUT+OUTPUT_BYTES<=123040<131912<PACKET_AT
    assert PACKET_AT+PACKET_BYTES==WORK_BYTES
    legacy=functions((ROOT/"src/disk_init_usercopy_plan.hepta").read_bytes())
    provider=functions((ROOT/"src/disk_init_current_mm_pending_v1.hepta").read_bytes())
    parts=[];inverse={}
    for name in LEGACY:
        old=legacy[name];new=old.replace(b"ac_",b"ttc_")
        assert new.replace(b"ttc_",b"ac_")==old
        parts.append(new)
        inverse[name]=dict(private_name=name.replace("ac_","ttc_"),bytes=len(old),sha256=sha(old),complete_inverse_equal=True)
    for name in MUTABLE:
        old=provider[name];new=old.replace(b"cmp_",b"xtt_")
        assert new.replace(b"xtt_",b"cmp_")==old
        parts.append(new)
        inverse[name]=dict(private_name=name.replace("cmp_","xtt_"),bytes=len(old),sha256=sha(old),complete_inverse_equal=True)
    t=Writer();entry(t);old_mm(t);make(t)
    header=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORT+")\n"
        "import "+PENDING+"(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n").encode()
    source=header+t.result()+b"".join(parts)
    graphs=check_source(source)
    abi=dict(schema="heptakernel.disk-init-exec-terminal-tables.v1",
        status="SOURCE_ONLY",source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source),source_sha256=sha(source),
        export=EXPORT,profile="hepta.hia.program.disjoint.v1",machine_argument_words=5,
        parameters=["u64","readbuf","mutbuf"],exact_root_bytes=[CONTEXT_BYTES,WORK_BYTES],result="u64",
        effects=["read","write","trap"],
        ordinary_import=dict(name=PENDING,parameters=["u64","readbuf","mutbuf"],machine_argument_words=5,
            source_sha256=PINS["src/disk_init_current_mm_pending_v1.hepta"],
            current_status="Full incoming actual joint admission status, never a synthesized zero or report-derived status.",
            current_return="Only this invocation's exact zero pending return permits data production."),
        output=dict(region=[OUTPUT,OUTPUT+OUTPUT_BYTES],bytes=OUTPUT_BYTES,magic="HKXTT001",version=1,
            header=[OUTPUT,OUTPUT+256],zero_header_tail=[OUTPUT+216,OUTPUT+4096],
            pd=[PD,PD+4096],pt=[PT,PT+4096],empty_anonymous=[ANONYMOUS,ANONYMOUS+4096],
            anonymous_target="context[80 or 88], selected by ((fresh pending exec_generation - 1) & 1)",
            selected_index="Opposite the admitted old active table; old book generation plus one.",
            physical_destinations="PD=unique lease PA[6], PT=unique lease PA[7]; anonymous target is the configured embedded kernel table, not a ninth allocation.",
            pd1="selected configured anonymous table physical address | 7",
            pdpt1="unique lease PA[6] | 7, comparison data only",
            complete_shadow="Copy all original 8192 bound bytes, then change only the private new PD[1] word.",
            header_fields={str(k):v for k,v in {
              0:"magic",8:"version",16:"bytes",24:"page_bytes",32:"pml4",40:"pdpt",48:"old_user_pd",
              56:"new_user_pd",64:"new_user_pt",72:"context_numeric_base",80:"anonymous_table_a",
              88:"anonymous_table_b",96:"old_book_generation",104:"pending_exec_generation",
              112:"old_active",120:"new_active",128:"anonymous_target",136:"candidate_pdpt1",
              144:"candidate_pd1",152:"pending_offset",160:"pending_record_offset",168:"original_shadow_offset",
              176:"pd_relative",184:"pt_relative",192:"anonymous_relative",200:"joint_frame_count",208:"pending_phase"}.items()}),
        preserved=dict(context=[0,CONTEXT_BYTES],authoritative_lease=[0,20480],original_bundle=[0,65536],
            original_shadow=[SHADOW_AT,SHADOW_AT+SHADOW_BYTES],observation=[65536,65600],
            packet=[PACKET_AT,WORK_BYTES],capture_readies=[123040,131912],
            pending_owned_regions=[PENDING_AT,PENDING_END],
            pending_note="Only the unchanged pending provider writes its candidate/staging. New local stores are confined to the terminal-table output."),
        geometry=dict(complete_original_config_inverse=True,complete_original_history_inverse=True,
            complete_old_active_table_inverse=True,configured_table_a="context numeric base + 32768",
            configured_table_b="context numeric base + 36864",
            configured_pool="context numeric base + 40960",configured_claim="context numeric base + 53312",
            kernel_numeric_extents_and_disjointness="Unchanged ac_config/ac_numeric/ac_disjoint checks.",
            old_active_checked_before_index=True,pending_generation_no_wrap="Enforced by exact imported constructor and current-MM owner.",
            arbitrary_parent_parameter=False),
        order=["Exact descriptor extents before payload access.",
            "Clear only the new output; call the actual pending constructor with unchanged current status and same roots.",
            "Forward every complete nonzero provider result unchanged.",
            "Require complete retained bootstrap config/history and old active anonymous table; require exact embedded pool/claim numeric relations.",
            "Read the fresh pending generation and authoritative lease table frames after all provider loans end.",
            "Copy the complete admitted original shadow into separate output, set only PD[1], retain a wholly zero anonymous page.",
            "Bind generation, roots, destinations and offsets in the private header; write its magic last."],
        failure=dict(invalid_extents=-22,invalid_extents_payload_accesses=0,invalid_bootstrap_layout_or_active_table=-22,
            provider_nonzero_full_u64_forwarded=True,new_output_zero_after_any_valid_extent_refusal=True,
            later_refusal_pending="An already successful pending candidate remains private data; it cannot override this nonzero current return."),
        caller_preconditions=["The scalar is the actual current joint-admission return for these same original allocations.",
            "Context and work are resident stable disjoint roots under continuous exclusive nonreentrant ownership, with one authoritative eight-frame lease.",
            "The old capture operation and every prepare/capture loan have ended; its ready markers are revoked before reusing this explicitly reserved interval.",
            "No CPU, DMA, interrupt or PMM writer may interfere through admission, pending production, table preparation and eventual terminal use.",
            "Numeric configuration bytes are not physical provenance; the installed caller authenticates these original physical roots and embedded table ownership.",
            "Consume this candidate only with this current exact zero return. Copied bytes or an old READY magic create no allocation, release or publication authority.",
            "On refusal, the caller retains the private lease and must use the original abort protocol when abandoning exec."],
        terminal_obligations=["The candidate does not materialize any physical page or change live context, anonymous tables, PML4, PDPT or CR3.",
            "A separately qualified exclusive terminal must authenticate actual current topology and materialize all six data pages, both new table frames and the selected inactive embedded anonymous table.",
            "Publish the intended parent only under the owned hardware transition, with complete low/high shared-PDPT alias and global/non-global TLB retirement.",
            "Settle all old six, anonymous and heap owners and the single eight-frame lease; only after retirement/free/history updates may a committed phase2 current-MM state be admitted.",
            "Retain allowed FD/pin/NONBLOCK fragments, syscall-frame lifetime and failure/rollback ownership; do not copy the old full packet after_context over current PMM.",
            "The resulting committed state must satisfy the versioned planner/transfer, including nonzero PD[1] even for an empty anonymous book."],
        complete_helper_inverse=inverse,pins=PINS,
        abi_git_bindings={"compatibility/disk-init-current-mm-pending-v1-abi.json":PENDING_ABI_BLOB,
            "tools/author_disk_init_exec_joint_path_reserve_v1.py":CALLER_AUTHOR_BLOB},
        functions=len(graphs),source_graph=graphs,compiler_qualified=False,source_data_qualified=False,
        complete_graph_stack="UNQUALIFIED",runtime_qualified=False,default_runtime_adopted=False,
        native_subject_executions=0,guest_executions=0,hardware_publications=0,physical_frame_accesses=0,
        new_allocation_or_release_authority=False,full_linux_acceptance="HOLD")
    return source,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args()
    source,abi=compose()
    if a.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status="PASS",source_bytes=len(source),source_sha256=sha(source),
        abi_bytes=len(abi),abi_sha256=sha(abi),functions=11,ordinary_imports=1,
        source_only=True,native_subject_executions=0,guest_executions=0),sort_keys=True))

if __name__=="__main__":main()
