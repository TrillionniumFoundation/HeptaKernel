#!/usr/bin/env python3
"""Static ordinary cross-DSO stack proof with exact resolved PLT bindings."""
import argparse,ctypes as C,hashlib,json,struct,shutil,subprocess,sys,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
LOCK=ROOT/"compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json"
RECEIPT=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-convergence-v1-20261224.json"
MATH_REBASE=0x10000000
ENC={"cqo":(bytes.fromhex("4899"),""),"idiv":(bytes.fromhex("48f7f9"),"rcx"),"div":(bytes.fromhex("48f7f1"),"rcx"),"movsxd":(bytes.fromhex("4863c0"),"rax,eax"),"setge":(bytes.fromhex("0f9dc0"),"al"),"setle":(bytes.fromhex("0f9ec0"),"al"),"setl":(bytes.fromhex("0f9cc0"),"al")}
# Only ordinary scalar operations are admitted in this separate proof;
# decoder's other historical boot/privileged operations must not be reachable.
FORBIDDEN={"cli","sti","rdmsr","wrmsr","mfence","in","out","lidt","ltr","str","hlt","rep","pushf","popf","iret","iretq","syscall","sysret"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def one(cmd):return subprocess.check_output(list(map(str,cmd)),text=True,timeout=60)
def dyn_now(text):
    return text.count("(NEEDED)")==1 and "Shared library: [ordinary_math_v15.so]" in text and "SYMBOLIC BIND_NOW" in text and "Flags: NOW" in text
def plt_target(raw,address):
    if len(raw)!=6 or raw[:2]!=b"\xff\x25":raise ValueError("not exact RIP indirect JMP stub")
    return address+6+int.from_bytes(raw[2:],"little",signed=True)
def dynamic_bind(ext_e,ext_p,math_e,math_p,external):
    # Derive exact PLT slot -> GOT offset from immutable bytes, not string labels.
    plt=ext_e["sections"][".plt"];rel=ext_e["sections"][".rela.plt"];got=ext_e["sections"][".got"]
    assert plt["size"]==16*(len(external)+1) and rel["size"]==24*len(external)
    assert dyn_now(one(["readelf","-Wd",ext_p]))
    sy={}
    for line in one(["readelf","-W","--dyn-syms",ext_p]).splitlines():
        f=line.split()
        if len(f)>=8 and f[-2]=="UND" and f[-1] in external:sy[int(f[0].rstrip(":"))]=f[-1]
    assert set(sy.values())==external and len(sy)==len(external)
    # One isolated helper process, exact DSO files. Verify loaded text and
    # actual eager slot values read only from these owned ordinary test images.
    ml=C.CDLL(str(math_p),mode=2);el=C.CDLL(str(ext_p),mode=2)
    def base(lib,e,n):
        ptr=C.cast(getattr(lib,n),C.c_void_p).value
        b=ptr-e["symbols"][n]["value"];t=e["sections"][".text"]
        assert C.string_at(b+t["address"],t["size"])==t["data"];return b
    math_base=base(ml,math_e,next(iter(sorted(external))))
    local=next(x for x in sorted(ext_e["symbols"]) if x.startswith("native_linux_") and ext_e["symbols"][x]["value"] and x not in external)
    ext_base=base(el,ext_e,local)
    mapping={};rows=[]
    for i in range(len(external)):
        go,info,add=struct.unpack_from("<QQq",rel["data"],i*24);idx=info>>32
        assert info&0xffffffff==7 and add==0 and idx in sy and got["address"]<=go<got["address"]+got["size"]-7
        n=sy[idx];off=(i+1)*16;address=plt["address"]+off;raw=plt["data"][off:off+6]
        assert plt_target(raw,address)==go
        # Old original code's direct CALL target is the PLT slot. The eager
        # slot starts with a no-stack JMP and actual GOT equals canonical entry.
        target=math_e["symbols"][n]["value"];resolved=struct.unpack("<Q",C.string_at(ext_base+go,8))[0]
        assert resolved==math_base+target==C.cast(getattr(ml,n),C.c_void_p).value
        mapping[address]=MATH_REBASE+target;rows.append(dict(symbol=n,plt_offset=address,got_offset=go,math_symbol_offset=target,first_instruction_hex=raw.hex(),actual_resolved_to_pinned_math=True,eager_jmp_stack_bytes=0))
    # Mechanism-specific negative controls, without writing ELF or GOT memory.
    first=rows[0];raw=bytes.fromhex(first["first_instruction_hex"])
    try:plt_target(b"\x50"+raw[1:],first["plt_offset"]);raise AssertionError("mutated push accepted")
    except ValueError:pass
    assert plt_target(raw,first["plt_offset"])!=first["got_offset"]+8
    original=one(["readelf","-Wd",ext_p]);assert not dyn_now(original.replace("SYMBOLIC BIND_NOW","SYMBOLIC"))
    assert len(mapping)==len(external)
    return mapping,rows
class OrdinaryCrossAnalyzer(stack.Analyzer):
    def __init__(self,*args,pltmap,**kwargs):
        super().__init__(*args,**kwargs);self.pltmap=pltmap;self.bound_external_entries=set()
    def function(self,start,mode="native"):
        if start in self.pltmap:
            assert mode=="native";self.bound_external_entries.add(start)
            # Parent direct_target already validated the original CALL bytes.
            # Tail JMP adds no extra stack; the parent's CALL counts the return.
            return super().function(self.pltmap[start],mode)
        return super().function(start,mode)
def proof_side(side,d,lock,receipt,baseline):
    ext_p=d/"ordinary_scalar_extension_v1.so";math_p=d/"ordinary_math_v15.so"
    ext_b=ext_p.read_bytes();math_b=math_p.read_bytes()
    assert ident(ext_b)==receipt["positive"][side]["extension"] and ident(math_b)==lock["math_library"]
    ext_e=elf(ext_b);math_e=elf(math_b)
    external={n for n,v in lock["remaining_typed_import_edges"].items() if v["provider"]=="math_dso"}
    pltmap,bindings=dynamic_bind(ext_e,ext_p,math_e,math_p,external)
    ext=ext_e["sections"][".text"];math=math_e["sections"][".text"];assert ext["address"]+ext["size"]<MATH_REBASE
    x=stack.decode(ext["data"],ext["address"],shutil.which("objdump"));y=stack.decode(math["data"],MATH_REBASE+math["address"],shutil.which("objdump"));assert not set(x)&set(y)
    sites=[]
    for addr,ins in x.items():
        if ins.operation=="call":
            target=stack.direct_target(ins)
            if target in pltmap:sites.append(dict(call_site=addr,plt_offset=target,raw=ins.raw.hex()))
        elif ins.operation in ("jmp",*stack.CONDITIONAL):
            assert stack.direct_target(ins) not in pltmap
    assert len(sites)==sum(lock["remaining_typed_import_edges"][n]["calls"] for n in external)==22
    per_plt={p:sum(x["plt_offset"]==p for x in sites) for p in pltmap}
    assert all(per_plt[x["plt_offset"]]==lock["remaining_typed_import_edges"][x["symbol"]]["calls"] for x in bindings)
    common={n for d in lock["exact_shared"] for n in d["exports"]};local={n for d in lock["exclusive"] for n in d["exports"]}
    symbols={n:ext_e["symbols"][n]["value"] for n in local};symbols.update({n:MATH_REBASE+math_e["symbols"][n]["value"] for n in common});assert len(symbols)==124
    ins={**x,**y};stack.ORDINARY=stack.ORDINARY|set(ENC)
    an=OrdinaryCrossAnalyzer(ins,[(ext["address"],ext["address"]+ext["size"]),(MATH_REBASE+math["address"],MATH_REBASE+math["address"]+math["size"])],symbols,-1,16384,pltmap=pltmap)
    results={}
    for n,address in sorted(symbols.items()):
        q=an.function(address);bound=3*(q["bytes"]+8)+4096;assert q["return_sites"] and bound<=16384
        results[n]=dict(raw=q["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
    assert an.bound_external_entries==set(pltmap)
    def safe(q):return q.operation in ENC and (q.raw,q.operands)==ENC[q.operation]
    extended=[ins[a] for a in an.decoded_reachable if ins[a].operation in ENC];assert extended and all(safe(q) for q in extended)
    assert not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp")) and not safe(stack.Instruction(0,bytes.fromhex("0f9c01"),"setl","BYTE PTR [rcx]"))
    assert not any(ins[a].operation in FORBIDDEN for a in an.decoded_reachable)
    old=baseline["stack"][side];assert set(old)==set(results);diff={n:dict(old=old[n],new=results[n]) for n in results if old[n]!=results[n]}
    assert not diff
    return dict(status="PASS",side=side,extension=ident(ext_b),math=ident(math_b),actual_loaded_text_verified=True,eager_bindings=bindings,actual_direct_plt_calls=sites,external_sites_count=len(sites),static_negative_controls=["alter first JMP opcode","wrong GOT offset","remove BIND_NOW declaration","memory/SP decoder controls"],exact_original_124_stack_bounds_equal=True,stack=results,maximum=max(x["conservative"] for x in results.values()),reachable_instructions=len(an.decoded_reachable),extended_reachable_opcodes=len(extended),no_privileged_operations_reachable=True,actual_reachable_operation_names=sorted({ins[a].operation for a in an.decoded_reachable}))
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--convergence-output",type=Path,required=True);p.add_argument("--original-pack-proof",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--side",choices=("forward","reverse"))
    a=p.parse_args();d=a.convergence_output.resolve(strict=True);original=a.original_pack_proof.resolve(strict=True);o=a.output.resolve()
    lock=json.loads(LOCK.read_bytes());receipt=json.loads(RECEIPT.read_bytes());baseline=json.loads((original/"report.json").read_bytes())
    assert receipt["status"]=="PASS_ORDINARY_EXTERNAL_DSO_CONVERGENCE" and baseline["status"]=="PASS" and len(baseline["stack"]["forward"])==124
    prior_lock=json.loads((ROOT/"compatibility/native-linux-ordinary-scalar-pack-entry-v1.json").read_bytes());pr=prior_lock["prior_receipt"];b=(ROOT/pr["path"]).read_bytes();assert ident(b)=={k:pr[k] for k in ("bytes","sha256")}
    frozen=json.loads(b);assert frozen["status"]=="PASS" and frozen["stack"]==baseline["stack"]
    for side in ("forward","reverse"):assert receipt["positive"][side]["observed"]["math_provider_loaded"]==1 and receipt["positive"][side]["observed"]["old_full_pack_loaded"]==0
    if a.side:
        q=proof_side(a.side,d/a.side,lock,receipt,baseline);o.write_text(json.dumps(q,sort_keys=True,indent=2)+"\n");return
    assert a.output==o and not o.exists() and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False,convergence_receipt=ident(RECEIPT.read_bytes()),decoder_sha256=ident(Path(stack.__file__).read_bytes())["sha256"],sides={})
    try:
        assert r["decoder_sha256"]=="5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"
        for side in ("forward","reverse"):
            q=o/(side+".json");z=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--convergence-output",str(d),"--original-pack-proof",str(original),"--output",str(q),"--side",side],capture_output=True,timeout=180)
            (o/(side+".stdout")).write_bytes(z.stdout);(o/(side+".stderr")).write_bytes(z.stderr);assert z.returncode==0,side
            r["sides"][side]=json.loads(q.read_bytes())
        r.update(status="PASS_ORDINARY_EXTERNAL_STACK",whole_linux_acceptance="HOLD",actual_native_exports=124,static_stack_bounds=248,original_margin_formula="3*(raw+8)+4096",capacity=16384)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],[(n,x["maximum"],x["reachable_instructions"]) for n,x in r["sides"].items()])
if __name__=="__main__":main()
