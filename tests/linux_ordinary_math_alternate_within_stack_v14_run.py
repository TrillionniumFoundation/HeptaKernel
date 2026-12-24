#!/usr/bin/env python3
"""Independently reprove only alternate ordinary scalar arithmetic-within subset."""
import argparse,hashlib,json,shutil,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_cross_dso_stack_v1_run as old
PRIOR=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-alternate-stack-v14-20261224.json"
ALT=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("alternate-math-pack","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();math=a.alternate_math_pack.resolve(strict=True);assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False);r["sides"]={}
    try:
        prior=json.loads(PRIOR.read_bytes());alt=json.loads(ALT.read_bytes());assert prior["status"]=="PASS_ORIGINAL_124_STACK_WITH_ALTERNATE_V14_290_SCALAR_ARITHMETIC_WITHIN_PENDING_INDEPENDENT" and alt["status"]=="PASS_ALTERNATE_V14_ACTUAL_16K_SCALAR_STATIC_PENDING"
        matrix=prior["math_only_arithmetic_classification"];within=sorted(n for n,x in matrix.items() if x["classification"]=="WITHIN_OLD_ARITHMETIC_BOUND_NOT_CROSS_REPROOF")
        assert len(within)==166 and len(matrix)-len(within)==0
        r["fixed_prior_receipt"]=ident(PRIOR.read_bytes());r["fixed_alternate_receipt"]=ident(ALT.read_bytes());r["decoder_sha256"]=ident(Path(stack.__file__).read_bytes())["sha256"];assert r["decoder_sha256"]=="5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"
        r["excluded_over_old_bound"]=0;r["scope_math_only_scalar_candidates"]=166
        enc=dict(old.ENC);enc["setg"]=(bytes.fromhex("0f9fc0"),"al");enc["sar"]=(bytes.fromhex("48d3f8"),"rax,cl")
        def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
        assert not safe(stack.Instruction(0,bytes.fromhex("0f9f01"),"setg","BYTE PTR [rcx]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("400f9fc4"),"setg","spl"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48d3fc"),"sar","rsp,cl"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48d338"),"sar","QWORD PTR [rax],cl"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48d3f9"),"sar","rcx,cl"))
        r["scoped_exact_extension"]=dict(setg_encoding="0f9fc0",setg_operands="al",sar_encoding="48d3f8",sar_operands="rax,cl",memory_sp_other_register_controls_rejected=True,shared_decoder_unchanged=True)
        r["earlier_decoder_refusal_receipt"]=ident((ROOT/"docs/evidence/native-linux-ordinary-math-alternate-within-stack-v2-R1-HOLD-20261224.json").read_bytes())
        stack.ORDINARY=stack.ORDINARY|set(enc)
        for side,file in (("forward","ordinary_math_v15.so"),("reverse","reverse.so")):
            b=(math/file).read_bytes();assert ident(b)==alt["positive"]["forward-extension-"+side+"-math"]["math"]
            e=elf(b);t=e["sections"][".text"];ins=stack.decode(t["data"],t["address"],shutil.which("objdump"));symbols={n:e["symbols"][n]["value"] for n in within}
            rows={};setg_sites=set()
            for n,address in symbols.items():
                an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],symbols,-1,16384)
                try:
                    q=an.function(address)
                    assert q["return_sites"]>0
                    assert all(safe(ins[a]) for a in an.decoded_reachable if ins[a].operation in enc)
                    assert not any(ins[a].operation in old.FORBIDDEN for a in an.decoded_reachable)
                    setg_sites.update(a for a in an.decoded_reachable if ins[a].operation=="setg")
                    bound=3*(q["bytes"]+8)+4096
                    rows[n]=dict(status="PASS" if bound<=16384 else "HOLD_OVER_BOUND",raw=q["bytes"],conservative=bound,capacity=16384,reachable_instructions=len(an.decoded_reachable))
                except (stack.ProofError,AssertionError) as exc:
                    rows[n]=dict(status="HOLD_UNPROVEN",reason=str(exc) or "exact ordinary/decoder restriction refused")
            r["sides"][side]=dict(library=ident(b),rows=rows,actual_reachable_setg_sites=len(setg_sites),pass_count=sum(x["status"]=="PASS" for x in rows.values()),hold_count=sum(x["status"]!="PASS" for x in rows.values()))
        common_pass={n for n in within if all(r["sides"][s]["rows"][n]["status"]=="PASS" for s in r["sides"])}
        r.update(status="PASS_ALL_290_ORDINARY_SCALAR_STACK" if len(common_pass)==166 else "HOLD_PARTIAL_ORDINARY_SCALAR_STACK",both_order_pass_count=len(common_pass),within_but_unproven=sorted(set(within)-common_pass),combined_conservative_gate="PASS_290_ORDINARY_SCALAR_ONLY" if len(common_pass)==166 else "HOLD",combined_distinct_scalar_conservative_pass=124+len(common_pass),combined_remaining_scalar_hold=166-len(common_pass),buffer_scope_excluded=22,whole_math_including_buffers_conservative_gate="HOLD")
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["both_order_pass_count"],"unproven",r["within_but_unproven"])
if __name__=="__main__":main()
