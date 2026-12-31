#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author exact full-byte retirement-plan validation over three disjoint roots."""
from pathlib import Path
import argparse,hashlib,json,re
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_exec_old_mm_retire_validate_v1.hepta"
ABI=ROOT/"compatibility/disk-init-exec-old-mm-retire-validate-v1-abi.json"
PROVIDER_SOURCE=ROOT/"src/disk_init_exec_old_mm_retire_plan_v1.hepta"
OWNER_SOURCE=ROOT/"src/disk_init_current_mm_ownership_v1.hepta"
PROVIDER="native_disk_init_exec_old_mm_retire_plan_v1"
EXPORT="native_disk_init_exec_old_mm_retire_validate_v1"
PROVIDER_SHA="5bbed635c8393b307b17c8386e942f4f2b610cd57b82b575fa7a85cfbaa2b7d9"
OWNER_SHA="04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb"
HIA=r"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_exec_old_mm_retire_validate_v1)
import native_disk_init_exec_old_mm_retire_plan_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_disk_init_exec_old_mm_retire_validate_v1(owners:readbuf,plan:readbuf,scratch:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(owners:readbuf,plan:readbuf,scratch:mutbuf)
  v_ol:usize = buffer.len(owners)
  v_pl:usize = buffer.len(plan)
  v_sl:usize = buffer.len(scratch)
  v_os:usize = const() {"value":65600}
  v_ps:usize = const() {"value":36864}
  v_oc:bool = compare.eq(v_ol,v_os)
  v_pc:bool = compare.eq(v_pl,v_ps)
  v_sc:bool = compare.eq(v_sl,v_ps)
  v_c1:bool = bool.and(v_oc,v_pc)
  v_c2:bool = bool.and(v_c1,v_sc)
  branch v_c2 invoke(owners,plan,scratch) invalid()
block invoke(i_owners:readbuf,i_plan:readbuf,i_scratch:mutbuf)
  v_status:u64 = call(i_owners,i_scratch) {"function":"native_disk_init_exec_old_mm_retire_plan_v1"}
  v_zero:u64 = const() {"value":0}
  v_good:bool = compare.eq(v_status,v_zero)
  branch v_good compare(i_plan,i_scratch) refused(i_scratch,v_status)
block compare(c_plan:readbuf,c_scratch:mutbuf)
  v_view:readbuf = borrow.read(c_scratch)
  v_equal:u64 = call(c_plan,v_view) {"function":"retire_validate_equal"}
  _ = loan.end(v_view)
  v_ok:u64 = const() {"value":0}
  v_is_equal:bool = compare.eq(v_equal,v_ok)
  branch v_is_equal valid() refused(c_scratch,v_equal)
block refused(f_scratch:mutbuf,f_status:u64)
  v_begin:usize = const() {"value":0}
  v_extent:usize = const() {"value":36864}
  v_clear:u8 = const() {"value":0}
  _ = buffer.fill_range(f_scratch,v_begin,v_extent,v_clear)
  ret(f_status)
block valid()
  v_success:u64 = const() {"value":0}
  ret(v_success)
block invalid()
  v_invalid:u64 = const() {"value":18446744073709551594}
  ret(v_invalid)
end
fn retire_validate_equal(a:readbuf,b:readbuf) -> (u64) effects(read,trap) entry(start)
block start(a:readbuf,b:readbuf)
  e_zero:usize = const() {"value":0}
  jump loop(a,b,e_zero)
block loop(l_a:readbuf,l_b:readbuf,l_at:usize)
  e_limit:usize = const() {"value":36864}
  e_more:bool = compare.lt(l_at,e_limit)
  branch e_more read(l_a,l_b,l_at) equal()
block read(r_a:readbuf,r_b:readbuf,r_at:usize)
  e_left:u8 = buffer.load(r_a,r_at)
  e_right:u8 = buffer.load(r_b,r_at)
  e_same:bool = compare.eq(e_left,e_right)
  branch e_same next(r_a,r_b,r_at) unequal()
block next(n_a:readbuf,n_b:readbuf,n_at:usize)
  e_one:usize = const() {"value":1}
  e_next:usize = int.add.wrap(n_at,e_one)
  jump loop(n_a,n_b,e_next)
block unequal()
  e_bad:u64 = const() {"value":18446744073709551611}
  ret(e_bad)
block equal()
  e_good:u64 = const() {"value":0}
  ret(e_good)
end
"""
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def compose():
    assert (len(PROVIDER_SOURCE.read_bytes()),sha(PROVIDER_SOURCE.read_bytes()))==(17230,PROVIDER_SHA)
    assert (len(OWNER_SOURCE.read_bytes()),sha(OWNER_SOURCE.read_bytes()))==(81592,OWNER_SHA)
    raw=HIA.encode()
    assert raw.count(('{"function":"'+PROVIDER+'"}').encode())==1
    assert len(re.findall(rb'^fn ',raw,re.M))==2
    abi=dict(schema="heptakernel.exec-old-mm-retire-validate.v1",status="SOURCE_ONLY",
        profile="hepta.hia.program.disjoint.v1",export=EXPORT,register_words=6,
        source_bytes=len(raw),source_sha256=sha(raw),
        roots=[dict(name="owners",access="read",bytes=65600),
               dict(name="plan",access="read",bytes=36864),
               dict(name="scratch",access="write",bytes=36864)],
        provider=dict(name=PROVIDER,source=PROVIDER_SOURCE.relative_to(ROOT).as_posix(),
                      source_sha256=PROVIDER_SHA,register_words=4,actual_calls_on_valid_extents=1),
        transitive_owner_sha256=OWNER_SHA,
        invariants=["All three exact extents precede any payload access.",
                    "The complete original producer runs once on the same ownership root and scratch.",
                    "Every nonzero producer result is forwarded as a complete u64; scratch is fully cleared.",
                    "Plan bytes are read only after the original producer succeeds.",
                    "A read loan covers the complete scratch during exact 36864-byte comparison and ends before any clear.",
                    "Mismatch returns -5 and clears the complete scratch; success retains the canonical plan.",
                    "Ownership and plan roots remain read-only; no PMM, physical free or hardware operation occurs."],
        authority="Validation binds data to one stable snapshot; it grants no allocation lease, revocation, terminal authority or permission to free.",
        preconditions=["Resident disjoint roots remain stable throughout the complete call.",
                       "The caller retains continuous exclusive ownership across validation and any later terminal consumption."],
        statuses={"0":"Complete canonical bytes match.","-22":"An exact root extent is invalid; no payload access.",
                  "-5":"Complete canonical bytes differ; scratch is cleared.",
                  "other":"Full nonzero producer result; scratch is cleared."},
        runtime_qualified=False,default_runtime_adopted=False)
    return raw,abi
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true")
    args=p.parse_args();raw,abi=compose();encoded=(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()
    if args.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==encoded
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(raw);ABI.write_bytes(encoded)
    print(json.dumps(dict(status="PASS",check=args.check,source_bytes=len(raw),source_sha256=sha(raw),provider_sha256=PROVIDER_SHA),sort_keys=True))
if __name__=="__main__":main()
