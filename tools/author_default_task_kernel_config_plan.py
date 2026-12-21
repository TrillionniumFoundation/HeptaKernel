#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary HIA plans for a shared supervisor configuration-page table."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration table author requires assertions")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/default_task_kernel_config_plan.hepta"
ABI = ROOT / "compatibility/default-task-kernel-config-plan-abi.json"
ORIGINAL = ROOT / "src/default_task_domain_paging.hepta"
ORIGINAL_SHA = "4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f"
EXPORTS = ("native_default_task_kernel_config_plan", "native_default_task_kernel_config_plan_check")
REQUEST_MAGIC = int.from_bytes(b"HKCTQ001", "little")
RECEIPT_MAGIC = int.from_bytes(b"HKCTP001", "little")
BASE, SPAN, PAGE, LIMIT, NX = 0x400000, 0x200000, 4096, 0x5de000, 1 << 63
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def helpers():
    raw = ORIGINAL.read_bytes()
    assert digest(raw) == ORIGINAL_SHA
    rows, bodies = [], []
    for name in ("pg_read", "pg_read_mut", "pg_write"):
        match = re.search(rb"(?m)^fn " + name.encode() + rb"\(", raw)
        assert match
        end = raw.index(b"\nend\n", match.start()) + 5
        before = raw[match.start():end]
        after = before.replace(b"pg_", b"kcp_")
        rows.append(dict(original=name,derived=name.replace("pg_","kcp_"),
                         original_sha256=digest(before),derived_sha256=digest(after)))
        bodies.append(after.decode())
    return "\n".join(bodies), rows
def entry(name, mutable):
    view = "mutbuf" if mutable else "readbuf"
    target = "kcp_prepare" if mutable else "kcp_check"
    effects = "read,write,trap" if mutable else "read,trap"
    return f'''fn {name}(request:readbuf,table:{view},receipt:{view}) -> (u64) effects({effects}) entry(start)
block start(request:readbuf,table:{view},receipt:{view})
  request_len:usize = buffer.len(request)
  request_size:usize = const() {{"value":64}}
  request_ok:bool = compare.eq(request_len,request_size)
  table_len:usize = buffer.len(table)
  table_size:usize = const() {{"value":4096}}
  table_ok:bool = compare.eq(table_len,table_size)
  receipt_len:usize = buffer.len(receipt)
  receipt_size:usize = const() {{"value":128}}
  receipt_ok:bool = compare.eq(receipt_len,receipt_size)
  pair:bool = bool.and(request_ok,table_ok)
  shapes:bool = bool.and(pair,receipt_ok)
  branch shapes admit(request,table,receipt) shape()
block admit(a_request:readbuf,a_table:{view},a_receipt:{view})
  valid:bool = call(a_request) {{"function":"kcp_request_valid"}}
  branch valid work(a_request,a_table,a_receipt) shape()
block work(w_request:readbuf,w_table:{view},w_receipt:{view})
  result:u64 = call(w_request,w_table,w_receipt) {{"function":"{target}"}}
  ret(result)
block shape()
  error:u64 = const() {{"value":18446744073709551594}}
  ret(error)
end
'''
def request_valid():
    lines = ["fn kcp_request_valid(request:readbuf) -> (bool) effects(read,trap) entry(start)",
             "block start(request:readbuf)"]
    for i in range(8):
        lines += [f'  off{i}:usize = const() {{"value":{i*8}}}',
                  f'  q{i}:u64 = call(request,off{i}) {{"function":"kcp_read"}}']
    checks = []
    for i, value in ((0,REQUEST_MAGIC),(1,1),(2,BASE),(3,SPAN),(7,0)):
        lines += [f'  want{i}:u64 = const() {{"value":{value}}}',
                  f'  check{i}:bool = compare.eq(q{i},want{i})']
        checks.append(f"check{i}")
    lines += [
      f'  lower:u64 = const() {{"value":{BASE}}}',
      f'  ceiling:u64 = const() {{"value":{LIMIT}}}',
      '  mask:u64 = const() {"value":4095}',
      '  zero:u64 = const() {"value":0}',
      '  joined0:u64 = bit.or(q4,q5)',
      '  joined1:u64 = bit.or(joined0,q6)',
      '  bits:u64 = bit.and(joined1,mask)',
      '  aligned:bool = compare.eq(bits,zero)',
      '  config_lower:bool = compare.ge(q4,lower)',
      '  table_lower:bool = compare.ge(q5,lower)',
      '  config_upper:bool = compare.lt(q4,q6)',
      '  table_upper:bool = compare.lt(q5,q6)',
      '  end_lower:bool = compare.gt(q6,lower)',
      '  end_upper:bool = compare.le(q6,ceiling)',
      '  distinct:bool = compare.ne(q4,q5)']
    checks += ["aligned","config_lower","table_lower","config_upper","table_upper",
               "end_lower","end_upper","distinct"]
    value = checks[0]
    for i, other in enumerate(checks[1:]):
        next_value = f"all{i}"
        lines.append(f"  {next_value}:bool = bool.and({value},{other})")
        value = next_value
    return "\n".join(lines+[f"  ret({value})","end",""])
LEAF = f'''fn kcp_leaf(config:u64,index:u64) -> (u64) effects() entry(start)
block start(config:u64,index:u64)
  base:u64 = const() {{"value":{BASE}}}
  page:u64 = const() {{"value":4096}}
  offset:u64 = int.mul.wrap(index,page)
  physical:u64 = int.add.wrap(base,offset)
  readonly:bool = compare.eq(physical,config)
  read_flags:u64 = const() {{"value":{NX|1}}}
  write_flags:u64 = const() {{"value":{NX|3}}}
  flags:u64 = select(readonly,read_flags,write_flags)
  entry:u64 = bit.or(physical,flags)
  ret(entry)
end
'''
ZERO = '''fn kcp_zero(bytes:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(bytes:mutbuf)
  zero:usize = const() {"value":0}
  jump loop(bytes,zero)
block loop(loop_bytes:mutbuf,index:usize)
  length:usize = buffer.len(loop_bytes)
  more:bool = compare.lt(index,length)
  branch more octet(loop_bytes,index) valid()
block octet(octet_bytes:mutbuf,at:usize)
  value:u8 = buffer.load(octet_bytes,at)
  blank:u8 = const() {"value":0}
  equal:bool = compare.eq(value,blank)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(at,one)
  branch equal loop(octet_bytes,next) invalid()
block valid()
  yes:bool = const() {"value":true}
  ret(yes)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
'''

def receipt_word():
    constants = {0:RECEIPT_MAGIC,1:1,2:128,3:4096,8:BASE,9:SPAN,
                 12:NX|3,13:512,14:LIMIT,15:0}
    lines = ["fn kcp_receipt_word(request:readbuf,index:u64) -> (u64) effects(read,trap) entry(start)",
             "block start(request:readbuf,index:u64)","  jump choose0(request,index)"]
    for i in range(15):
        lines += [f"block choose{i}(req{i}:readbuf,idx{i}:u64)",
                  f'  number{i}:u64 = const() {{"value":{i}}}',
                  f"  match{i}:bool = compare.eq(idx{i},number{i})",
                  f"  branch match{i} value{i}(req{i}) choose{i+1}(req{i},idx{i})"]
    lines += ["block choose15(req15:readbuf,idx15:u64)","  jump value15(req15)"]
    for i in range(16):
        lines.append(f"block value{i}(value_req{i}:readbuf)")
        if i in constants:
            lines.append(f'  result{i}:u64 = const() {{"value":{constants[i]}}}')
        else:
            offset = {4:32,5:40,6:48,7:40,10:32,11:32}[i]
            lines += [f'  value_offset{i}:usize = const() {{"value":{offset}}}',
                      f'  input{i}:u64 = call(value_req{i},value_offset{i}) {{"function":"kcp_read"}}']
            if i in (4,5,6):
                lines += [f"  ret(input{i})"];continue
            if i in (7,11):
                flags = NX | (3 if i == 7 else 1)
                lines += [f'  flags{i}:u64 = const() {{"value":{flags}}}',
                          f"  result{i}:u64 = bit.or(input{i},flags{i})"]
            else:
                lines += [f'  base{i}:u64 = const() {{"value":{BASE}}}',
                          f"  delta{i}:u64 = int.sub.wrap(input{i},base{i})",
                          f'  shift{i}:u64 = const() {{"value":12}}',
                          f"  result{i}:u64 = int.shr.checked(delta{i},shift{i})"]
        lines.append(f"  ret(result{i})")
    return "\n".join(lines+["end",""])
PREPARE = '''fn kcp_prepare(request:readbuf,table:mutbuf,receipt:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,table:mutbuf,receipt:mutbuf)
  table_blank:bool = call(table) {"function":"kcp_zero"}
  branch table_blank receipt_test(request,table,receipt) busy()
block receipt_test(r_request:readbuf,r_table:mutbuf,r_receipt:mutbuf)
  receipt_blank:bool = call(r_receipt) {"function":"kcp_zero"}
  branch receipt_blank write(r_request,r_table,r_receipt) busy()
block write(w_request:readbuf,w_table:mutbuf,w_receipt:mutbuf)
  result:u64 = call(w_request,w_table,w_receipt) {"function":"kcp_emit"}
  ret(result)
block busy()
  error:u64 = const() {"value":18446744073709551600}
  ret(error)
end
'''

EMIT = '''fn kcp_emit(request:readbuf,table:mutbuf,receipt:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,table:mutbuf,receipt:mutbuf)
  config_offset:usize = const() {"value":32}
  config:u64 = call(request,config_offset) {"function":"kcp_read"}
  zero:u64 = const() {"value":0}
  jump tables(request,table,receipt,config,zero)
block tables(t_request:readbuf,t_table:mutbuf,t_receipt:mutbuf,t_config:u64,t_index:u64)
  count:u64 = const() {"value":512}
  more:bool = compare.lt(t_index,count)
  first:u64 = const() {"value":1}
  branch more table_word(t_request,t_table,t_receipt,t_config,t_index) receipts(t_request,t_table,t_receipt,first)
block table_word(w_request:readbuf,w_table:mutbuf,w_receipt:mutbuf,w_config:u64,w_index:u64)
  leaf:u64 = call(w_config,w_index) {"function":"kcp_leaf"}
  eight:u64 = const() {"value":8}
  offset:u64 = int.mul.wrap(w_index,eight)
  position:usize = int.cast(offset) {"mode":"wrap"}
  written:u32 = call(w_table,position,leaf) {"function":"kcp_write"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(w_index,one)
  jump tables(w_request,w_table,w_receipt,w_config,next)
block receipts(r_request:readbuf,r_table:mutbuf,r_receipt:mutbuf,r_index:u64)
  receipt_count:u64 = const() {"value":16}
  receipt_more:bool = compare.lt(r_index,receipt_count)
  branch receipt_more receipt_word(r_request,r_table,r_receipt,r_index) publish(r_table,r_receipt)
block receipt_word(v_request:readbuf,v_table:mutbuf,v_receipt:mutbuf,v_index:u64)
  value:u64 = call(v_request,v_index) {"function":"kcp_receipt_word"}
  width:u64 = const() {"value":8}
  displacement:u64 = int.mul.wrap(v_index,width)
  at:usize = int.cast(displacement) {"mode":"wrap"}
  saved:u32 = call(v_receipt,at,value) {"function":"kcp_write"}
  step:u64 = const() {"value":1}
  following:u64 = int.add.wrap(v_index,step)
  jump receipts(v_request,v_table,v_receipt,following)
block publish(p_table:mutbuf,p_receipt:mutbuf)
  magic:u64 = const() {"value":MAGIC_RECEIPT}
  origin:usize = const() {"value":0}
  committed:u32 = call(p_receipt,origin,magic) {"function":"kcp_write"}
  success:u64 = const() {"value":0}
  ret(success)
end
'''.replace("MAGIC_RECEIPT",str(RECEIPT_MAGIC))
CHECK = '''fn kcp_check(request:readbuf,table:readbuf,receipt:readbuf) -> (u64) effects(read,trap) entry(start)
block start(request:readbuf,table:readbuf,receipt:readbuf)
  config_at:usize = const() {"value":32}
  config:u64 = call(request,config_at) {"function":"kcp_read"}
  zero:u64 = const() {"value":0}
  jump tables(request,table,receipt,config,zero)
block tables(t_request:readbuf,t_table:readbuf,t_receipt:readbuf,t_config:u64,t_index:u64)
  count:u64 = const() {"value":512}
  more:bool = compare.lt(t_index,count)
  first:u64 = const() {"value":0}
  branch more table_word(t_request,t_table,t_receipt,t_config,t_index) receipts(t_request,t_table,t_receipt,first)
block table_word(w_request:readbuf,w_table:readbuf,w_receipt:readbuf,w_config:u64,w_index:u64)
  expected:u64 = call(w_config,w_index) {"function":"kcp_leaf"}
  eight:u64 = const() {"value":8}
  offset:u64 = int.mul.wrap(w_index,eight)
  position:usize = int.cast(offset) {"mode":"wrap"}
  actual:u64 = call(w_table,position) {"function":"kcp_read"}
  equal:bool = compare.eq(actual,expected)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(w_index,one)
  branch equal tables(w_request,w_table,w_receipt,w_config,next) mismatch()
block receipts(r_request:readbuf,r_table:readbuf,r_receipt:readbuf,r_index:u64)
  receipt_count:u64 = const() {"value":16}
  receipt_more:bool = compare.lt(r_index,receipt_count)
  branch receipt_more receipt_word(r_request,r_table,r_receipt,r_index) success()
block receipt_word(v_request:readbuf,v_table:readbuf,v_receipt:readbuf,v_index:u64)
  wanted:u64 = call(v_request,v_index) {"function":"kcp_receipt_word"}
  width:u64 = const() {"value":8}
  displacement:u64 = int.mul.wrap(v_index,width)
  at:usize = int.cast(displacement) {"mode":"wrap"}
  got:u64 = call(v_receipt,at) {"function":"kcp_read"}
  same:bool = compare.eq(got,wanted)
  step:u64 = const() {"value":1}
  following:u64 = int.add.wrap(v_index,step)
  branch same receipts(v_request,v_table,v_receipt,following) mismatch()
block success()
  okay:u64 = const() {"value":0}
  ret(okay)
block mismatch()
  error:u64 = const() {"value":18446744073709551611}
  ret(error)
end
'''

def render():
    helper_text, derived = helpers()
    body = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
    body += "exports(" + ",".join(EXPORTS) + ")\n"
    body += "\n".join((entry(EXPORTS[0],True),entry(EXPORTS[1],False),helper_text,
                      request_valid(),LEAF,ZERO,receipt_word(),PREPARE,EMIT,CHECK))
    body = "\n".join(line for line in body.splitlines() if line.strip()) + "\n"
    raw = body.encode()
    contract = dict(schema="heptakernel.default-task-kernel-config-plan-abi.v1",
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(raw),source_sha256=digest(raw),
        profile="hepta.hia.program.disjoint.v1",
        exports={
          EXPORTS[0]:dict(parameters=["readbuf","mutbuf","mutbuf"],root_bytes=[64,4096,128],
                         result="u64",effects=["read","write","trap"]),
          EXPORTS[1]:dict(parameters=["readbuf","readbuf","readbuf"],root_bytes=[64,4096,128],
                         result="u64",effects=["read","trap"])},
        request=dict(bytes=64,words=["magic","version","mapping_base","mapping_bytes",
            "configuration_physical","table_physical","resident_end","reserved"],
            magic_ascii="HKCTQ001",version=1,mapping_base=BASE,mapping_bytes=SPAN,reserved=0,
            configuration_and_table_distinct=True,physical_pages_aligned=PAGE,
            full_pages_below_resident_end=True,resident_end_maximum=LIMIT),
        receipt=dict(bytes=128,words=["magic","version","receipt_bytes","table_bytes",
            "configuration_physical","table_physical","resident_end","supervisor_parent_entry",
            "mapping_base","mapping_bytes","configuration_index","configuration_leaf",
            "other_leaf_flags","leaf_count","resident_end_ceiling","reserved"],
            magic_ascii="HKCTP001",magic_written_after_all_other_output_bytes=True,
            atomic_or_concurrent_publication_qualified=False),
        leaves=dict(entries=512,page_bytes=PAGE,mapping=[BASE,BASE+SPAN],
            configuration_flags=NX|1,other_flags=NX|3,parent_flags=NX|3,
            supervisor_only=True,executable=False,accessed_and_dirty_initially_clear=True),
        graph=dict(objects=1,abi_records=2,external_calls=0,native_gate_capacity=24),
        errors=dict(shape_or_invalid_request=-22,nonempty_output=-16,plan_mismatch=-5),
        source_helpers=dict(source=str(ORIGINAL.relative_to(ROOT)),sha256=ORIGINAL_SHA,
                            definition_prefix_only="pg_ -> kcp_",functions=derived),
        standalone_stack=dict(capacity=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096),
        boundaries=dict(ordinary_buffers_only=True,physical_ownership_verified=False,
            page_table_installation=False,cr3_reload=False,write_protect_verified=False,
            no_writable_aliases_verified=False,actual_hardware_permissions_verified=False,
            default_runtime_changed=False,full_linux_acceptance="HOLD"))
    return {SOURCE:raw,ABI:(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare",action="store_true")
    args=parser.parse_args();rows=[]
    for path,raw in render().items():
        if args.prepare and not path.exists():
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as stream:stream.write(raw)
        assert path.read_bytes()==raw
        rows.append(dict(path=str(path),bytes=len(raw),sha256=digest(raw)))
    print(json.dumps(rows,sort_keys=True))
if __name__=="__main__":
    main()
