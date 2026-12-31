#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the ordinary Linux timecounter state boundary; never run a subject."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_timecounter_v1.hepta"
ABI = "compatibility/native-linux-timecounter-v1-abi.json"
LOCK = "compatibility/native-linux-timecounter-v1-linux-source-lock.json"
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORTS = (
    "native_linux_timecounter_init_v1",
    "native_linux_timecounter_read_v1",
    "native_linux_timecounter_cyc2time_v1",
)
EINVAL_U64 = (1 << 64) - 22


def load_words(view, fields, *, mutable=False):
    helper = "timecounter_load_le64" if mutable else "timecounter_read_le64"
    lines = []
    for index, name in enumerate(fields):
        lines += [f'  at_{name}:usize = const() {{"value":{index * 8}}}',
                  f'  {name}:u64 = call({view},at_{name}) {{"function":"{helper}"}}']
    return "\n".join(lines) + "\n"


def store_words(view, fields, *, prefix="to"):
    lines = []
    for offset, name in fields:
        lines += [f'  {prefix}_{name}:usize = const() {{"value":{offset}}}',
                  f'  _ = call({view},{prefix}_{name},{name}) {{"function":"timecounter_store_le64"}}']
    return "\n".join(lines) + "\n"


def invalid():
    return f'''block invalid()
  error:u64 = const() {{"value":{EINVAL_U64}}}
  ret(error)
end
'''


def init_source():
    text = '''fn native_linux_timecounter_init_v1(request:readbuf,state:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,state:mutbuf)
  request_length:usize = buffer.len(request)
  state_length:usize = buffer.len(state)
  request_min:usize = const() {"value":40}
  state_min:usize = const() {"value":64}
  shape:bool = call(request_length,request_min,state_length,state_min) {"function":"timecounter_shapes"}
  branch shape admit(request,state) invalid()
block admit(input:readbuf,destination:mutbuf)
'''
    text += load_words("input", ("cycle_mask", "raw_mult", "raw_shift", "cycle_now", "start_nsec"))
    text += '''  u32_mask:u64 = const() {"value":4294967295}
  mult:u64 = bit.and(raw_mult,u32_mask)
  shift:u64 = bit.and(raw_shift,u32_mask)
  word_bits:u64 = const() {"value":64}
  shift_valid:bool = compare.lt(shift,word_bits)
  branch shift_valid publish(destination,cycle_mask,mult,shift,cycle_now,start_nsec) invalid()
block publish(output:mutbuf,p_mask:u64,p_mult:u64,p_shift:u64,p_now:u64,p_nsec:u64)
  version:u64 = const() {"value":1}
  one:u64 = const() {"value":1}
  scale:u64 = int.shl.checked(one,p_shift)
  frac_mask:u64 = int.sub.wrap(scale,one)
  frac:u64 = const() {"value":0}
'''
    text += store_words("output", ((0,"version"),(8,"p_mask"),(16,"p_mult"),(24,"p_shift"),
                                  (32,"p_now"),(40,"p_nsec"),(48,"frac_mask"),(56,"frac")))
    text += '''  okay:u64 = const() {"value":0}
  ret(okay)
'''
    return text + invalid()


def read_source():
    text = '''fn native_linux_timecounter_read_v1(state:mutbuf,result:mutbuf,cycle_now:u64) -> (u64) effects(read,write,trap) entry(start)
block start(state:mutbuf,result:mutbuf,cycle_now:u64)
  state_length:usize = buffer.len(state)
  result_length:usize = buffer.len(result)
  state_min:usize = const() {"value":64}
  result_min:usize = const() {"value":8}
  shape:bool = call(state_length,state_min,result_length,result_min) {"function":"timecounter_shapes"}
  branch shape inspect(state,result,cycle_now) invalid()
block inspect(owner:mutbuf,output:mutbuf,sample:u64)
'''
    text += load_words("owner", ("version","cycle_mask","mult","shift","last","nsec","frac_mask","frac"), mutable=True)
    text += '''  valid:bool = call(version,mult,shift,frac_mask,frac) {"function":"timecounter_state_valid"}
  branch valid advance(owner,output,sample,cycle_mask,mult,shift,last,nsec,frac_mask,frac) invalid()
block advance(state_out:mutbuf,result_out:mutbuf,now:u64,mask:u64,multiplier:u64,shift_bits:u64,previous:u64,base_nsec:u64,fraction_mask:u64,fraction:u64)
  raw_delta:u64 = int.sub.wrap(now,previous)
  delta:u64 = bit.and(raw_delta,mask)
  product:u64 = int.mul.wrap(delta,multiplier)
  scaled:u64 = int.add.wrap(product,fraction)
  new_fraction:u64 = bit.and(scaled,fraction_mask)
  ns_offset:u64 = int.shr.checked(scaled,shift_bits)
  new_nsec:u64 = int.add.wrap(base_nsec,ns_offset)
'''
    # Preserve the original sequential field update order, not a hardware transaction.
    text += store_words("state_out", ((56,"new_fraction"),(32,"now"),(40,"new_nsec")))
    text += store_words("result_out", ((0,"new_nsec"),), prefix="result_to")
    text += '''  okay:u64 = const() {"value":0}
  ret(okay)
'''
    return text + invalid()


def query_source():
    text = '''fn native_linux_timecounter_cyc2time_v1(state:readbuf,result:mutbuf,cycle_tstamp:u64) -> (u64) effects(read,write,trap) entry(start)
block start(state:readbuf,result:mutbuf,cycle_tstamp:u64)
  state_length:usize = buffer.len(state)
  result_length:usize = buffer.len(result)
  state_min:usize = const() {"value":64}
  result_min:usize = const() {"value":8}
  shape:bool = call(state_length,state_min,result_length,result_min) {"function":"timecounter_shapes"}
  branch shape inspect(state,result,cycle_tstamp) invalid()
block inspect(snapshot:readbuf,output:mutbuf,stamp:u64)
'''
    text += load_words("snapshot", ("version","cycle_mask","mult","shift","last","nsec","frac_mask","frac"))
    text += '''  valid:bool = call(version,mult,shift,frac_mask,frac) {"function":"timecounter_state_valid"}
  branch valid direction(output,stamp,cycle_mask,mult,shift,last,nsec,frac) invalid()
block direction(destination:mutbuf,sample:u64,mask:u64,multiplier:u64,shift_bits:u64,previous:u64,base_nsec:u64,fraction:u64)
  raw_delta:u64 = int.sub.wrap(sample,previous)
  delta:u64 = bit.and(raw_delta,mask)
  one:u64 = const() {"value":1}
  half:u64 = int.shr.checked(mask,one)
  backwards:bool = compare.gt(delta,half)
  branch backwards back(destination,sample,mask,multiplier,shift_bits,previous,base_nsec,fraction) forward(destination,delta,multiplier,shift_bits,base_nsec,fraction)
block back(back_output:mutbuf,back_sample:u64,back_mask:u64,back_mult:u64,back_shift:u64,back_last:u64,back_nsec:u64,back_frac:u64)
  raw_back_delta:u64 = int.sub.wrap(back_last,back_sample)
  back_delta:u64 = bit.and(raw_back_delta,back_mask)
  back_product:u64 = int.mul.wrap(back_delta,back_mult)
  back_scaled:u64 = int.sub.wrap(back_product,back_frac)
  back_offset:u64 = int.shr.checked(back_scaled,back_shift)
  back_result:u64 = int.sub.wrap(back_nsec,back_offset)
  jump publish(back_output,back_result)
block forward(forward_output:mutbuf,forward_delta:u64,forward_mult:u64,forward_shift:u64,forward_nsec:u64,forward_frac:u64)
  forward_product:u64 = int.mul.wrap(forward_delta,forward_mult)
  forward_scaled:u64 = int.add.wrap(forward_product,forward_frac)
  forward_offset:u64 = int.shr.checked(forward_scaled,forward_shift)
  forward_result:u64 = int.add.wrap(forward_nsec,forward_offset)
  jump publish(forward_output,forward_result)
block publish(out:mutbuf,value:u64)
'''
    text += store_words("out", ((0,"value"),))
    text += '''  okay:u64 = const() {"value":0}
  ret(okay)
'''
    return text + invalid()


def shape_source():
    return '''fn timecounter_shapes(first:usize,first_min:usize,second:usize,second_min:usize) -> (bool) effects() entry(start)
block start(first:usize,first_min:usize,second:usize,second_min:usize)
  maximum:usize = const() {"value":9223372036854775807}
  first_low:bool = compare.ge(first,first_min)
  first_high:bool = compare.le(first,maximum)
  second_low:bool = compare.ge(second,second_min)
  second_high:bool = compare.le(second,maximum)
  first_ok:bool = bool.and(first_low,first_high)
  second_ok:bool = bool.and(second_low,second_high)
  okay:bool = bool.and(first_ok,second_ok)
  ret(okay)
end
fn timecounter_state_valid(version:u64,mult:u64,shift:u64,mask:u64,frac:u64) -> (bool) effects(trap) entry(start)
block start(version:u64,mult:u64,shift:u64,mask:u64,frac:u64)
  one:u64 = const() {"value":1}
  maximum_mult:u64 = const() {"value":4294967295}
  bits:u64 = const() {"value":64}
  version_ok:bool = compare.eq(version,one)
  mult_ok:bool = compare.le(mult,maximum_mult)
  shift_ok:bool = compare.lt(shift,bits)
  first:bool = bool.and(version_ok,mult_ok)
  admissible:bool = bool.and(first,shift_ok)
  branch admissible fraction(shift,mask,frac) invalid()
block fraction(f_shift:u64,f_mask:u64,f_frac:u64)
  unit:u64 = const() {"value":1}
  scale:u64 = int.shl.checked(unit,f_shift)
  expected:u64 = int.sub.wrap(scale,unit)
  mask_ok:bool = compare.eq(f_mask,expected)
  frac_ok:bool = compare.le(f_frac,f_mask)
  okay:bool = bool.and(mask_ok,frac_ok)
  ret(okay)
block invalid()
  no:bool = const() {"value":false}
  ret(no)
end
'''


def read_helper(name, kind):
    lines = [f'fn {name}(view:{kind},offset:usize) -> (u64) effects(read,trap) entry(start)',
             f'block start(view:{kind},offset:usize)', '  zero:u64 = const() {"value":0}']
    previous = "zero"
    for index in range(8):
        lines += [f'  delta_{index}:usize = const() {{"value":{index}}}',
                  f'  address_{index}:usize = int.add.wrap(offset,delta_{index})',
                  f'  octet_{index}:u8 = buffer.load(view,address_{index})',
                  f'  word_{index}:u64 = int.cast(octet_{index}) {{"mode":"wrap"}}',
                  f'  shift_{index}:u64 = const() {{"value":{index * 8}}}',
                  f'  limb_{index}:u64 = int.shl.checked(word_{index},shift_{index})',
                  f'  value_{index}:u64 = bit.or({previous},limb_{index})']
        previous = f"value_{index}"
    return "\n".join(lines + [f"  ret({previous})", "end", ""])


def write_helper():
    lines = ['fn timecounter_store_le64(view:mutbuf,offset:usize,value:u64) -> () effects(write,trap) entry(start)',
             'block start(view:mutbuf,offset:usize,value:u64)']
    for index in range(8):
        lines += [f'  delta_{index}:usize = const() {{"value":{index}}}',
                  f'  address_{index}:usize = int.add.wrap(offset,delta_{index})',
                  f'  shift_{index}:u64 = const() {{"value":{index * 8}}}',
                  f'  shifted_{index}:u64 = int.shr.checked(value,shift_{index})',
                  f'  octet_{index}:u8 = int.cast(shifted_{index}) {{"mode":"wrap"}}',
                  f'  _ = buffer.store(view,address_{index},octet_{index})']
    return "\n".join(lines + ["  ret()", "end", ""])


def source():
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n" +
            init_source() + read_source() + query_source() + shape_source() +
            read_helper("timecounter_read_le64", "readbuf") +
            read_helper("timecounter_load_le64", "mutbuf") + write_helper())


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def abi():
    raw = source().encode()
    parameters = (([6,7],["request:readbuf","state:mutbuf"],4),
                  ([7,7,1],["state:mutbuf","result:mutbuf","cycle_now:u64"],5),
                  ([6,7,1],["state:readbuf","result:mutbuf","cycle_tstamp:u64"],5))
    return {
        "schema": "heptakernel.native-linux-timecounter-v1-abi.v1",
        "profile": "hepta.hia.program.disjoint.v1", "metadata_contract": 1,
        "source": SOURCE, "source_identity": identity(raw),
        "source_counts": {"functions":sum(x.startswith("fn ") for x in source().splitlines()),
                          "blocks":sum(x.startswith("block ") for x in source().splitlines())},
        "exports": [{"name":name,"parameter_codes":codes,"parameters":args,
                     "scalar_register_words":words,"result":"u64","result_code":1,
                     "effect_mask":14,"effects":["read","write","trap"],"metadata_contract":1}
                    for name,(codes,args,words) in zip(EXPORTS,parameters,strict=True)],
        "export_count":3,"imports":[],"import_count":0,
        "linux_reference":{"repository":"gregkh/linux","commit":COMMIT,"lock":LOCK},
        "linux_source_lock":LOCK,
        "request":{"bytes":40,"minimum_extent":40,"byte_order":"little",
                   "words":["cycle_mask_u64","raw_mult_u64_to_u32","raw_shift_u64_to_u32",
                            "cycle_now_u64","start_nsec_u64"]},
        "state":{"bytes":64,"minimum_extent":64,"byte_order":"little",
                 "words":["version_1","cycle_mask_u64","mult_u32_zero_extended","shift_u32_zero_extended",
                          "cycle_last_u64","nsec_u64","fraction_mask_u64","fraction_u64"],
                 "valid":"version=1; mult<=UINT32_MAX; shift<64; fraction_mask=(1<<shift)-1; fraction<=fraction_mask",
                 "read_updates_in_order":[56,32,40],"query_is_read_only":True},
        "result":{"minimum_extent":8,"byte_order":"little","bits":64,
                  "success_status":0,"failure_return_u64":EINVAL_U64,
                  "all_result_bit_patterns_supported":True},
        "admission_order":["both complete view lengths satisfy their minima and are <=INT64_MAX before any byte load",
                           "init normalizes mult/shift to low32 then requires shift<64",
                           "read/query check the complete canonical state before any store",
                           "perform original unsigned64 arithmetic and publish only designated bytes"],
        "capture_limits":{"largest_view_extent":(1<<63)-1,"arbitrary_4096_cap":False},
        "caller_contract":["Both complete owners are resident, stable and physically disjoint for the entire call.",
                           "Init/read own the mutable state exclusively; query holds a stable readonly snapshot.",
                           "The caller supplies a real counter sample from its separately admitted machine reader.",
                           "Hardware initialization, counter calibration, locking and sampling before multiple wraps remain caller obligations."],
        "full_state_refusal_preservation":True,"unused_root_tails_preserved":True,
        "disjoint_owner_pairs":{"init":["request","state"],"read":["state","result"],"cyc2time":["state","result"]},
        "original_C_domain_distinction":"The HIA serialized owner additionally requires version 1, zero-extended u32 configuration and init-derived fraction mask/range. Some other original C struct states have defined arithmetic, but are outside this canonical owner contract. Invalid owner rows are HIA-only refusals and do not manufacture original-C calls.",
        "hardware_atomic_publication_claimed":False,"timecounter_pointer_flattening":"C cc pointer becomes an immutable configuration snapshot inside the explicit state record",
        "c_reference_callback_observation":{"init":1,"read":1,"cyc2time":0,"trace_words":["actual_callback_count","last_actual_callback_return"]},
        "new_hia_hardware_counter_reads":0,"clock_gettime_syscall_integrated":False,
        "default_runtime_integrated":False,"SMP_qualification":False,"full_linux_acceptance":"HOLD",
        "qualification":{"stage":"source_preparation_only","new_hia_compilations":0,"new_C_compilations":0,
                         "new_native_calls":0,"new_C_calls":0,"new_guest_boots":0},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    generated = {SOURCE:source().encode(), ABI:(json.dumps(abi(),indent=2,sort_keys=True)+"\n").encode(),
                 SOURCE+".LICENSE":b"SPDX-License-Identifier: GPL-2.0-or-later\nDerived from Linux include/linux/timecounter.h and kernel/time/timecounter.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.\n"}
    for name, raw in generated.items():
        path = ROOT / name
        if args.write:
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(raw)
        if path.read_bytes()!=raw:
            raise SystemExit("Generated source differs: "+name)
    print(json.dumps({"status":"SOURCE_GENERATED_AND_BYTE_CHECKED","files":{name:identity(raw) for name,raw in generated.items()},
                      "HIA_interpreter_calls":0,"native_calls":0,"C_calls":0,"compiler_calls":0},sort_keys=True))


if __name__ == "__main__":
    main()
