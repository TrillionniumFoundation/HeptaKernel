#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author and bind the supplied-value HIA clocksource limits; do not execute it."""
from pathlib import Path
import argparse, hashlib, json, re
SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_clocksource_max_adjustment_v1,native_linux_clocksource_max_raw_delta_v1,native_linux_clocks_max_nsecs_v1)\nfn native_linux_clocksource_max_adjustment_v1(raw_mult:u64) -> (u64) effects(trap) entry(start)\nblock start(raw_mult:u64)\n  u32_mask:u64 = const() {\"value\":4294967295}\n  mult:u64 = bit.and(raw_mult,u32_mask)\n  factor:u64 = const() {\"value\":11}\n  numerator:u64 = int.mul.wrap(mult,factor)\n  denominator:u64 = const() {\"value\":100}\n  result:u64 = call(numerator,denominator) {\"function\":\"clocksource_limits_div_u64_u32\"}\n  ret(result)\nend\nfn native_linux_clocksource_max_raw_delta_v1(mask:u64) -> (u64) effects(trap) entry(start)\nblock start(mask:u64)\n  one:u64 = const() {\"value\":1}\n  two:u64 = const() {\"value\":2}\n  three:u64 = const() {\"value\":3}\n  half:u64 = int.shr.checked(mask,one)\n  quarter:u64 = int.shr.checked(mask,two)\n  eighth:u64 = int.shr.checked(mask,three)\n  partial:u64 = int.add.wrap(half,quarter)\n  result:u64 = int.add.wrap(partial,eighth)\n  ret(result)\nend\nfn native_linux_clocks_max_nsecs_v1(raw_mult:u64,raw_shift:u64,raw_maxadj:u64,mask:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_mult:u64,raw_shift:u64,raw_maxadj:u64,mask:u64,output:mutbuf)\n  output_length:usize = buffer.len(output)\n  exact_length:usize = const() {\"value\":16}\n  correct_shape:bool = compare.eq(output_length,exact_length)\n  branch correct_shape normalize(raw_mult,raw_shift,raw_maxadj,mask,output) invalid()\nblock normalize(input_mult:u64,input_shift:u64,input_maxadj:u64,input_mask:u64,checked_output:mutbuf)\n  u32_mask:u64 = const() {\"value\":4294967295}\n  normalized_mult:u64 = bit.and(input_mult,u32_mask)\n  normalized_shift:u64 = bit.and(input_shift,u32_mask)\n  normalized_maxadj:u64 = bit.and(input_maxadj,u32_mask)\n  shift_limit:u64 = const() {\"value\":64}\n  shift_valid:bool = compare.lt(normalized_shift,shift_limit)\n  branch shift_valid denominator(normalized_mult,normalized_shift,normalized_maxadj,input_mask,checked_output) invalid()\nblock denominator(mult:u64,shift:u64,maxadj:u64,full_mask:u64,denom_output:mutbuf)\n  word_mask:u64 = const() {\"value\":4294967295}\n  zero:u64 = const() {\"value\":0}\n  raw_sum:u64 = int.add.wrap(mult,maxadj)\n  divisor:u64 = bit.and(raw_sum,word_mask)\n  raw_difference:u64 = int.sub.wrap(mult,maxadj)\n  effective_mult:u64 = bit.and(raw_difference,word_mask)\n  denominator_valid:bool = compare.gt(divisor,zero)\n  branch denominator_valid bound(divisor,effective_mult,shift,full_mask,denom_output) invalid()\nblock bound(bound_divisor:u64,bound_mult:u64,bound_shift:u64,bound_mask:u64,bound_output:mutbuf)\n  maximum_word:u64 = const() {\"value\":18446744073709551615}\n  maximum_cycles:u64 = call(maximum_word,bound_divisor) {\"function\":\"clocksource_limits_div_u64_u32\"}\n  clip_to_mask:bool = compare.gt(maximum_cycles,bound_mask)\n  branch clip_to_mask calculate(bound_mask,bound_mult,bound_shift,bound_output) calculate(maximum_cycles,bound_mult,bound_shift,bound_output)\nblock calculate(result_cycles:u64,result_mult:u64,result_shift:u64,result_output:mutbuf)\n  conversion_product:u64 = int.mul.wrap(result_cycles,result_mult)\n  full_nsecs:u64 = int.shr.checked(conversion_product,result_shift)\n  half_shift:u64 = const() {\"value\":1}\n  result_nsecs:u64 = int.shr.checked(full_nsecs,half_shift)\n  address_0:usize = const() {\"value\":0}\n  byte_shift_0:u64 = const() {\"value\":0}\n  shifted_0:u64 = int.shr.checked(result_nsecs,byte_shift_0)\n  octet_0:u8 = int.cast(shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_0,octet_0)\n  address_1:usize = const() {\"value\":1}\n  byte_shift_1:u64 = const() {\"value\":8}\n  shifted_1:u64 = int.shr.checked(result_nsecs,byte_shift_1)\n  octet_1:u8 = int.cast(shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_1,octet_1)\n  address_2:usize = const() {\"value\":2}\n  byte_shift_2:u64 = const() {\"value\":16}\n  shifted_2:u64 = int.shr.checked(result_nsecs,byte_shift_2)\n  octet_2:u8 = int.cast(shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_2,octet_2)\n  address_3:usize = const() {\"value\":3}\n  byte_shift_3:u64 = const() {\"value\":24}\n  shifted_3:u64 = int.shr.checked(result_nsecs,byte_shift_3)\n  octet_3:u8 = int.cast(shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_3,octet_3)\n  address_4:usize = const() {\"value\":4}\n  byte_shift_4:u64 = const() {\"value\":32}\n  shifted_4:u64 = int.shr.checked(result_nsecs,byte_shift_4)\n  octet_4:u8 = int.cast(shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_4,octet_4)\n  address_5:usize = const() {\"value\":5}\n  byte_shift_5:u64 = const() {\"value\":40}\n  shifted_5:u64 = int.shr.checked(result_nsecs,byte_shift_5)\n  octet_5:u8 = int.cast(shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_5,octet_5)\n  address_6:usize = const() {\"value\":6}\n  byte_shift_6:u64 = const() {\"value\":48}\n  shifted_6:u64 = int.shr.checked(result_nsecs,byte_shift_6)\n  octet_6:u8 = int.cast(shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_6,octet_6)\n  address_7:usize = const() {\"value\":7}\n  byte_shift_7:u64 = const() {\"value\":56}\n  shifted_7:u64 = int.shr.checked(result_nsecs,byte_shift_7)\n  octet_7:u8 = int.cast(shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_7,octet_7)\n  address_8:usize = const() {\"value\":8}\n  byte_shift_8:u64 = const() {\"value\":0}\n  shifted_8:u64 = int.shr.checked(result_cycles,byte_shift_8)\n  octet_8:u8 = int.cast(shifted_8) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_8,octet_8)\n  address_9:usize = const() {\"value\":9}\n  byte_shift_9:u64 = const() {\"value\":8}\n  shifted_9:u64 = int.shr.checked(result_cycles,byte_shift_9)\n  octet_9:u8 = int.cast(shifted_9) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_9,octet_9)\n  address_10:usize = const() {\"value\":10}\n  byte_shift_10:u64 = const() {\"value\":16}\n  shifted_10:u64 = int.shr.checked(result_cycles,byte_shift_10)\n  octet_10:u8 = int.cast(shifted_10) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_10,octet_10)\n  address_11:usize = const() {\"value\":11}\n  byte_shift_11:u64 = const() {\"value\":24}\n  shifted_11:u64 = int.shr.checked(result_cycles,byte_shift_11)\n  octet_11:u8 = int.cast(shifted_11) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_11,octet_11)\n  address_12:usize = const() {\"value\":12}\n  byte_shift_12:u64 = const() {\"value\":32}\n  shifted_12:u64 = int.shr.checked(result_cycles,byte_shift_12)\n  octet_12:u8 = int.cast(shifted_12) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_12,octet_12)\n  address_13:usize = const() {\"value\":13}\n  byte_shift_13:u64 = const() {\"value\":40}\n  shifted_13:u64 = int.shr.checked(result_cycles,byte_shift_13)\n  octet_13:u8 = int.cast(shifted_13) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_13,octet_13)\n  address_14:usize = const() {\"value\":14}\n  byte_shift_14:u64 = const() {\"value\":48}\n  shifted_14:u64 = int.shr.checked(result_cycles,byte_shift_14)\n  octet_14:u8 = int.cast(shifted_14) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_14,octet_14)\n  address_15:usize = const() {\"value\":15}\n  byte_shift_15:u64 = const() {\"value\":56}\n  shifted_15:u64 = int.shr.checked(result_cycles,byte_shift_15)\n  octet_15:u8 = int.cast(shifted_15) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_15,octet_15)\n  success:u64 = const() {\"value\":0}\n  ret(success)\nblock invalid()\n  errno_einval:u64 = const() {\"value\":18446744073709551594}\n  ret(errno_einval)\nend\nfn clocksource_limits_div_u64_u32(value:u64,divisor:u64) -> (u64) effects(trap) entry(start)\nblock start(value:u64,divisor:u64)\n  bit_count:u64 = const() {\"value\":64}\n  initial_quotient:u64 = const() {\"value\":0}\n  initial_remainder:u64 = const() {\"value\":0}\n  jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)\nblock loop(loop_value:u64,loop_divisor:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)\n  zero:u64 = const() {\"value\":0}\n  more:bool = compare.gt(loop_index,zero)\n  branch more next_bit(loop_value,loop_divisor,loop_index,loop_quotient,loop_remainder) done(loop_quotient)\nblock next_bit(bit_value:u64,bit_divisor:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)\n  one:u64 = const() {\"value\":1}\n  two:u64 = const() {\"value\":2}\n  next_index:u64 = int.sub.wrap(bit_index,one)\n  shifted_value:u64 = int.shr.checked(bit_value,next_index)\n  digit:u64 = bit.and(shifted_value,one)\n  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)\n  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)\n  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)\n  takes_one:bool = compare.ge(remainder_candidate,bit_divisor)\n  branch takes_one subtract(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate) keep(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)\nblock subtract(subtract_value:u64,subtract_divisor:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)\n  subtract_one:u64 = const() {\"value\":1}\n  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)\n  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)\n  jump loop(subtract_value,subtract_divisor,subtract_index,advanced_quotient,reduced_remainder)\nblock keep(keep_value:u64,keep_divisor:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)\n  jump loop(keep_value,keep_divisor,keep_index,keep_quotient,keep_remainder)\nblock done(done_quotient:u64)\n  ret(done_quotient)\nend\n"
SOURCE_PATH = "src/linux_clocksource_limits_v1.hepta"
ABI_PATH = "compatibility/native-linux-clocksource-limits-v1-abi.json"
LOCK_PATH = "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json"
EXPORTS = json.loads("[{\"name\":\"native_linux_clocksource_max_adjustment_v1\",\"parameters\":[\"raw_mult:u64\"],\"parameter_codes\":[1],\"result\":\"u64\",\"result_code\":1,\"effects\":[\"trap\"],\"effect_mask\":8,\"scalar_register_words\":1,\"metadata_contract\":1},{\"name\":\"native_linux_clocksource_max_raw_delta_v1\",\"parameters\":[\"mask:u64\"],\"parameter_codes\":[1],\"result\":\"u64\",\"result_code\":1,\"effects\":[\"trap\"],\"effect_mask\":8,\"scalar_register_words\":1,\"metadata_contract\":1},{\"name\":\"native_linux_clocks_max_nsecs_v1\",\"parameters\":[\"raw_mult:u64\",\"raw_shift:u64\",\"raw_maxadj:u64\",\"mask:u64\",\"output:mutbuf\"],\"parameter_codes\":[1,1,1,1,7],\"result\":\"u64\",\"result_code\":1,\"effects\":[\"write\",\"trap\"],\"effect_mask\":12,\"scalar_register_words\":6,\"metadata_contract\":1}]")
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def generated_source():
    return SOURCE.encode()
def candidate_check(root):
    root=Path(root).resolve()
    raw=(root/SOURCE_PATH).read_bytes()
    assert raw == generated_source()
    abi=json.loads((root/ABI_PATH).read_bytes())
    lock=json.loads((root/LOCK_PATH).read_bytes())
    assert abi["schema"] == "heptakernel.native-linux-clocksource-limits-v1-abi.v1"
    assert abi["source"] == SOURCE_PATH and abi["source_identity"] == identity(raw)
    assert abi["profile"] == "hepta.hia.program.disjoint.v1"
    assert abi["exports"] == EXPORTS and abi["export_count"] == 3
    assert abi["imports"] == [] and abi["import_count"] == 0
    assert abi["metadata_contract"] == 1
    actual={"functions":sum(line.startswith(b"fn ") for line in raw.splitlines()),
            "blocks":sum(line.startswith(b"block ") for line in raw.splitlines()),
            "instructions":sum(line.startswith(b"  ") for line in raw.splitlines())}
    assert actual == abi["source_counts"] == {"functions":4,"blocks":14,"instructions":150}
    assert abi["linux_source_lock"] == LOCK_PATH
    assert lock["repository"] == "torvalds/linux"
    assert lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for row in lock["files"]:
        path=root/row["local_path"]
        assert path.is_file() and not path.is_symlink()
        assert identity(path.read_bytes()) == {k:row[k] for k in ("bytes","sha256","git_blob")}
        assert path.stat().st_mode & 0o777 == row["mode"] == 0o644
        assert row["commit"] == lock["commit"] and row["repository"] == lock["repository"]
    origin={row["origin_path"]:(root/row["local_path"]).read_text() for row in lock["files"]}
    for name,row in lock["definitions"].items():
        text=row["text"]
        assert origin[row["origin_path"]].count(text)==1
        assert identity(text.encode()) == {k:row[k] for k in ("bytes","sha256","git_blob")}
    for row in lock["preserved_inputs"]:
        path=root/row["path"]
        assert path.is_file() and not path.is_symlink()
        assert identity(path.read_bytes()) == {k:row[k] for k in ("bytes","sha256","git_blob")}
        assert path.stat().st_mode & 0o777 == row["mode"] == 0o644
    assert abi["output"]["bytes"] == 16 and abi["output"]["failure_return_u64"] == "18446744073709551594"
    assert abi["output"]["layout"] == [
        {"name":"max_nsecs","offset":0,"bytes":8},{"name":"max_cycles","offset":8,"bytes":8}]
    return {"status":"PASS_SOURCE_IDENTITY","source":identity(raw),"source_counts":actual,
            "exports":EXPORTS,"linux_files":len(lock["files"]),
            "preserved_inputs":len(lock["preserved_inputs"]),"hia_interpreter_or_machine_execution":0}

# The original candidate author is retained as a complete immutable data fixture.
# All additional checks are source and text derivation checks; none runs HIA.
SOURCE_REL = SOURCE_PATH
ABI_REL = ABI_PATH
SOURCE_LOCK = LOCK_PATH
ROOT = Path(__file__).resolve().parents[1]
PINS = [
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt",
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt",
    "bytes": 1392,
    "git_blob": "3453b68afa0652f046293a9aeb1115b0c2e00984",
    "mode": 420,
    "sha256": "a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h",
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h",
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h",
    "bytes": 11900,
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/linux/types.h",
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "path": "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c",
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt",
    "bytes": 14196,
    "git_blob": "4a94dd7054a2fb6e7af21501eb31a174ff84ea8b",
    "mode": 420,
    "sha256": "2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701"
  },
  {
    "path": "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt",
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b",
    "mode": 420
  }
]
SOURCE_PATHS = [
  "compatibility/hia-link-disjoint-toolchain-lock.json",
  "compatibility/native-linux-clocksource-limits-v1-abi.json",
  "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json",
  "docs/native-linux-clocksource-limits-v1-draft.md",
  "docs/native-linux-clocksource-limits-v1-review.md",
  "docs/native-linux-clocksource-limits-v1.md",
  "src/linux_clocksource_limits_v1.hepta",
  "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt",
  "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt",
  "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt",
  "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt",
  "tests/linux_clocksource_limits_v1_cases.py",
  "tests/linux_clocksource_limits_v1_reference.py",
  "tests/linux_clocksource_limits_v1_text.py",
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h",
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h",
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h",
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h",
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h",
  "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h",
  "tests/linux_reference/clocksource_limits_locked/include/linux/types.h",
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h",
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h",
  "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h",
  "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c",
  "tests/test_author_linux_clocksource_limits_v1.py",
  "tests/test_linux_clocksource_limits_v1.py",
  "tools/author_linux_clocksource_limits_v1.py"
]
BASELINE_AUTHOR = "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt"
INTERPRETER_PARENT = "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt"
INTERPRETER_PATH = "tests/linux_clocksource_limits_v1_text.py"
PARENT_HIA = "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt"
DIVIDER_EDITS = [
  [
    "fn lktime_units_div_1000_v1(value:u64)",
    "fn clocksource_limits_div_u64_u32(value:u64,divisor:u64)"
  ],
  [
    "block start(value:u64)",
    "block start(value:u64,divisor:u64)"
  ],
  [
    "jump loop(value,bit_count,initial_quotient,initial_remainder)",
    "jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)"
  ],
  [
    "block loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)",
    "block loop(loop_value:u64,loop_divisor:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)"
  ],
  [
    "next_bit(loop_value,loop_index,loop_quotient,loop_remainder)",
    "next_bit(loop_value,loop_divisor,loop_index,loop_quotient,loop_remainder)"
  ],
  [
    "block next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)",
    "block next_bit(bit_value:u64,bit_divisor:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)"
  ],
  [
    "  two:u64 = const() {\"value\":2}\n  divisor:u64 = const() {\"value\":1000}\n",
    "  two:u64 = const() {\"value\":2}\n"
  ],
  [
    "compare.ge(remainder_candidate,divisor)",
    "compare.ge(remainder_candidate,bit_divisor)"
  ],
  [
    "subtract(bit_value,next_index,doubled_quotient,remainder_candidate)",
    "subtract(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)"
  ],
  [
    "keep(bit_value,next_index,doubled_quotient,remainder_candidate)",
    "keep(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)"
  ],
  [
    "block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)",
    "block subtract(subtract_value:u64,subtract_divisor:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)"
  ],
  [
    "  subtract_one:u64 = const() {\"value\":1}\n  subtract_divisor:u64 = const() {\"value\":1000}\n",
    "  subtract_one:u64 = const() {\"value\":1}\n"
  ],
  [
    "jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder)",
    "jump loop(subtract_value,subtract_divisor,subtract_index,advanced_quotient,reduced_remainder)"
  ],
  [
    "block keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)",
    "block keep(keep_value:u64,keep_divisor:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)"
  ],
  [
    "jump loop(keep_value,keep_index,keep_quotient,keep_remainder)",
    "jump loop(keep_value,keep_divisor,keep_index,keep_quotient,keep_remainder)"
  ]
]
INTERPRETER_EDITS = [
  [
    "\"\"\"Bounded typed interpreter of the actual two-function HIA text; no machine code.\"\"\"",
    "\"\"\"Bounded typed interpreter of the actual four-function HIA limits; no machine code.\"\"\""
  ],
  [
    "ENTRY = \"native_linux_clock_mult_shift_v1\"\nDIVIDER = \"clock_mult_shift_div_u64_u32\"",
    "ADJUST = \"native_linux_clocksource_max_adjustment_v1\"\nRAW_DELTA = \"native_linux_clocksource_max_raw_delta_v1\"\nMAX_NSECS = \"native_linux_clocks_max_nsecs_v1\"\nEXPORTS = (ADJUST, RAW_DELTA, MAX_NSECS)\nDIVIDER = \"clocksource_limits_div_u64_u32\""
  ],
  [
    "    ENTRY: ((\"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),",
    "    ADJUST: ((\"u64\",), (\"trap\",)),\n    RAW_DELTA: ((\"u64\",), (\"trap\",)),\n    MAX_NSECS: ((\"u64\", \"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),"
  ],
  [
    "INSTRUCTION_FUEL = {ENTRY: 35807, DIVIDER: 1096}\nBLOCK_FUEL = {ENTRY: 6374, DIVIDER: 195}",
    "INSTRUCTION_FUEL = {ADJUST: 1103, RAW_DELTA: 9, MAX_NSECS: 1205, DIVIDER: 1096}\nBLOCK_FUEL = {ADJUST: 196, RAW_DELTA: 1, MAX_NSECS: 200, DIVIDER: 195}"
  ],
  [
    "\"exports(\" + ENTRY + \")\"",
    "\"exports(\" + \",\".join(EXPORTS) + \")\""
  ],
  [
    "tuple(functions) == (ENTRY, DIVIDER)",
    "tuple(functions) == (*EXPORTS, DIVIDER)"
  ],
  [
    "1 <= len(block[\"lines\"]) <= 48",
    "1 <= len(block[\"lines\"]) <= 96"
  ],
  [
    "require(calls == {ENTRY: {DIVIDER}, DIVIDER: set()}, \"one acyclic complete local call graph\")",
    "require(calls == {ADJUST: {DIVIDER}, RAW_DELTA: set(), MAX_NSECS: {DIVIDER}, DIVIDER: set()}, \"complete acyclic local call graph\")"
  ],
  [
    "\"block_visits\": {}, \"range_arguments\": [], \"trial_arguments\": [],",
    "\"block_visits\": {}, \"admission_arguments\": [],"
  ],
  [
    "            if name == ENTRY and label == \"range_loop\":\n                context[\"range_arguments\"].append((scope[\"range_tmp\"], scope[\"range_accuracy\"]))\n            if name == ENTRY and label == \"trial\":\n                context[\"trial_arguments\"].append(tuple(scope[k] for k in\n                    (\"trial_from\", \"trial_to\", \"trial_accuracy\", \"trial_shift\")))",
    "            if name == MAX_NSECS and label in (\"normalize\", \"denominator\", \"bound\", \"calculate\"):\n                context[\"admission_arguments\"].append({\n                    \"block\": label,\n                    \"scalars\": {n: scope[n] for n, t in block[\"parameters\"] if t == \"u64\"}})"
  ]
]
ABI_DOCUMENT_TEXT = "{\n  \"admission_order\": [\n    \"exact output length 16\",\n    \"normalized shift <64\",\n    \"normalized denominator nonzero\",\n    \"bounded 64-round division\",\n    \"unsigned minimum with mask\",\n    \"wrapped product then two logical shifts\",\n    \"sixteen byte stores\"\n  ],\n  \"commit\": \"Admission-before-write; sixteen stores are not a hardware-atomic transaction.\",\n  \"default_runtime_integrated\": false,\n  \"export_count\": 3,\n  \"exports\": [\n    {\n      \"effect_mask\": 8,\n      \"effects\": [\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_clocksource_max_adjustment_v1\",\n      \"parameter_codes\": [\n        1\n      ],\n      \"parameters\": [\n        \"raw_mult:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 1\n    },\n    {\n      \"effect_mask\": 8,\n      \"effects\": [\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_clocksource_max_raw_delta_v1\",\n      \"parameter_codes\": [\n        1\n      ],\n      \"parameters\": [\n        \"mask:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 1\n    },\n    {\n      \"effect_mask\": 12,\n      \"effects\": [\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_clocks_max_nsecs_v1\",\n      \"parameter_codes\": [\n        1,\n        1,\n        1,\n        1,\n        7\n      ],\n      \"parameters\": [\n        \"raw_mult:u64\",\n        \"raw_shift:u64\",\n        \"raw_maxadj:u64\",\n        \"mask:u64\",\n        \"output:mutbuf\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 6\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"normalization\": {\n    \"conversion_product\": \"max_cycles times difference modulo 2^64\",\n    \"difference\": \"(mult - maxadj) modulo 2^32\",\n    \"maxadj\": \"raw_maxadj modulo 2^32\",\n    \"mult\": \"raw_mult modulo 2^32\",\n    \"shift\": \"raw_shift modulo 2^32\",\n    \"sum\": \"(mult + maxadj) modulo 2^32\"\n  },\n  \"optional_pointer_mapping\": \"The value adapter always returns both values through one exact 16-byte mutable output; the C optional max_cyc pointer is represented by ignoring the second returned word when not needed.\",\n  \"output\": {\n    \"byte_order\": \"little\",\n    \"bytes\": 16,\n    \"entry\": \"native_linux_clocks_max_nsecs_v1\",\n    \"failure_errno\": -22,\n    \"failure_return_u64\": \"18446744073709551594\",\n    \"layout\": [\n      {\n        \"bytes\": 8,\n        \"name\": \"max_nsecs\",\n        \"offset\": 0\n      },\n      {\n        \"bytes\": 8,\n        \"name\": \"max_cycles\",\n        \"offset\": 8\n      }\n    ],\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The complete mutable view is resident and exclusively owned for the call.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"draft_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-clocksource-limits-v1-abi.v1\",\n  \"source\": \"src/linux_clocksource_limits_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 14,\n    \"functions\": 4,\n    \"instructions\": 150\n  },\n  \"source_identity\": {\n    \"bytes\": 9449,\n    \"git_blob\": \"ae58e8cb1be90044fba17f7ab44b910e8e2701b5\",\n    \"sha256\": \"bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f\"\n  }\n}\n"
LINUX_LOCK_TEXT = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"definitions\": {\n    \"clocks_calc_max_nsecs\": {\n      \"bytes\": 877,\n      \"git_blob\": \"4ca139f92894c1b7b5587f1b6e0f85b4551dcbcf\",\n      \"origin_path\": \"kernel/time/clocksource.c\",\n      \"sha256\": \"a40c71cc0277a4a3d1f495f754de76ef17b47c45198391909562acc3b1828c96\",\n      \"text\": \"u64 clocks_calc_max_nsecs(u32 mult, u32 shift, u32 maxadj, u64 mask, u64 *max_cyc)\\n{\\n\\tu64 max_nsecs, max_cycles;\\n\\n\\t/*\\n\\t * Calculate the maximum number of cycles that we can pass to the\\n\\t * cyc2ns() function without overflowing a 64-bit result.\\n\\t */\\n\\tmax_cycles = ULLONG_MAX;\\n\\tdo_div(max_cycles, mult+maxadj);\\n\\n\\t/*\\n\\t * The actual maximum number of cycles we can defer the clocksource is\\n\\t * determined by the minimum of max_cycles and mask.\\n\\t * Note: Here we subtract the maxadj to make sure we don't sleep for\\n\\t * too long if there's a large negative adjustment.\\n\\t */\\n\\tmax_cycles = min(max_cycles, mask);\\n\\tmax_nsecs = clocksource_cyc2ns(max_cycles, mult - maxadj, shift);\\n\\n\\t/* return the max_cycles value as well if requested */\\n\\tif (max_cyc)\\n\\t\\t*max_cyc = max_cycles;\\n\\n\\t/* Return 50% of the actual maximum, so we can detect bad values */\\n\\tmax_nsecs >>= 1;\\n\\n\\treturn max_nsecs;\\n}\"\n    },\n    \"clocksource_cyc2ns\": {\n      \"bytes\": 113,\n      \"git_blob\": \"54e95c6c68fd9347294bf2f32bc56c7bc1894001\",\n      \"origin_path\": \"include/linux/clocksource.h\",\n      \"sha256\": \"05a595d2513661dc505db898f9dd5b60a1a7017e08edb467d0f1cd7afc9f0c9a\",\n      \"text\": \"static inline s64 clocksource_cyc2ns(u64 cycles, u32 mult, u32 shift)\\n{\\n\\treturn ((u64) cycles * mult) >> shift;\\n}\"\n    },\n    \"clocksource_max_adjustment\": {\n      \"bytes\": 220,\n      \"git_blob\": \"96a42cd4f82cefe2f147c31f0f6047dbd94f7c10\",\n      \"origin_path\": \"kernel/time/clocksource.c\",\n      \"sha256\": \"08ad86990676e7d621b90d2a3bc89fa4c8219b73112ca4b437195f4488bf6eb6\",\n      \"text\": \"static u32 clocksource_max_adjustment(struct clocksource *cs)\\n{\\n\\tu64 ret;\\n\\t/*\\n\\t * We won't try to correct for more than 11% adjustments (110,000 ppm),\\n\\t */\\n\\tret = (u64)cs->mult * 11;\\n\\tdo_div(ret,100);\\n\\treturn (u32)ret;\\n}\"\n    },\n    \"clocksource_update_max_deferment\": {\n      \"bytes\": 508,\n      \"git_blob\": \"b02390c80863fd5220b8ed93fa8369375f51f504\",\n      \"origin_path\": \"kernel/time/clocksource.c\",\n      \"sha256\": \"2a8a647c75da0855941061ef7d0be09d2eb4ffb17260c62d5146213957795768\",\n      \"text\": \"static inline void clocksource_update_max_deferment(struct clocksource *cs)\\n{\\n\\tcs->max_idle_ns = clocks_calc_max_nsecs(cs->mult, cs->shift,\\n\\t\\t\\t\\t\\t\\tcs->maxadj, cs->mask,\\n\\t\\t\\t\\t\\t\\t&cs->max_cycles);\\n\\n\\t/*\\n\\t * Threshold for detecting negative motion in clocksource_delta().\\n\\t *\\n\\t * Allow for 0.875 of the counter width so that overly long idle\\n\\t * sleeps, which go slightly over mask/2, do not trigger the\\n\\t * negative motion detection.\\n\\t */\\n\\tcs->max_raw_delta = (cs->mask >> 1) + (cs->mask >> 2) + (cs->mask >> 3);\\n}\"\n    }\n  },\n  \"files\": [\n    {\n      \"bytes\": 3113,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\",\n      \"mode\": 420,\n      \"origin_path\": \"arch/x86/include/asm/div64.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n    },\n    {\n      \"bytes\": 321,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"origin_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"\n    },\n    {\n      \"bytes\": 1466,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/asm-generic/bitsperlong.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"\n    },\n    {\n      \"bytes\": 6173,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/asm-generic/div64.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n    },\n    {\n      \"bytes\": 863,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/asm-generic/int-ll64.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"\n    },\n    {\n      \"bytes\": 11900,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/linux/clocksource.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"\n    },\n    {\n      \"bytes\": 7039,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/linux/types.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"\n    },\n    {\n      \"bytes\": 1107,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/uapi/asm-generic/bitsperlong.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"\n    },\n    {\n      \"bytes\": 879,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/uapi/asm-generic/int-ll64.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"\n    },\n    {\n      \"bytes\": 2035,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"origin_path\": \"include/uapi/linux/types.h\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"\n    },\n    {\n      \"bytes\": 44001,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n      \"local_path\": \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\",\n      \"mode\": 420,\n      \"origin_path\": \"kernel/time/clocksource.c\",\n      \"path\": \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\",\n      \"repository\": \"torvalds/linux\",\n      \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n    }\n  ],\n  \"preserved_inputs\": [\n    {\n      \"bytes\": 5278,\n      \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n      \"mode\": 420,\n      \"path\": \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\",\n      \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n    },\n    {\n      \"bytes\": 4436,\n      \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\n      \"mode\": 420,\n      \"path\": \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\"\n    }\n  ],\n  \"repository\": \"torvalds/linux\",\n  \"schema\": \"heptakernel.linux-clocksource-limits-v1-source-lock.v1\",\n  \"scope\": \"Complete selected semantic, integer-type, word-size and division-definition files, not a recursive C build closure.\",\n  \"selection\": {\n    \"BITS_PER_LONG\": 64,\n    \"CONFIG_64BIT\": true,\n    \"abi\": \"LP64\",\n    \"architecture\": \"x86_64\"\n  }\n}\n"

def source_paths():
    return tuple(SOURCE_PATHS)


def validate_pins(root=ROOT):
    root = Path(root).resolve(strict=True)
    result = {}
    for row in PINS:
        path = root / row["path"]
        assert path.resolve(strict=True).is_relative_to(root) and not path.is_symlink()
        raw = path.read_bytes()
        actual = {**identity(raw), "mode": path.stat().st_mode & 0o777}
        assert actual == {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}, row["path"]
        result[row["path"]] = actual
    return result


def apply_edits(text, edits, inverse=False):
    for old, new in (reversed(edits) if inverse else edits):
        left, right = (new, old) if inverse else (old, new)
        assert text.count(left) == 1, (left[:80], text.count(left))
        text = text.replace(left, right)
    return text


def whole_functions(raw):
    text = raw.decode()
    found = list(re.finditer(r"(?m)^fn ([A-Za-z_][A-Za-z_0-9]*)\(", text))
    result = {}
    for index, match in enumerate(found):
        stop = found[index + 1].start() if index + 1 < len(found) else len(text)
        body = text[match.start():stop]
        assert body.endswith("end\n") and match.group(1) not in result
        result[match.group(1)] = body
    return text[:found[0].start()], result


def derivation_report(root=ROOT):
    root = Path(root).resolve(strict=True)
    parent = (root / PARENT_HIA).read_bytes()
    prefix, parent_functions = whole_functions(parent)
    raw = (root / SOURCE_PATH).read_bytes()
    _, functions = whole_functions(raw)
    source_private = functions["clocksource_limits_div_u64_u32"]
    original_private = parent_functions["lktime_units_div_1000_v1"]
    assert apply_edits(original_private, DIVIDER_EDITS) == source_private
    restored = apply_edits(source_private, DIVIDER_EDITS, inverse=True)
    assert restored == original_private
    restored_parent = prefix + "".join(
        restored if name == "lktime_units_div_1000_v1" else text
        for name, text in parent_functions.items())
    assert restored_parent.encode() == parent
    old_vm = (root / INTERPRETER_PARENT).read_text()
    new_vm = (root / INTERPRETER_PATH).read_text()
    assert apply_edits(old_vm, INTERPRETER_EDITS) == new_vm
    assert apply_edits(new_vm, INTERPRETER_EDITS, inverse=True) == old_vm
    return {"divider_edits": len(DIVIDER_EDITS), "complete_parent": identity(parent),
            "complete_parent_restored": True, "unchanged_parent_functions": 3,
            "interpreter_edits": len(INTERPRETER_EDITS),
            "complete_interpreter_parent": identity(old_vm.encode()),
            "complete_interpreter_parent_restored": True,
            "planned_instruction_fuel": {
                "native_linux_clocksource_max_adjustment_v1": 1103,
                "native_linux_clocksource_max_raw_delta_v1": 9,
                "native_linux_clocks_max_nsecs_v1": 1205,
                "clocksource_limits_div_u64_u32": 1096},
            "planned_block_fuel": {
                "native_linux_clocksource_max_adjustment_v1": 196,
                "native_linux_clocksource_max_raw_delta_v1": 1,
                "native_linux_clocks_max_nsecs_v1": 200,
                "clocksource_limits_div_u64_u32": 195},
            "maximum_interpreter_local_frames": 2,
            "source_interpreter_or_machine_execution": 0}


def abi_bytes():
    return ABI_DOCUMENT_TEXT.encode()


def source_lock_bytes():
    return LINUX_LOCK_TEXT.encode()


def check(root=ROOT):
    root = Path(root).resolve(strict=True)
    checked = validate_pins(root)
    assert (root / ABI_PATH).read_bytes() == abi_bytes(), "complete ABI differs"
    assert (root / LOCK_PATH).read_bytes() == source_lock_bytes(), "complete source lock differs"
    result = candidate_check(root)
    result["functions"] = result["source_counts"]["functions"]
    result["complete_source_paths"] = list(source_paths())
    result["pinned_inputs"] = checked
    result["derivation"] = derivation_report(root)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    print(json.dumps(check(args.root),sort_keys=True))
if __name__ == "__main__":
    main()
