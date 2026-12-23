#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically author the supplied-value Linux clock mult/shift leaf."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_clock_mult_shift_v1.hepta"
ABI_REL = "compatibility/native-linux-clock-mult-shift-v1-abi.json"
LOCK_REL = "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json"
FIXTURE_REL = "tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt"
EXPORTS = ("native_linux_clock_mult_shift_v1",)
DIVIDER = "clock_mult_shift_div_u64_u32"
PINS = json.loads("[{\"path\":\"compatibility/hia-link-disjoint-toolchain-lock.json\",\"bytes\":4436,\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\"mode\":420,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\"},{\"path\":\"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\"bytes\":2973,\"git_blob\":\"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\",\"mode\":420,\"sha256\":\"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\"},{\"path\":\"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\",\"bytes\":5278,\"git_blob\":\"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\"mode\":420,\"sha256\":\"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"},{\"path\":\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\"bytes\":3113,\"git_blob\":\"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\"mode\":420,\"sha256\":\"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"},{\"path\":\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\"bytes\":6173,\"git_blob\":\"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\"mode\":420,\"sha256\":\"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"},{\"path\":\"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\"bytes\":44001,\"git_blob\":\"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\"mode\":420,\"sha256\":\"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"},{\"path\":\"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\"bytes\":11900,\"git_blob\":\"283d7297aa79bf48aafa4c21b3b178f491963c56\",\"mode\":420,\"sha256\":\"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"},{\"path\":\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\"bytes\":321,\"git_blob\":\"5d72c84588388793d0d54a21b8252c48af3347d6\",\"mode\":420,\"sha256\":\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\"bytes\":1466,\"git_blob\":\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\"mode\":420,\"sha256\":\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\"bytes\":863,\"git_blob\":\"a248545f1e18ca3919a3971fa2df23ec09194807\",\"mode\":420,\"sha256\":\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"mode\":420,\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\"bytes\":1107,\"git_blob\":\"fadb3f857f2855db40dca88333d977e6a51b4c11\",\"mode\":420,\"sha256\":\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\"bytes\":879,\"git_blob\":\"1ed06964257c384b9a8cb0df90a650d043f8f232\",\"mode\":420,\"sha256\":\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\"bytes\":2035,\"git_blob\":\"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\"mode\":420,\"sha256\":\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"}]")
DIVIDER_EDITS = json.loads("[[\"fn lktime_units_div_1000_v1(value:u64)\",\"fn clock_mult_shift_div_u64_u32(value:u64,divisor:u64)\"],[\"block start(value:u64)\",\"block start(value:u64,divisor:u64)\"],[\"jump loop(value,bit_count,initial_quotient,initial_remainder)\",\"jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)\"],[\"block loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)\",\"block loop(loop_value:u64,loop_divisor:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)\"],[\"next_bit(loop_value,loop_index,loop_quotient,loop_remainder)\",\"next_bit(loop_value,loop_divisor,loop_index,loop_quotient,loop_remainder)\"],[\"block next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)\",\"block next_bit(bit_value:u64,bit_divisor:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)\"],[\"  two:u64 = const() {\\\"value\\\":2}\\n  divisor:u64 = const() {\\\"value\\\":1000}\\n\",\"  two:u64 = const() {\\\"value\\\":2}\\n\"],[\"compare.ge(remainder_candidate,divisor)\",\"compare.ge(remainder_candidate,bit_divisor)\"],[\"subtract(bit_value,next_index,doubled_quotient,remainder_candidate)\",\"subtract(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)\"],[\"keep(bit_value,next_index,doubled_quotient,remainder_candidate)\",\"keep(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)\"],[\"block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)\",\"block subtract(subtract_value:u64,subtract_divisor:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)\"],[\"  subtract_one:u64 = const() {\\\"value\\\":1}\\n  subtract_divisor:u64 = const() {\\\"value\\\":1000}\\n\",\"  subtract_one:u64 = const() {\\\"value\\\":1}\\n\"],[\"jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder)\",\"jump loop(subtract_value,subtract_divisor,subtract_index,advanced_quotient,reduced_remainder)\"],[\"block keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)\",\"block keep(keep_value:u64,keep_divisor:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)\"],[\"jump loop(keep_value,keep_index,keep_quotient,keep_remainder)\",\"jump loop(keep_value,keep_divisor,keep_index,keep_quotient,keep_remainder)\"]]")
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_clock_mult_shift_v1)\nfn native_linux_clock_mult_shift_v1(raw_from:u64,raw_to:u64,raw_maxsec:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_from:u64,raw_to:u64,raw_maxsec:u64,output:mutbuf)\n  output_length:usize = buffer.len(output)\n  output_extent:usize = const() {\"value\":8}\n  shape_valid:bool = compare.eq(output_length,output_extent)\n  branch shape_valid normalize(raw_from,raw_to,raw_maxsec,output) invalid()\nblock normalize(input_from:u64,input_to:u64,input_maxsec:u64,checked_output:mutbuf)\n  u32_mask:u64 = const() {\"value\":4294967295}\n  from:u64 = bit.and(input_from,u32_mask)\n  to:u64 = bit.and(input_to,u32_mask)\n  maxsec:u64 = bit.and(input_maxsec,u32_mask)\n  zero:u64 = const() {\"value\":0}\n  from_valid:bool = compare.gt(from,zero)\n  branch from_valid initialize(from,to,maxsec,checked_output) invalid()\nblock initialize(initial_from:u64,initial_to:u64,initial_maxsec:u64,initial_output:mutbuf)\n  high_shift:u64 = const() {\"value\":32}\n  range_product:u64 = int.mul.wrap(initial_maxsec,initial_from)\n  range_high:u64 = int.shr.checked(range_product,high_shift)\n  initial_accuracy:u64 = const() {\"value\":32}\n  jump range_loop(initial_from,initial_to,range_high,initial_accuracy,initial_output)\nblock range_loop(range_from:u64,range_to:u64,range_tmp:u64,range_accuracy:u64,range_output:mutbuf)\n  range_zero:u64 = const() {\"value\":0}\n  more_range:bool = compare.gt(range_tmp,range_zero)\n  branch more_range range_step(range_from,range_to,range_tmp,range_accuracy,range_output) trial_start(range_from,range_to,range_accuracy,range_output)\nblock range_step(step_from:u64,step_to:u64,step_tmp:u64,step_accuracy:u64,step_output:mutbuf)\n  range_one:u64 = const() {\"value\":1}\n  reduced_tmp:u64 = int.shr.checked(step_tmp,range_one)\n  reduced_accuracy:u64 = int.sub.wrap(step_accuracy,range_one)\n  jump range_loop(step_from,step_to,reduced_tmp,reduced_accuracy,step_output)\nblock trial_start(search_from:u64,search_to:u64,search_accuracy:u64,search_output:mutbuf)\n  initial_shift:u64 = const() {\"value\":32}\n  jump trial(search_from,search_to,search_accuracy,initial_shift,search_output)\nblock trial(trial_from:u64,trial_to:u64,trial_accuracy:u64,trial_shift:u64,trial_output:mutbuf)\n  one:u64 = const() {\"value\":1}\n  trial_zero:u64 = const() {\"value\":0}\n  shifted_to:u64 = int.shl.checked(trial_to,trial_shift)\n  rounding:u64 = int.shr.checked(trial_from,one)\n  numerator:u64 = int.add.wrap(shifted_to,rounding)\n  quotient:u64 = call(numerator,trial_from) {\"function\":\"clock_mult_shift_div_u64_u32\"}\n  excess:u64 = int.shr.checked(quotient,trial_accuracy)\n  fits:bool = compare.eq(excess,trial_zero)\n  branch fits publish(quotient,trial_shift,trial_output) decrement(trial_from,trial_to,trial_accuracy,trial_shift,quotient,trial_output)\nblock decrement(previous_from:u64,previous_to:u64,previous_accuracy:u64,previous_shift:u64,last_quotient:u64,previous_output:mutbuf)\n  decrement_one:u64 = const() {\"value\":1}\n  decrement_zero:u64 = const() {\"value\":0}\n  next_shift:u64 = int.sub.wrap(previous_shift,decrement_one)\n  more_trials:bool = compare.gt(next_shift,decrement_zero)\n  branch more_trials trial(previous_from,previous_to,previous_accuracy,next_shift,previous_output) publish(last_quotient,next_shift,previous_output)\nblock publish(result_mult:u64,result_shift:u64,result_output:mutbuf)\n  address_0:usize = const() {\"value\":0}\n  byte_shift_0:u64 = const() {\"value\":0}\n  shifted_0:u64 = int.shr.checked(result_mult,byte_shift_0)\n  octet_0:u8 = int.cast(shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_0,octet_0)\n  address_1:usize = const() {\"value\":1}\n  byte_shift_1:u64 = const() {\"value\":8}\n  shifted_1:u64 = int.shr.checked(result_mult,byte_shift_1)\n  octet_1:u8 = int.cast(shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_1,octet_1)\n  address_2:usize = const() {\"value\":2}\n  byte_shift_2:u64 = const() {\"value\":16}\n  shifted_2:u64 = int.shr.checked(result_mult,byte_shift_2)\n  octet_2:u8 = int.cast(shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_2,octet_2)\n  address_3:usize = const() {\"value\":3}\n  byte_shift_3:u64 = const() {\"value\":24}\n  shifted_3:u64 = int.shr.checked(result_mult,byte_shift_3)\n  octet_3:u8 = int.cast(shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_3,octet_3)\n  address_4:usize = const() {\"value\":4}\n  byte_shift_4:u64 = const() {\"value\":0}\n  shifted_4:u64 = int.shr.checked(result_shift,byte_shift_4)\n  octet_4:u8 = int.cast(shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_4,octet_4)\n  address_5:usize = const() {\"value\":5}\n  byte_shift_5:u64 = const() {\"value\":8}\n  shifted_5:u64 = int.shr.checked(result_shift,byte_shift_5)\n  octet_5:u8 = int.cast(shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_5,octet_5)\n  address_6:usize = const() {\"value\":6}\n  byte_shift_6:u64 = const() {\"value\":16}\n  shifted_6:u64 = int.shr.checked(result_shift,byte_shift_6)\n  octet_6:u8 = int.cast(shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_6,octet_6)\n  address_7:usize = const() {\"value\":7}\n  byte_shift_7:u64 = const() {\"value\":24}\n  shifted_7:u64 = int.shr.checked(result_shift,byte_shift_7)\n  octet_7:u8 = int.cast(shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(result_output,address_7,octet_7)\n  success:u64 = const() {\"value\":0}\n  ret(success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"
LINUX_DEFINITION = "void\nclocks_calc_mult_shift(u32 *mult, u32 *shift, u32 from, u32 to, u32 maxsec)\n{\n\tu64 tmp;\n\tu32 sft, sftacc= 32;\n\n\t/*\n\t * Calculate the shift factor which is limiting the conversion\n\t * range:\n\t */\n\ttmp = ((u64)maxsec * from) >> 32;\n\twhile (tmp) {\n\t\ttmp >>=1;\n\t\tsftacc--;\n\t}\n\n\t/*\n\t * Find the conversion shift/mult pair which has the best\n\t * accuracy and fits the maxsec conversion range:\n\t */\n\tfor (sft = 32; sft > 0; sft--) {\n\t\ttmp = (u64) to << sft;\n\t\ttmp += from / 2;\n\t\tdo_div(tmp, from);\n\t\tif ((tmp >> sftacc) == 0)\n\t\t\tbreak;\n\t}\n\t*mult = tmp;\n\t*shift = sft;\n}"
ABI_BASE = json.loads("{\"schema\":\"heptakernel.native-linux-clock-mult-shift-v1-abi.v1\",\"profile\":\"hepta.hia.program.disjoint.v1\",\"source\":\"src/linux_clock_mult_shift_v1.hepta\",\"source_identity\":{\"bytes\":7477,\"sha256\":\"89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8\",\"git_blob\":\"7e7b7566ef3f00537c5babc121589009bb2ca459\"},\"linux_reference\":{\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"lock\":\"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\"},\"linux_commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"linux_source_lock\":\"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\",\"operation\":\"Supplied-value clocks_calc_mult_shift; three low-u32 frequencies/range arguments and one exclusive eight-byte output.\",\"metadata_contract\":1,\"export_count\":1,\"exports\":[{\"name\":\"native_linux_clock_mult_shift_v1\",\"parameters\":[\"raw_from:u64\",\"raw_to:u64\",\"raw_maxsec:u64\",\"output:mutbuf\"],\"parameter_codes\":[1,1,1,7],\"result\":\"u64\",\"result_code\":1,\"effects\":[\"write\",\"trap\"],\"effect_mask\":12,\"metadata_contract\":1,\"scalar_register_words\":5}],\"imports\":[],\"import_count\":0,\"output_bytes\":8,\"buffers\":1,\"state\":0,\"output_fields\":[{\"name\":\"mult\",\"offset\":0,\"bytes\":4,\"encoding\":\"little-endian u32\"},{\"name\":\"shift\",\"offset\":4,\"bytes\":4,\"encoding\":\"little-endian u32\"}],\"input_normalization\":\"Each complete raw u64 scalar is reduced modulo 2^32 before Linux arithmetic.\",\"error_order\":[\"exact output length eight\",\"normalized source frequency nonzero\"],\"invalid_return\":\"18446744073709551594\",\"failure_policy\":\"Wrong output shape or normalized zero from returns raw -22 with the complete output and its outside guards unchanged.\",\"success_return\":0,\"success_policy\":\"Compute all arithmetic before eight byte stores; overwrite only the supplied eight-byte view.\",\"search_policy\":\"Visit shift 32 down to 1. First quotient less than 2^accuracy wins. If none wins, publish low32 of the shift-1 quotient and shift 0 without recomputation.\",\"zero_to_valid\":true,\"zero_maxsec_valid\":true,\"external_view_contract\":\"The caller provides a resident writable exclusive byte view. No alignment beyond byte access is required. No view is retained or returned.\",\"source_counts\":{\"functions\":2,\"blocks\":16,\"instructions\":106},\"bounded_text_execution\":{\"range_iterations_max\":32,\"trial_iterations_max\":32,\"divider_iterations_per_call\":64,\"divider_instruction_formula\":\"904 + 3 * subtract_steps\",\"divider_instructions_max\":1096,\"public_instruction_formula\":\"63 + 7*m + 9*t + 5*f + sum(divider_instructions)\",\"transitive_instructions_max\":35807,\"transitive_blocks_max\":6374,\"active_frames_max\":2,\"scope\":\"Conservative source-text execution bound. No machine stack or compiled-object qualification.\"},\"expected_object\":{\"objects\":1,\"abi_records\":1,\"call_relocations\":0,\"exports\":1,\"metadata_bytes\":352,\"scope\":\"Source expectation only; no compiler or gate execution.\"},\"full_linux_acceptance\":\"HOLD\",\"default_runtime_integrated\":false,\"commit_policy\":\"Admission-before-write under stable resident mappings. Eight byte stores are not hardware-atomic; pointer admission, faults and concurrent mutation are outside the supplied-view contract.\"}")
SOURCE_LOCK = json.loads("{\"schema\":\"heptakernel.native-linux-clock-mult-shift-v1-linux-source-lock.v1\",\"repository\":\"torvalds/linux\",\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"target_function\":\"clocks_calc_mult_shift\",\"target_path\":\"kernel/time/clocksource.c\",\"files\":[{\"path\":\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\"bytes\":3113,\"git_blob\":\"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\"mode\":420,\"sha256\":\"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\",\"local_path\":\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\"upstream_path\":\"arch/x86/include/asm/div64.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/div64.h\"},{\"path\":\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\"bytes\":6173,\"git_blob\":\"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\"mode\":420,\"sha256\":\"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\",\"local_path\":\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\"upstream_path\":\"include/asm-generic/div64.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/div64.h\"},{\"path\":\"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\"bytes\":44001,\"git_blob\":\"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\"mode\":420,\"sha256\":\"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\",\"local_path\":\"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\"upstream_path\":\"kernel/time/clocksource.c\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/clocksource.c\"},{\"path\":\"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\"bytes\":11900,\"git_blob\":\"283d7297aa79bf48aafa4c21b3b178f491963c56\",\"mode\":420,\"sha256\":\"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\"local_path\":\"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\"upstream_path\":\"include/linux/clocksource.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/clocksource.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\"bytes\":321,\"git_blob\":\"5d72c84588388793d0d54a21b8252c48af3347d6\",\"mode\":420,\"sha256\":\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\"local_path\":\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\"upstream_path\":\"arch/x86/include/uapi/asm/bitsperlong.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\"bytes\":1466,\"git_blob\":\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\"mode\":420,\"sha256\":\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\"upstream_path\":\"include/asm-generic/bitsperlong.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitsperlong.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\"bytes\":863,\"git_blob\":\"a248545f1e18ca3919a3971fa2df23ec09194807\",\"mode\":420,\"sha256\":\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\"upstream_path\":\"include/asm-generic/int-ll64.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/int-ll64.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"mode\":420,\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\"upstream_path\":\"include/linux/types.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\"bytes\":1107,\"git_blob\":\"fadb3f857f2855db40dca88333d977e6a51b4c11\",\"mode\":420,\"sha256\":\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\"upstream_path\":\"include/uapi/asm-generic/bitsperlong.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/bitsperlong.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\"bytes\":879,\"git_blob\":\"1ed06964257c384b9a8cb0df90a650d043f8f232\",\"mode\":420,\"sha256\":\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\"upstream_path\":\"include/uapi/asm-generic/int-ll64.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/int-ll64.h\"},{\"path\":\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\"bytes\":2035,\"git_blob\":\"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\"mode\":420,\"sha256\":\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\"local_path\":\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\"upstream_path\":\"include/uapi/linux/types.h\",\"url\":\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/types.h\"}],\"semantic_target\":{\"architecture\":\"x86_64 LP64 little-endian\",\"CONFIG_64BIT\":true,\"CONFIG_X86_32\":false,\"__ILP32__\":false,\"BITS_PER_LONG\":64,\"u32_bits\":32,\"u64_bits\":64},\"scope\":\"Complete selected definition, declaration, do_div branches and type/word-size source files. This is a semantic source selection, not a complete Linux translation-unit/build closure.\",\"unsigned_arithmetic\":\"All target intermediates are u32 or u64. No signed-overflow or compiler flag assumption is used.\",\"zero_from\":\"The Linux division-by-zero domain is not executed. The HIA extension returns raw EINVAL before any store.\",\"compiler_execution\":0}")
OWN_PATHS = (
    SOURCE_REL, ABI_REL, LOCK_REL,
    "tools/author_linux_clock_mult_shift_v1.py",
    "tests/linux_clock_mult_shift_v1_reference.py",
    "tests/linux_clock_mult_shift_v1_cases.py",
    "tests/linux_clock_mult_shift_v1_text.py",
    "tests/test_author_linux_clock_mult_shift_v1.py",
    "tests/test_linux_clock_mult_shift_v1.py",
    "docs/native-linux-clock-mult-shift-v1.md",
)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def source_paths():
    return sorted(set(OWN_PATHS) | {pin["path"] for pin in PINS})


def validate_pins(root=ROOT):
    root = Path(root).resolve()
    actual = {}
    for pin in PINS:
        relative = Path(pin["path"])
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != pin["path"]:
            raise ValueError("canonical source pin")
        path = root / relative
        if path.resolve() != path:
            raise ValueError("source symlink")
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("single regular source")
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
        if tuple(getattr(before, k) for k in fields) != tuple(getattr(after, k) for k in fields):
            raise ValueError("source changed during read")
        row = dict(identity(raw), mode=stat.S_IMODE(after.st_mode))
        if row != {k: pin[k] for k in ("bytes", "sha256", "git_blob", "mode")}:
            raise ValueError("source pin mismatch: " + pin["path"])
        actual[pin["path"]] = row
    return actual


def functions(source):
    if type(source) is not str or not source.endswith("\n"):
        raise ValueError("complete source text")
    result = {}
    for match in re.finditer(r"(?m)^fn ([A-Za-z_][A-Za-z_0-9]*)\(", source):
        end = source.find("\nend\n", match.start())
        if end < 0 or match.group(1) in result:
            raise ValueError("complete unique function")
        result[match.group(1)] = source[match.start():end + 5]
    return result


def apply_edits(text, edits):
    for old, new in edits:
        if not old or not new or text.count(old) != 1:
            raise ValueError("unique full divider edit")
        text = text.replace(old, new, 1)
    return text


def derive_divider(fixture):
    parent = functions(fixture)
    if tuple(parent) != ("native_linux_ktime_to_us_v1", "native_linux_ktime_to_ms_v1",
                         "lktime_units_div_1000_v1", "lktime_units_div_1000000_v1"):
        raise ValueError("complete fixed parent functions")
    original = parent["lktime_units_div_1000_v1"]
    derived = apply_edits(original, DIVIDER_EDITS)
    restored = apply_edits(derived, [(new, old) for old, new in reversed(DIVIDER_EDITS)])
    if restored != original:
        raise ValueError("divider inverse")
    return derived


def derive_source(fixture):
    return (PUBLIC_SOURCE + derive_divider(fixture)).encode("ascii")


def restore_parent(candidate, fixture):
    text = candidate.decode("ascii") if type(candidate) is bytes else candidate
    if not text.startswith(PUBLIC_SOURCE):
        raise ValueError("complete public source")
    derived = text[len(PUBLIC_SOURCE):]
    if tuple(functions(derived)) != (DIVIDER,):
        raise ValueError("one complete derived divider")
    restored = apply_edits(derived, [(new, old) for old, new in reversed(DIVIDER_EDITS)])
    original = functions(fixture)["lktime_units_div_1000_v1"]
    if restored != original or fixture.count(original) != 1:
        raise ValueError("complete parent function inverse")
    return fixture.replace(original, restored, 1)


def inverse_report(candidate, fixture):
    actual = functions(candidate.decode("ascii"))
    if tuple(actual) != (*EXPORTS, DIVIDER) or restore_parent(candidate, fixture) != fixture:
        raise ValueError("whole parent inverse")
    text = candidate.decode("ascii")
    counts = {"functions": len(actual), "blocks": len(re.findall(r"(?m)^block ", text)),
              "instructions": len(re.findall(r"(?m)^  ", text))}
    if counts != ABI_BASE["source_counts"]:
        raise ValueError("source structure")
    return {"functions": counts["functions"], "source_counts": counts,
            "parent_fixture": identity(fixture.encode("ascii")),
            "parent_function": identity(functions(fixture)["lktime_units_div_1000_v1"].encode("ascii")),
            "derived_function": identity(actual[DIVIDER].encode("ascii")),
            "complete_parent_restored": True, "complete_parent_functions": 4,
            "unchanged_parent_functions": 3, "divider_edits": len(DIVIDER_EDITS)}


def abi_bytes(source):
    result = json.loads(json.dumps(ABI_BASE))
    result["source_identity"] = identity(source)
    return encoded(result)


def check(root=ROOT):
    root = Path(root).resolve()
    pins = validate_pins(root)
    fixture = (root / FIXTURE_REL).read_text("ascii")
    raw = derive_source(fixture)
    if (root / SOURCE_REL).read_bytes() != raw:
        raise ValueError("complete authored HIA differs")
    if (root / ABI_REL).read_bytes() != abi_bytes(raw):
        raise ValueError("complete ABI differs")
    if (root / LOCK_REL).read_bytes() != encoded(SOURCE_LOCK):
        raise ValueError("complete source lock differs")
    linux = (root / "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c").read_text("utf-8")
    if linux.count(LINUX_DEFINITION) != 1:
        raise ValueError("complete Linux target definition")
    lock = json.loads((root / "compatibility/hia-link-disjoint-toolchain-lock.json").read_bytes())
    if lock["profile"] != "hepta.hia.program.disjoint.v1" or lock["metadata_contract"] != 1:
        raise ValueError("unchanged profile contract")
    if (lock["link_payload_limits"]["functions"] < 2 or
            lock["link_payload_limits"]["blocks"] < 16 or
            lock["link_payload_limits"]["instructions"] < 106):
        raise ValueError("published capacity")
    original_abi = json.loads((root / "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json").read_bytes())
    original_record = original_abi["exports"][0]
    for field in ("parameter_codes", "result_code", "effect_mask", "metadata_contract", "scalar_register_words"):
        if ABI_BASE["exports"][0][field] != original_record[field]:
            raise ValueError("unchanged three-scalar/view ABI shape")
    return {"status": "PASS_SOURCE_IDENTITY", "source": identity(raw), "pins": pins,
            **inverse_report(raw, fixture), "compiler": 0, "native": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    if args.output_dir is not None:
        validate_pins(args.root)
        raw = derive_source((args.root / FIXTURE_REL).read_text("ascii"))
        args.output_dir.mkdir(exist_ok=False)
        for name, body in (("entry.hepta", raw), ("abi.json", abi_bytes(raw)),
                           ("linux-source-lock.json", encoded(SOURCE_LOCK))):
            with (args.output_dir / name).open("xb") as stream:
                stream.write(body)
    if args.check or args.output_dir is None:
        print(json.dumps(check(args.root), sort_keys=True))


if __name__ == "__main__":
    main()
