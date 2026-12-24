#!/usr/bin/env python3
"""Source-only controls for actual bounded kstrtoll HIA; no machine execution."""
import argparse
import hashlib
import importlib
import itertools
import json
import os
from pathlib import Path
import re
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = None
author = ref = cases = vm = None
SOURCE = None
PROGRAM = None
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []

VM_EDITS = json.loads(r'''[
  {
    "count": 1,
    "label": "rename component literals only; all interpreter functions unchanged",
    "new": "#!/usr/bin/env python3\n\"\"\"Typed interpreter of bounded kstrtoll HIA source; no native code or parser oracle.\"\"\"\nimport json\nimport re\n\nMASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtoll_v1\"\nNUL = \"kstrtoll_v1_nul\"\nAT = \"kstrtoll_v1_at\"\nDIGIT = \"kstrtoll_v1_digit\"\nRADIX = \"kstrtoll_v1_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {EXPORT: 500000, NUL: 60000, AT: 16, DIGIT: 20, RADIX: 200}\nBLOCK_FUEL = {EXPORT: 100000, NUL: 20000, AT: 3, DIGIT: 5, RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n\n",
    "old": "#!/usr/bin/env python3\n\"\"\"Typed interpreter of bounded kstrtoull HIA source; no native code or parser oracle.\"\"\"\nimport json\nimport re\n\nMASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtoull_v1\"\nNUL = \"kstrtoull_v1_nul\"\nAT = \"kstrtoull_v1_at\"\nDIGIT = \"kstrtoull_v1_digit\"\nRADIX = \"kstrtoull_v1_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {EXPORT: 500000, NUL: 60000, AT: 16, DIGIT: 20, RADIX: 200}\nBLOCK_FUEL = {EXPORT: 100000, NUL: 20000, AT: 3, DIGIT: 5, RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n\n",
    "position": 0
  }
]''')

HIA_EDITS = json.loads(r'''[
  {
    "count": 1,
    "name": "preamble",
    "new": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtoll_v1)\n",
    "old": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtoull_v1)\n",
    "position": 0
  },
  {
    "count": 1,
    "name": "native_linux_kstrtoull_v1",
    "new": "fn native_linux_kstrtoll_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":8}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrtoll_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrtoll_v1_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrtoll_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrtoll_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_input,cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrtoll_v1_at\"}\n  jump check_tail(sn_input,sn_output,sn_value,sn_char)\nblock check_tail(ct_input:readbuf,ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid check_sign(ct_input,ct_output,ct_value) invalid()\nblock check_sign(sg_input:readbuf,sg_output:mutbuf,sg_value:u64)\n  sg_address:usize = const() {\"value\":0}\n  sg_octet:u8 = buffer.load(sg_input,sg_address)\n  sg_character:u64 = int.cast(sg_octet) {\"mode\":\"wrap\"}\n  sg_minus:u64 = const() {\"value\":45}\n  sg_negative:bool = compare.eq(sg_character,sg_minus)\n  branch sg_negative negative_check(sg_output,sg_value) positive_check(sg_output,sg_value)\nblock negative_check(ng_output:mutbuf,ng_value:u64)\n  ng_limit:u64 = const() {\"value\":9223372036854775808}\n  ng_valid:bool = compare.le(ng_value,ng_limit)\n  branch ng_valid negative_result(ng_output,ng_value) range_error()\nblock negative_result(nr_output:mutbuf,nr_value:u64)\n  nr_zero:u64 = const() {\"value\":0}\n  nr_result:u64 = int.sub.wrap(nr_zero,nr_value)\n  jump publish(nr_output,nr_result)\nblock positive_check(ps_output:mutbuf,ps_value:u64)\n  ps_limit:u64 = const() {\"value\":9223372036854775807}\n  ps_valid:bool = compare.le(ps_value,ps_limit)\n  branch ps_valid publish(ps_output,ps_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_address_4:usize = const() {\"value\":4}\n  pu_shift_4:u64 = const() {\"value\":32}\n  pu_shifted_4:u64 = int.shr.checked(pu_value,pu_shift_4)\n  pu_octet_4:u8 = int.cast(pu_shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_4,pu_octet_4)\n  pu_address_5:usize = const() {\"value\":5}\n  pu_shift_5:u64 = const() {\"value\":40}\n  pu_shifted_5:u64 = int.shr.checked(pu_value,pu_shift_5)\n  pu_octet_5:u8 = int.cast(pu_shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_5,pu_octet_5)\n  pu_address_6:usize = const() {\"value\":6}\n  pu_shift_6:u64 = const() {\"value\":48}\n  pu_shifted_6:u64 = int.shr.checked(pu_value,pu_shift_6)\n  pu_octet_6:u8 = int.cast(pu_shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_6,pu_octet_6)\n  pu_address_7:usize = const() {\"value\":7}\n  pu_shift_7:u64 = const() {\"value\":56}\n  pu_shifted_7:u64 = int.shr.checked(pu_value,pu_shift_7)\n  pu_octet_7:u8 = int.cast(pu_shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "old": "fn native_linux_kstrtoull_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":8}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrtoull_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrtoull_v1_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrtoull_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrtoull_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrtoull_v1_at\"}\n  jump check_tail(sn_output,sn_value,sn_char)\nblock check_tail(ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid publish(ct_output,ct_value) invalid()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_address_4:usize = const() {\"value\":4}\n  pu_shift_4:u64 = const() {\"value\":32}\n  pu_shifted_4:u64 = int.shr.checked(pu_value,pu_shift_4)\n  pu_octet_4:u8 = int.cast(pu_shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_4,pu_octet_4)\n  pu_address_5:usize = const() {\"value\":5}\n  pu_shift_5:u64 = const() {\"value\":40}\n  pu_shifted_5:u64 = int.shr.checked(pu_value,pu_shift_5)\n  pu_octet_5:u8 = int.cast(pu_shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_5,pu_octet_5)\n  pu_address_6:usize = const() {\"value\":6}\n  pu_shift_6:u64 = const() {\"value\":48}\n  pu_shifted_6:u64 = int.shr.checked(pu_value,pu_shift_6)\n  pu_octet_6:u8 = int.cast(pu_shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_6,pu_octet_6)\n  pu_address_7:usize = const() {\"value\":7}\n  pu_shift_7:u64 = const() {\"value\":56}\n  pu_shifted_7:u64 = int.shr.checked(pu_value,pu_shift_7)\n  pu_octet_7:u8 = int.cast(pu_shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "position": 88
  },
  {
    "count": 1,
    "name": "kstrtoull_v1_nul",
    "new": "fn kstrtoll_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "old": "fn kstrtoull_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "position": 9594
  },
  {
    "count": 1,
    "name": "kstrtoull_v1_at",
    "new": "fn kstrtoll_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "old": "fn kstrtoull_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "position": 10665
  },
  {
    "count": 1,
    "name": "kstrtoull_v1_digit",
    "new": "fn kstrtoll_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "old": "fn kstrtoull_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "position": 11192
  },
  {
    "count": 1,
    "name": "kstrtoull_v1_radix",
    "new": "fn kstrtoll_v1_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrtoll_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_sign(input,end_index,base) check_minus(input,end_index,base,zero_index,first_character)\nblock check_minus(cm_input:readbuf,cm_end:u64,cm_base:u64,cm_zero:u64,cm_character:u64)\n  cm_minus:u64 = const() {\"value\":45}\n  cm_negative:bool = compare.eq(cm_character,cm_minus)\n  branch cm_negative after_sign(cm_input,cm_end,cm_base) choose(cm_input,cm_end,cm_base,cm_zero)\nblock after_sign(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrtoll_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrtoll_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrtoll_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrtoll_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrtoll_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrtoll_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "old": "fn kstrtoull_v1_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrtoull_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_plus(input,end_index,base) choose(input,end_index,base,zero_index)\nblock after_plus(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrtoull_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrtoull_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrtoull_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrtoull_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrtoull_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrtoull_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "position": 12196
  }
]''')

FIXED_KSTRTOLL_DEFINITION = "noinline\nint kstrtoll(const char *s, unsigned int base, long long *res)\n{\n\tunsigned long long tmp;\n\tint rv;\n\n\tif (s[0] == '-') {\n\t\trv = _kstrtoull(s + 1, base, &tmp);\n\t\tif (rv < 0)\n\t\t\treturn rv;\n\t\tif ((long long)-tmp > 0)\n\t\t\treturn -ERANGE;\n\t\t*res = -tmp;\n\t} else {\n\t\trv = kstrtoull(s, base, &tmp);\n\t\tif (rv < 0)\n\t\t\treturn rv;\n\t\tif ((long long)tmp < 0)\n\t\t\treturn -ERANGE;\n\t\t*res = tmp;\n\t}\n\treturn 0;\n}\nEXPORT_SYMBOL(kstrtoll);\n"

def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def snapshot(paths):
    result = []
    for path in paths:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("only regular declared files")
        result.append({"path": str(path.relative_to(ROOT)), "mode": st.st_mode & 0o777,
                       **identity(path.read_bytes())})
    return result


def record_case(case, *, program=None, offset=0, trace=False):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("bounded source observer offset")
    input_prefix = bytes([0xA3]) * (32 + offset)
    input_suffix = bytes([0x7D]) * 32
    input_root = bytearray(input_prefix + case.captured + input_suffix)
    output_prefix = bytes([0xC7]) * (32 + offset)
    output_suffix = bytes([0x59]) * 32
    output_root = bytearray(output_prefix + case.output + output_suffix)
    input_before, output_before = bytes(input_root), bytes(output_root)
    input_view = memoryview(input_root)[len(input_prefix):len(input_prefix) + len(case.captured)].toreadonly()
    output_view = memoryview(output_root)[len(output_prefix):len(output_prefix) + len(case.output)]
    result = vm.run(PROGRAM if program is None else program, ref.EXPORT,
                    input_view, case.raw_base, output_view, trace=trace)
    expected_status, expected_args = ref.expected(case)
    expected_output = output_prefix + expected_args[2] + output_suffix
    return {
        "case": case.name, "entry": ref.EXPORT, "raw_base": case.raw_base,
        "source_offset": offset, "captured": case.captured.hex(),
        "output_before": case.output.hex(), "return_u64": result["return"],
        "expected_return_u64": expected_status,
        "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
        "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
        "expected_output_root_after": expected_output.hex(), "actual_interpreter": result,
    }


def require_case(test, case, destination, *, offset=0, trace=False):
    row = record_case(case, offset=offset, trace=trace)
    destination.append(row)
    test.assertEqual(row["return_u64"], row["expected_return_u64"], case.name)
    test.assertEqual(row["input_root_after"], row["input_root_before"], case.name)
    test.assertEqual(row["output_root_after"], row["expected_output_root_after"], case.name)
    test.assertEqual(len(row["actual_interpreter"]["stores"]), 8 if row["return_u64"] == 0 else 0, case.name)
    return row


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unique explicit full-text mutation")
    return text.replace(old, new, 1)


class Controls(unittest.TestCase):
    def test_01_full_source_pins_abi_and_function_wide_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 5, "blocks": 53, "instructions": 235})
        self.assertEqual(report["pinned_data_files"], 21)
        abi = author.abi_contract()
        export = abi["exports"][0]
        self.assertEqual(export["parameter_codes"], [6, 1, 7])
        self.assertEqual((export["result_code"], export["effect_mask"],
                          export["scalar_register_words"], export["metadata_contract"]), (1, 14, 5, 1))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(len(lock["files"]), 18)
        for row in lock["files"]:
            data = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(identity(data), {k: row[k] for k in ("bytes", "sha256", "git_blob")})
        original = (ROOT / "tests/fixtures/linux_kstrtoll_v1/typed-parent.py.txt").read_text()
        current = original
        for edit in VM_EDITS:
            self.assertEqual(current.find(edit["old"]), edit["position"])
            current = replace_once(current, edit["old"], edit["new"])
        self.assertEqual(current, (ROOT / "tests/linux_kstrtoll_v1_text.py").read_text())
        for edit in reversed(VM_EDITS):
            self.assertEqual(current.find(edit["new"]), edit["position"])
            current = replace_once(current, edit["new"], edit["old"])
        self.assertEqual(current, original)

    def test_02_complete_raw_corpus_and_whole_roots(self):
        selected = cases.selected_cases()
        self.assertTrue(selected)
        self.assertEqual(len(selected), len({case.name for case in selected}))
        for case in selected:
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), len(selected))

    def test_03_literal_facts_all_eight_offsets(self):
        for name, captured, base, status, value in cases.LITERALS:
            case = cases.Case("golden-" + name, captured, base)
            expected = cases.POISON if value is None else value.to_bytes(8, "little", signed=True)
            self.assertEqual(ref.oracle(captured, base, cases.POISON), (status, expected))
            for offset in range(8):
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32+offset:40+offset], expected)

    def test_04_overflow_precedes_tail_and_private_state_saturates(self):
        for base, raw in ((10, b"18446744073709551616"),
                          (16, b"10000000000000000"),
                          (2, b"1" + b"0" * 64)):
            for suffix in (b"", b"!", b"\n!", b"00000"):
                case = cases.Case(f"overflow-order-{base}-{suffix.hex()}", raw + suffix + b"\0", base)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                self.assertEqual(row["return_u64"], ref.ERANGE)
                states = row["actual_interpreter"]["digit_states"]
                saturated = [index for index, state in enumerate(states) if state["dl_overflow"]]
                self.assertTrue(saturated)
                for state in states[saturated[0]:]:
                    self.assertEqual((state["dl_value"], state["dl_overflow"]), (ref.MASK, 1))
        for tail in (b"!", b"\n!", b"\n\n"):
            row = require_case(self, cases.Case("max-tail-" + tail.hex(),
                               b"18446744073709551615" + tail + b"\0", 10), PROPERTY_OBSERVATIONS)
            self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_05_radix_one_prefixes_and_single_newline(self):
        for prefix in (b"", b"+"):
            for length in (1, 2, 15, 128):
                for suffix in (b"", b"\n"):
                    case = cases.Case(f"one-{prefix.hex()}-{length}-{suffix.hex()}",
                                      prefix + b"0" * length + suffix + b"\0", 1)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], 0)
        for base in (0, 1, 2, 8, 10, 16):
            for index, raw in enumerate((b"0x", b"0xg", b"0Xf", b"0x0", b"+0Xff",
                                         b"08", b"077", b"1\n\n", b"1\r\n", b"-0")):
                require_case(self, cases.Case(f"prefix-{base}-{index}", raw+b"\0", base),
                             PROPERTY_OBSERVATIONS)

    def test_06_high32_base_aliases_preserve_full_raw_word(self):
        for base in range(17):
            for raw in (b"0\0", b"+0Xff\0", b"000\n\0", b"18446744073709551616!\0"):
                baseline = ref.oracle(raw, base, cases.POISON)
                for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                    case = cases.Case(f"base-alias-{base}-{raw.hex()}-{high}", raw, high | base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["raw_base"], high | base)
                    self.assertEqual(row["return_u64"], baseline[0])
        for base in (17, 255, (1 << 32) - 1):
            row = require_case(self, cases.Case("base-refusal-" + str(base), b"0\0", base),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_07_shape_before_loads_and_no_failure_store(self):
        for size in (0, 1, 7, 9, 16):
            case = cases.Case("shape-" + str(size), b"18446744073709551616!\0",
                              10, bytes([0xA6]) * size)
            row = require_case(self, case, PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])
            self.assertEqual(row["actual_interpreter"]["stores"], [])
        for raw in (b"", b"0" * 4097):
            row = require_case(self, cases.Case("capture-shape-" + str(len(raw)), raw, 10),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])
            self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_08_first_nul_ignores_and_never_loads_suffix(self):
        for first in (b"0", b"42", b"+0xF", b""):
            for tail in (b"\xff" * 31, b"1234\n\0", b"!" * (4095-len(first))):
                raw = first + b"\0" + tail
                for base in (0, 10, 16):
                    case = cases.Case(f"nul-tail-{first.hex()}-{len(tail)}-{base}", raw, base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertTrue(all(offset <= len(first) for _, offset, _ in
                                        row["actual_interpreter"]["loads"]))
        row = require_case(self, cases.Case("missing-nul-long", b"0" * 4096, 10),
                           PROPERTY_OBSERVATIONS)
        self.assertEqual(row["return_u64"], ref.EINVAL)
        self.assertEqual([offset for _, offset, _ in row["actual_interpreter"]["loads"]], list(range(4096)))

    def test_09_complete_short_alphabet_cross_product(self):
        alphabet = (0, 43, 45, 48, 56, 70, 120, 10, 255)
        for length in range(4):
            for values in itertools.product(alphabet, repeat=length):
                raw = bytes(values) + b"\0"
                for base in (0, 1, 16):
                    case = cases.Case(f"short-{length}-{raw.hex()}-{base}", raw, base)
                    require_case(self, case, PROPERTY_OBSERVATIONS)

    def test_10_capture_limits_and_explicit_fuel_refusal(self):
        for base, raw in ((1, b"0" * 4095 + b"\0"),
                          (10, b"0" * 4094 + b"1\0"),
                          (16, b"f" * 4095 + b"\0")):
            row = require_case(self, cases.Case("maximum-" + str(base), raw, base),
                               PROPERTY_OBSERVATIONS, trace=True)
            self.assertLess(row["actual_interpreter"]["instructions"], vm.INSTRUCTION_FUEL[vm.EXPORT])
            self.assertLess(row["actual_interpreter"]["blocks"], vm.BLOCK_FUEL[vm.EXPORT])
            self.assertLessEqual(row["actual_interpreter"]["active_frames_max"], 3)
        output = bytearray(cases.POISON)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(PROGRAM, vm.EXPORT, b"123\0", 10, output, fuel=1)
        self.assertEqual(output, cases.POISON)
        PROPERTY_OBSERVATIONS.append({"kind": "explicit_fuel_refusal", "fuel": 1,
                                      "input": b"123\0".hex(), "output_after": output.hex()})

    def test_11_explicit_semantic_mutants_are_observed(self):
        # Each whole literal replacement below has one explicit witness.
        definitions = (
            ("output-shape", "compare.eq(output_size,output_exact)", "compare.ge(output_size,output_exact)", cases.Case("m-shape", b"1\0", 10, b"\xa5"*9), False),
            ("capture-limit", 'ce_maximum:usize = const() {"value":4096}', 'ce_maximum:usize = const() {"value":4097}', cases.Case("m-length", b"1\0"+b"0"*4095, 10), False),
            ("base-normalization", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":18446744073709551615}', cases.Case("m-base", b"42\0", (1<<32)|10), False),
            ("base-sixteen", 'cb_maximum:u64 = const() {"value":16}', 'cb_maximum:u64 = const() {"value":15}', cases.Case("m-base16", b"f\0", 16), False),
            ("plus-sign", 'plus_character:u64 = const() {"value":43}', 'plus_character:u64 = const() {"value":45}', cases.Case("m-plus", b"+1\0", 10), False),
            ("hex-autodetection", "compare.lt(axd_digit,axd_limit)", "compare.gt(axd_digit,axd_limit)", cases.Case("m-autohex", b"0x10\0", 0), False),
            ("octal-autodetection", 'oc_base:u64 = const() {"value":8}', 'oc_base:u64 = const() {"value":10}', cases.Case("m-octal", b"010\0", 0), False),
            ("hex-prefix-extent", 'sp_two:u64 = const() {"value":2}', 'sp_two:u64 = const() {"value":1}', cases.Case("m-strip", b"0x1\0", 16), False),
            ("decimal-nine", 'decimal_maximum:u64 = const() {"value":9}', 'decimal_maximum:u64 = const() {"value":8}', cases.Case("m-nine", b"9\0", 10), False),
            ("hexadecimal-f", 'he_maximum:u64 = const() {"value":5}', 'he_maximum:u64 = const() {"value":4}', cases.Case("m-f", b"f\0", 16), False),
            ("checked-multiply", "compare.gt(mu_combined_high,mu_mask)", "compare.gt(mu_mask,mu_mask)", cases.Case("m-multiply", b"10000000000000000\0", 16), False),
            ("checked-add", "compare.lt(ad_sum,ad_product)", "compare.lt(ad_product,ad_product)", cases.Case("m-add", b"18446744073709551616\0", 10), False),
            ("sticky-overflow", "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)", "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_first)", cases.Case("m-sticky", b"18446744073709551616!\0", 10), False),
            ("private-saturation", 'sa_maximum:u64 = const() {"value":18446744073709551615}', 'sa_maximum:u64 = const() {"value":0}', cases.Case("m-saturation", b"1844674407370955161600\0", 10), True),
            ("range-errno", 'range_errno:u64 = const() {"value":18446744073709551582}', 'range_errno:u64 = const() {"value":18446744073709551594}', cases.Case("m-erange", b"18446744073709551616\0", 10), False),
            ("range-before-tail", "compare.ne(fi_overflow,fi_zero)", "compare.ne(fi_zero,fi_zero)", cases.Case("m-order", b"18446744073709551616!\0", 10), False),
            ("single-newline", 'cn_newline:u64 = const() {"value":10}', 'cn_newline:u64 = const() {"value":13}', cases.Case("m-newline", b"1\n\0", 10), False),
            ("reject-tail", "compare.eq(ct_char,ct_zero)", "compare.ge(ct_char,ct_zero)", cases.Case("m-tail", b"1!\0", 10), False),
            ("first-nul", 'in_zero:u64 = const() {"value":0}', 'in_zero:u64 = const() {"value":255}', cases.Case("m-nul", b"1\0", 10), False),
            ("scan-bound", "compare.lt(sc_index,sc_length)", "compare.le(sc_index,sc_length)", cases.Case("m-oob", b"1", 10), False),
            ("last-output-byte", "  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n", "", cases.Case("m-last-byte", b"1\0", 10), False),
            ("last-output-shift", 'pu_shift_7:u64 = const() {"value":56}', 'pu_shift_7:u64 = const() {"value":48}', cases.Case("m-byte-order", b"1122334455667788\0", 16), False),
            ("at-least-one-digit", "compare.ne(cd_index,cd_first)", "compare.eq(cd_index,cd_first)", cases.Case("m-empty", b"\0", 10), False),
            ("minus-sign", "cm_minus:u64 = const() {\"value\":45}", "cm_minus:u64 = const() {\"value\":43}", cases.Case("m-minus-sign", b"-1\0", 10), False),
            ("negative-classification", "sg_minus:u64 = const() {\"value\":45}", "sg_minus:u64 = const() {\"value\":43}", cases.Case("m-negative-classification", b"-1\0", 10), False),
            ("positive-bound", "compare.le(ps_value,ps_limit)", "compare.ge(ps_value,ps_limit)", cases.Case("m-positive-bound", b"9223372036854775808\0", 10), False),
            ("positive-max-inclusive", "compare.le(ps_value,ps_limit)", "compare.lt(ps_value,ps_limit)", cases.Case("m-positive-inclusive", b"9223372036854775807\0", 10), False),
            ("negative-min-inclusive", "ng_limit:u64 = const() {\"value\":9223372036854775808}", "ng_limit:u64 = const() {\"value\":9223372036854775807}", cases.Case("m-negative-inclusive", b"-9223372036854775808\0", 10), False),
            ("negative-too-large", "compare.le(ng_value,ng_limit)", "compare.ge(ng_value,ng_limit)", cases.Case("m-negative-too-large", b"-9223372036854775809\0", 10), False),
            ("negative-wrap-direction", "int.sub.wrap(nr_zero,nr_value)", "int.add.wrap(nr_zero,nr_value)", cases.Case("m-negation", b"-1\0", 10), False),
            ("signed-range-before-tail", "  fi_range:bool = compare.ne(fi_overflow,fi_zero)", "  fi_signed_limit:u64 = const() {\"value\":9223372036854775808}\n  fi_range:bool = compare.ge(fi_value,fi_signed_limit)", cases.Case("m-signed-before-tail", b"9223372036854775808!\0", 10), False),
            ("second-sign-skipped", "ap_first:u64 = const() {\"value\":1}", "ap_first:u64 = const() {\"value\":2}", cases.Case("m-second-sign", b"-+1\0", 10), False),
            ("negative-zero-refused", "  ng_valid:bool = compare.le(ng_value,ng_limit)", "  ng_zero:u64 = const() {\"value\":0}\n  ng_valid:bool = compare.ne(ng_value,ng_zero)", cases.Case("m-negative-zero", b"-0\0", 10), False),
        )
        for label, old, new, case, private_trace in definitions:
            altered = replace_once(SOURCE, old, new)
            parsed = vm.parse(altered)
            difference = False
            row = {"kind": label, "source_identity": identity(altered.encode("ascii")),
                   "captured": case.captured.hex(), "raw_base": case.raw_base}
            try:
                observation = record_case(case, program=parsed, trace=private_trace)
                row["observation"] = observation
                difference = (observation["return_u64"] != observation["expected_return_u64"] or
                              observation["output_root_after"] != observation["expected_output_root_after"] or
                              observation["input_root_before"] != observation["input_root_after"])
                if private_trace:
                    difference = difference or any(state["dl_overflow"] and state["dl_value"] != ref.MASK
                        for state in observation["actual_interpreter"]["digit_states"])
            except ValueError as exc:
                row["observed_interpreter_refusal"] = str(exc)
                difference = True
            MUTANT_OBSERVATIONS.append(row)
            self.assertTrue(difference, label)

    def test_12_independent_limb_overflow_bounds(self):
        values = {0, 1, ref.MASK, ref.MASK-1}
        for bit in range(64):
            for delta in (-1, 0, 1):
                value = (1 << bit) + delta
                if 0 <= value <= ref.MASK:
                    values.add(value)
        for base in range(1, 17):
            for value in sorted(values):
                low_product = (value & ((1 << 32)-1)) * base
                high_product = (value >> 32) * base + (low_product >> 32)
                self.assertLess(high_product, 1 << 36)
                self.assertEqual(high_product > (1 << 32)-1, value * base > ref.MASK)
                for digit in range(base):
                    product = (value * base) & ref.MASK
                    summed = (product + digit) & ref.MASK
                    self.assertEqual(summed < product, product + digit > ref.MASK)
        PROPERTY_OBSERVATIONS.append({"kind": "independent_limb_bounds",
                                      "values": sorted(values), "bases": list(range(1, 17)),
                                      "proof_scope": "unsigned mathematical identities, not native execution"})

    def test_13_typed_parser_refuses_malformed_or_duplicate_ssa(self):
        definitions = (
            ("blank-line", "exports(native_linux_kstrtoll_v1)\n", "exports(native_linux_kstrtoll_v1)\n\n"),
            ("wrong-export", "exports(native_linux_kstrtoll_v1)", "exports(kstrtoll_v1_nul)"),
            ("duplicate-ssa", "pr_token:u64 = call", "raw_base:u64 = call"),
            ("duplicate-block-param", "dl_first:u64,dl_index:u64,dl_value:u64", "dl_first:u64,dl_value:u64,dl_value:u64"),
            ("out-of-range-literal", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-json-key", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("unbound-ssa", "compare.eq(output_size,output_exact)", "compare.eq(output_size,unknown)"),
            ("missing-effect", "effects(read,write,trap) entry(start)", "effects(read,write) entry(start)"),
            ("unknown-call", '{"function":"kstrtoll_v1_nul"}', '{"function":"unknown"}'),
            ("unknown-edge", "branch output_valid check_capture", "branch output_valid missing_block"),
            ("bad-cast", 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"wrap"}', 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"checked"}'),
            ("readonly-store", "  branch in_nul found(in_index) advance(in_input,in_length,in_index)", "  _ = buffer.store(in_input,in_index,in_octet)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)"),
        )
        for label, old, new in definitions:
            altered = replace_once(SOURCE, old, new)
            with self.assertRaises(ValueError) as caught:
                vm.parse(altered)
            PARSER_OBSERVATIONS.append({"kind": label, "source_identity": identity(altered.encode("ascii")),
                                        "refusal": str(caught.exception)})

    def test_14_raw_carriers_and_disjoint_python_roots(self):
        for bad in (-1, 1 << 64, True, 10.0, "10", None):
            output = bytearray(cases.POISON)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, vm.EXPORT, b"1\0", bad, output)
            self.assertEqual(output, cases.POISON)
        with self.assertRaises(ValueError):
            vm.run(PROGRAM, vm.EXPORT, b"1\0", 10, memoryview(cases.POISON))
        shared = bytearray(b"1\0" + b"\xa5" * 6)
        shared_before = bytes(shared)
        with self.assertRaisesRegex(ValueError, "separately owned"):
            vm.run(PROGRAM, vm.EXPORT, memoryview(shared).toreadonly(), 10, shared)
        self.assertEqual(bytes(shared), shared_before)

    def test_15_complete_signed_hia_forward_inverse_and_private_helpers(self):
        original = (ROOT / "tests/fixtures/linux_kstrtoll_v1/hia-parent.hepta.txt").read_text(encoding="ascii")
        current = original
        for edit in HIA_EDITS:
            self.assertEqual(current.find(edit["old"]), edit["position"])
            current = replace_once(current, edit["old"], edit["new"])
        self.assertEqual(current, SOURCE)
        for edit in reversed(HIA_EDITS):
            self.assertEqual(current[edit["position"]:edit["position"]+len(edit["new"])], edit["new"])
            current = current[:edit["position"]] + edit["old"] + current[edit["position"]+len(edit["new"]):]
        self.assertEqual(current, original)
        self.assertEqual(len(HIA_EDITS), 6)
        for edit in HIA_EDITS[2:5]:
            self.assertEqual(edit["old"].replace("kstrtoull", "kstrtoll"), edit["new"])
        PROPERTY_OBSERVATIONS.append({"kind": "complete_hia_derivation",
                                      "parent": identity(original.encode("ascii")),
                                      "candidate": identity(SOURCE.encode("ascii")),
                                      "edits": len(HIA_EDITS), "whole_inverse": True})

    def test_16_signed_range_endpoints_all_radices_and_raw_aliases(self):
        for base in range(2, 17):
            for magnitude in (0, 1, (1 << 63)-1, 1 << 63, (1 << 63)+1, ref.MASK, ref.MASK+1):
                for sign in (b"", b"+", b"-"):
                    signed = -magnitude if sign == b"-" else magnitude
                    expected_status = (ref.ERANGE if magnitude > ref.MASK or
                                       not -(1 << 63) <= signed <= (1 << 63)-1 else 0)
                    for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                        raw = sign + cases.encode(magnitude, base) + b"\0"
                        case = cases.Case(f"signed-bound-{base}-{magnitude}-{sign.hex()}-{high}",
                                          raw, high | base)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["raw_base"], high | base)
                        self.assertEqual(row["return_u64"], expected_status)
                        if expected_status == 0:
                            actual = bytes.fromhex(row["output_root_after"])[32:40]
                            self.assertEqual(actual, signed.to_bytes(8, "little", signed=True))
                            self.assertEqual(int.from_bytes(actual, "little"), signed & ref.MASK)

    def test_17_one_sign_base_one_and_first_nul(self):
        for base in (0, 1, 2, 8, 10, 16):
            for sign in (b"", b"+", b"-", b"++", b"--", b"+-", b"-+"):
                for suffix in (b"", b"\n", b"\n\n"):
                    first = sign + b"000" + suffix
                    raw = first + b"\0ignored-+999!\xff"
                    case = cases.Case(f"sign-grammar-{base}-{sign.hex()}-{suffix.hex()}", raw, base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    expected = 0 if sign in (b"", b"+", b"-") and suffix in (b"", b"\n") else ref.EINVAL
                    self.assertEqual(row["return_u64"], expected)
                    self.assertTrue(all(index <= len(first) for _, index, _ in row["actual_interpreter"]["loads"]))
                    if expected == 0:
                        self.assertEqual(bytes.fromhex(row["output_root_after"])[32:40], bytes(8))

    def test_18_unsigned_overflow_tail_and_signed_range_three_stage_order(self):
        for base in (2, 8, 10, 16):
            for magnitude in ((1 << 63)-1, 1 << 63, (1 << 63)+1, ref.MASK, ref.MASK+1):
                for sign in (b"", b"+", b"-"):
                    for suffix in (b"", b"\n", b"!", b"\n!", b"\n\n"):
                        raw = sign + cases.encode(magnitude, base) + suffix + b"\0"
                        signed = -magnitude if sign == b"-" else magnitude
                        if magnitude > ref.MASK:
                            expected = ref.ERANGE
                        elif suffix not in (b"", b"\n"):
                            expected = ref.EINVAL
                        elif not -(1 << 63) <= signed <= (1 << 63)-1:
                            expected = ref.ERANGE
                        else:
                            expected = 0
                        case = cases.Case(f"error-order-{base}-{magnitude}-{sign.hex()}-{suffix.hex()}", raw, base)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], expected)
                        reached_signed = magnitude <= ref.MASK and suffix in (b"", b"\n")
                        self.assertEqual(row["actual_interpreter"]["block_visits"].get(ref.EXPORT + ":check_sign", 0),
                                         int(reached_signed))

    def test_19_complete_fixed_signed_linux_definition_and_contract(self):
        original = (ROOT / "tests/linux_reference/kstrtoll_locked/lib/kstrtox.c").read_text(encoding="ascii")
        self.assertEqual(original.count(FIXED_KSTRTOLL_DEFINITION), 1)
        self.assertIn("rv = _kstrtoull(s + 1, base, &tmp);", FIXED_KSTRTOLL_DEFINITION)
        self.assertIn("rv = kstrtoull(s, base, &tmp);", FIXED_KSTRTOLL_DEFINITION)
        self.assertIn("if ((long long)-tmp > 0)", FIXED_KSTRTOLL_DEFINITION)
        self.assertIn("if ((long long)tmp < 0)", FIXED_KSTRTOLL_DEFINITION)
        contract = author.abi_contract()
        self.assertEqual(contract["output"]["signed_range"],
                         {"minimum": "-9223372036854775808", "maximum": "9223372036854775807"})
        self.assertEqual(contract["output"]["bytes"], 8)
        self.assertEqual(contract["exports"][0]["parameter_codes"], [6, 1, 7])
        self.assertEqual(contract["exports"][0]["result_code"], 1)
        PROPERTY_OBSERVATIONS.append({"kind": "full_pinned_signed_definition",
                                      "definition": identity(FIXED_KSTRTOLL_DEFINITION.encode("ascii")),
                                      "signed_range": contract["output"]["signed_range"]})


def main():
    global OUTPUT, author, ref, cases, vm, SOURCE, PROGRAM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    if not output.is_absolute() or output.exists():
        raise ValueError("fresh absolute output required")
    output = output.resolve()
    if output == ROOT or ROOT in output.parents:
        raise ValueError("source evidence must be outside the source root")
    output.mkdir(parents=True)
    OUTPUT = output
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    author = importlib.import_module("author_linux_kstrtoll_v1")
    ref = importlib.import_module("linux_kstrtoll_v1_reference")
    cases = importlib.import_module("linux_kstrtoll_v1_cases")
    vm = importlib.import_module("linux_kstrtoll_v1_text")
    paths = author.source_paths()
    before = snapshot(paths)
    SOURCE = (ROOT / author.SOURCE).read_text(encoding="ascii")
    PROGRAM = vm.parse(SOURCE)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    streams = {}
    for name, rows in (
            ("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
            ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
            ("parser-refusals", PARSER_OBSERVATIONS)):
        path = output / (name + ".jsonl")
        with path.open("w", encoding="ascii", newline="\n") as destination:
            for row in rows:
                destination.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(path.read_bytes())}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-kstrtoll-v1-source-controls.v1",
        "status": "PASS" if result.wasSuccessful() and before == after else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "source_read_scope": "Declared snapshots include documentary inputs; actual functional reads require the external audit record.",
        "counts": dict(vm.COUNTERS), "observation_streams": streams,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent integer model only",
        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
        "native_loads": 0, "native_calls": 0, "guest_executions": 0,
    }
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="ascii")
    print(json.dumps({"status": report["status"], "tests": result.testsRun,
                      "source_inputs": len(before), "corpus_rows": len(CORPUS_OBSERVATIONS)},
                     sort_keys=True))
    if report["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
