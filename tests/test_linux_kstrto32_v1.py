#!/usr/bin/env python3
"""Source-only controls for the two bounded kstrto32 HIA exports; no machine execution."""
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
    "label": "complete explicit seven signatures and unchanged per-entry fuel",
    "new": "#!/usr/bin/env python3\n\"\"\"Typed interpreter of bounded two-entry kstrto32 HIA; no native code or oracle.\"\"\"\nimport json\nimport re\n\nMASK = (1 << 64) - 1\nUNSIGNED_EXPORT = \"native_linux_kstrtouint_v1\"\nSIGNED_EXPORT = \"native_linux_kstrtoint_v1\"\nEXPORTS = (UNSIGNED_EXPORT, SIGNED_EXPORT)\nNUL = \"kstrto32_v1_nul\"\nAT = \"kstrto32_v1_at\"\nDIGIT = \"kstrto32_v1_digit\"\nUNSIGNED_RADIX = \"kstrto32_v1_unsigned_radix\"\nSIGNED_RADIX = \"kstrto32_v1_signed_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    UNSIGNED_EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    SIGNED_EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    UNSIGNED_RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    SIGNED_RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {UNSIGNED_EXPORT: 500000, SIGNED_EXPORT: 500000,\n                    NUL: 60000, AT: 16, DIGIT: 20,\n                    UNSIGNED_RADIX: 200, SIGNED_RADIX: 200}\nBLOCK_FUEL = {UNSIGNED_EXPORT: 100000, SIGNED_EXPORT: 100000,\n              NUL: 20000, AT: 3, DIGIT: 5,\n              UNSIGNED_RADIX: 32, SIGNED_RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n\n",
    "old": "#!/usr/bin/env python3\n\"\"\"Typed interpreter of bounded kstrtoll HIA source; no native code or parser oracle.\"\"\"\nimport json\nimport re\n\nMASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtoll_v1\"\nNUL = \"kstrtoll_v1_nul\"\nAT = \"kstrtoll_v1_at\"\nDIGIT = \"kstrtoll_v1_digit\"\nRADIX = \"kstrtoll_v1_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {EXPORT: 500000, NUL: 60000, AT: 16, DIGIT: 20, RADIX: 200}\nBLOCK_FUEL = {EXPORT: 100000, NUL: 20000, AT: 3, DIGIT: 5, RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n\n",
    "position": 0
  },
  {
    "count": 1,
    "label": "exact two public exports",
    "new": "        \"exports(\" + \",\".join(EXPORTS) + \")\"), \"exact public profile\")",
    "old": "        \"exports(\" + EXPORT + \")\"), \"exact public profile\")",
    "position": 2710
  },
  {
    "count": 1,
    "label": "exact seven function order",
    "new": "    require(function is None and tuple(functions) == (*EXPORTS, NUL, AT, DIGIT, UNSIGNED_RADIX, SIGNED_RADIX), \"complete exact functions\")",
    "old": "    require(function is None and tuple(functions) == (EXPORT, NUL, AT, DIGIT, RADIX), \"complete exact functions\")",
    "position": 4323
  },
  {
    "count": 1,
    "label": "complete seven-function call graph",
    "new": "    require(calls == {\n        UNSIGNED_EXPORT: {NUL, UNSIGNED_RADIX, AT, DIGIT},\n        SIGNED_EXPORT: {NUL, SIGNED_RADIX, AT, DIGIT},\n        NUL: set(), AT: set(), DIGIT: set(),\n        UNSIGNED_RADIX: {AT, DIGIT}, SIGNED_RADIX: {AT, DIGIT},\n    }, \"exact seven-function acyclic local call graph\")",
    "old": "    require(calls == {EXPORT: {NUL, RADIX, AT, DIGIT}, NUL: set(), AT: set(),\n                      DIGIT: set(), RADIX: {AT, DIGIT}}, \"exact five-function acyclic local call graph\")",
    "position": 11558
  },
  {
    "count": 1,
    "label": "both public entries require disjoint complete roots",
    "new": "    if entry in EXPORTS:",
    "old": "    if entry == EXPORT:",
    "position": 13030
  },
  {
    "count": 1,
    "label": "record both public parser states",
    "new": "            if trace and name in EXPORTS and label == \"digit_loop\":",
    "old": "            if trace and name == EXPORT and label == \"digit_loop\":",
    "position": 14515
  }
]''')

HIA_EDITS = json.loads(r'''[
  {
    "count": 1,
    "label": "public two exports",
    "new": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)\n",
    "old": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtoll_v1)\n",
    "position": 0
  },
  {
    "count": 1,
    "label": "complete unsigned and signed public functions",
    "new": "fn native_linux_kstrtouint_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":4}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrto32_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrto32_v1_unsigned_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrto32_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrto32_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrto32_v1_at\"}\n  jump check_tail(sn_output,sn_value,sn_char)\nblock check_tail(ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid uint32_range(ct_output,ct_value) invalid()\nblock uint32_range(u32_output:mutbuf,u32_value:u64)\n  u32_limit:u64 = const() {\"value\":4294967295}\n  u32_valid:bool = compare.le(u32_value,u32_limit)\n  branch u32_valid publish(u32_output,u32_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\nfn native_linux_kstrtoint_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":4}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrto32_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrto32_v1_signed_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrto32_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrto32_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_input,cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrto32_v1_at\"}\n  jump check_tail(sn_input,sn_output,sn_value,sn_char)\nblock check_tail(ct_input:readbuf,ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid check_sign(ct_input,ct_output,ct_value) invalid()\nblock check_sign(sg_input:readbuf,sg_output:mutbuf,sg_value:u64)\n  sg_address:usize = const() {\"value\":0}\n  sg_octet:u8 = buffer.load(sg_input,sg_address)\n  sg_character:u64 = int.cast(sg_octet) {\"mode\":\"wrap\"}\n  sg_minus:u64 = const() {\"value\":45}\n  sg_negative:bool = compare.eq(sg_character,sg_minus)\n  branch sg_negative negative_check(sg_output,sg_value) positive_check(sg_output,sg_value)\nblock negative_check(ng_output:mutbuf,ng_value:u64)\n  ng_limit:u64 = const() {\"value\":9223372036854775808}\n  ng_valid:bool = compare.le(ng_value,ng_limit)\n  branch ng_valid negative_int32(ng_output,ng_value) range_error()\nblock negative_int32(i32n_output:mutbuf,i32n_value:u64)\n  i32n_limit:u64 = const() {\"value\":2147483648}\n  i32n_valid:bool = compare.le(i32n_value,i32n_limit)\n  branch i32n_valid negative_result(i32n_output,i32n_value) range_error()\nblock negative_result(nr_output:mutbuf,nr_value:u64)\n  nr_zero:u64 = const() {\"value\":0}\n  nr_result:u64 = int.sub.wrap(nr_zero,nr_value)\n  jump publish(nr_output,nr_result)\nblock positive_check(ps_output:mutbuf,ps_value:u64)\n  ps_limit:u64 = const() {\"value\":9223372036854775807}\n  ps_valid:bool = compare.le(ps_value,ps_limit)\n  branch ps_valid positive_int32(ps_output,ps_value) range_error()\nblock positive_int32(i32p_output:mutbuf,i32p_value:u64)\n  i32p_limit:u64 = const() {\"value\":2147483647}\n  i32p_valid:bool = compare.le(i32p_value,i32p_limit)\n  branch i32p_valid publish(i32p_output,i32p_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "old": "fn native_linux_kstrtoll_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":8}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrtoll_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrtoll_v1_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrtoll_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrtoll_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_input,cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrtoll_v1_at\"}\n  jump check_tail(sn_input,sn_output,sn_value,sn_char)\nblock check_tail(ct_input:readbuf,ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid check_sign(ct_input,ct_output,ct_value) invalid()\nblock check_sign(sg_input:readbuf,sg_output:mutbuf,sg_value:u64)\n  sg_address:usize = const() {\"value\":0}\n  sg_octet:u8 = buffer.load(sg_input,sg_address)\n  sg_character:u64 = int.cast(sg_octet) {\"mode\":\"wrap\"}\n  sg_minus:u64 = const() {\"value\":45}\n  sg_negative:bool = compare.eq(sg_character,sg_minus)\n  branch sg_negative negative_check(sg_output,sg_value) positive_check(sg_output,sg_value)\nblock negative_check(ng_output:mutbuf,ng_value:u64)\n  ng_limit:u64 = const() {\"value\":9223372036854775808}\n  ng_valid:bool = compare.le(ng_value,ng_limit)\n  branch ng_valid negative_result(ng_output,ng_value) range_error()\nblock negative_result(nr_output:mutbuf,nr_value:u64)\n  nr_zero:u64 = const() {\"value\":0}\n  nr_result:u64 = int.sub.wrap(nr_zero,nr_value)\n  jump publish(nr_output,nr_result)\nblock positive_check(ps_output:mutbuf,ps_value:u64)\n  ps_limit:u64 = const() {\"value\":9223372036854775807}\n  ps_valid:bool = compare.le(ps_value,ps_limit)\n  branch ps_valid publish(ps_output,ps_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_address_4:usize = const() {\"value\":4}\n  pu_shift_4:u64 = const() {\"value\":32}\n  pu_shifted_4:u64 = int.shr.checked(pu_value,pu_shift_4)\n  pu_octet_4:u8 = int.cast(pu_shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_4,pu_octet_4)\n  pu_address_5:usize = const() {\"value\":5}\n  pu_shift_5:u64 = const() {\"value\":40}\n  pu_shifted_5:u64 = int.shr.checked(pu_value,pu_shift_5)\n  pu_octet_5:u8 = int.cast(pu_shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_5,pu_octet_5)\n  pu_address_6:usize = const() {\"value\":6}\n  pu_shift_6:u64 = const() {\"value\":48}\n  pu_shifted_6:u64 = int.shr.checked(pu_value,pu_shift_6)\n  pu_octet_6:u8 = int.cast(pu_shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_6,pu_octet_6)\n  pu_address_7:usize = const() {\"value\":7}\n  pu_shift_7:u64 = const() {\"value\":56}\n  pu_shifted_7:u64 = int.shr.checked(pu_value,pu_shift_7)\n  pu_octet_7:u8 = int.cast(pu_shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "position": 116
  },
  {
    "count": 1,
    "label": "unchanged common helper rename kstrto32_v1_nul",
    "new": "fn kstrto32_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "old": "fn kstrtoll_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "position": 16757
  },
  {
    "count": 1,
    "label": "unchanged common helper rename kstrto32_v1_at",
    "new": "fn kstrto32_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "old": "fn kstrtoll_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "position": 17828
  },
  {
    "count": 1,
    "label": "unchanged common helper rename kstrto32_v1_digit",
    "new": "fn kstrto32_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "old": "fn kstrtoll_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "position": 18355
  },
  {
    "count": 1,
    "label": "complete unsigned and signed radix functions",
    "new": "fn kstrto32_v1_unsigned_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrto32_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_plus(input,end_index,base) choose(input,end_index,base,zero_index)\nblock after_plus(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrto32_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrto32_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrto32_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrto32_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrto32_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrto32_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\nfn kstrto32_v1_signed_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrto32_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_sign(input,end_index,base) check_minus(input,end_index,base,zero_index,first_character)\nblock check_minus(cm_input:readbuf,cm_end:u64,cm_base:u64,cm_zero:u64,cm_character:u64)\n  cm_minus:u64 = const() {\"value\":45}\n  cm_negative:bool = compare.eq(cm_character,cm_minus)\n  branch cm_negative after_sign(cm_input,cm_end,cm_base) choose(cm_input,cm_end,cm_base,cm_zero)\nblock after_sign(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrto32_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrto32_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrto32_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrto32_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrto32_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrto32_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "old": "fn kstrtoll_v1_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrtoll_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_sign(input,end_index,base) check_minus(input,end_index,base,zero_index,first_character)\nblock check_minus(cm_input:readbuf,cm_end:u64,cm_base:u64,cm_zero:u64,cm_character:u64)\n  cm_minus:u64 = const() {\"value\":45}\n  cm_negative:bool = compare.eq(cm_character,cm_minus)\n  branch cm_negative after_sign(cm_input,cm_end,cm_base) choose(cm_input,cm_end,cm_base,cm_zero)\nblock after_sign(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrtoll_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrtoll_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrtoll_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrtoll_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrtoll_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrtoll_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "position": 19359
  }
]''')

UNSIGNED_HIA_EDITS = json.loads(r'''[
  {
    "count": 1,
    "label": "unsigned public declaration",
    "new": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtouint_v1)\n",
    "old": "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtoull_v1)\n",
    "position": 0
  },
  {
    "count": 1,
    "label": "complete unsigned public function",
    "new": "fn native_linux_kstrtouint_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":4}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrto32_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrto32_v1_unsigned_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrto32_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrto32_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrto32_v1_at\"}\n  jump check_tail(sn_output,sn_value,sn_char)\nblock check_tail(ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid uint32_range(ct_output,ct_value) invalid()\nblock uint32_range(u32_output:mutbuf,u32_value:u64)\n  u32_limit:u64 = const() {\"value\":4294967295}\n  u32_valid:bool = compare.le(u32_value,u32_limit)\n  branch u32_valid publish(u32_output,u32_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "old": "fn native_linux_kstrtoull_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":8}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrtoull_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrtoull_v1_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrtoull_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrtoull_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrtoull_v1_at\"}\n  jump check_tail(sn_output,sn_value,sn_char)\nblock check_tail(ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid publish(ct_output,ct_value) invalid()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_address_4:usize = const() {\"value\":4}\n  pu_shift_4:u64 = const() {\"value\":32}\n  pu_shifted_4:u64 = int.shr.checked(pu_value,pu_shift_4)\n  pu_octet_4:u8 = int.cast(pu_shifted_4) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_4,pu_octet_4)\n  pu_address_5:usize = const() {\"value\":5}\n  pu_shift_5:u64 = const() {\"value\":40}\n  pu_shifted_5:u64 = int.shr.checked(pu_value,pu_shift_5)\n  pu_octet_5:u8 = int.cast(pu_shifted_5) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_5,pu_octet_5)\n  pu_address_6:usize = const() {\"value\":6}\n  pu_shift_6:u64 = const() {\"value\":48}\n  pu_shifted_6:u64 = int.shr.checked(pu_value,pu_shift_6)\n  pu_octet_6:u8 = int.cast(pu_shifted_6) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_6,pu_octet_6)\n  pu_address_7:usize = const() {\"value\":7}\n  pu_shift_7:u64 = const() {\"value\":56}\n  pu_shifted_7:u64 = int.shr.checked(pu_value,pu_shift_7)\n  pu_octet_7:u8 = int.cast(pu_shifted_7) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\n",
    "position": 90
  },
  {
    "count": 1,
    "label": "shared helper rename nul",
    "new": "fn kstrto32_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "old": "fn kstrtoull_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\n",
    "position": 7763
  },
  {
    "count": 1,
    "label": "shared helper rename at",
    "new": "fn kstrto32_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "old": "fn kstrtoull_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\n",
    "position": 8834
  },
  {
    "count": 1,
    "label": "shared helper rename digit",
    "new": "fn kstrto32_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "old": "fn kstrtoull_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\n",
    "position": 9361
  },
  {
    "count": 1,
    "label": "unsigned radix complete rename",
    "new": "fn kstrto32_v1_unsigned_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrto32_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_plus(input,end_index,base) choose(input,end_index,base,zero_index)\nblock after_plus(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrto32_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrto32_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrto32_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrto32_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrto32_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrto32_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "old": "fn kstrtoull_v1_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrtoull_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_plus(input,end_index,base) choose(input,end_index,base,zero_index)\nblock after_plus(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrtoull_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrtoull_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrtoull_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrtoull_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrtoull_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrtoull_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n",
    "position": 10365
  }
]''')

FIXED_DEFINITIONS = json.loads(r'''{
  "kstrtoint": "noinline\nint kstrtoint(const char *s, unsigned int base, int *res)\n{\n\tlong long tmp;\n\tint rv;\n\n\trv = kstrtoll(s, base, &tmp);\n\tif (rv < 0)\n\t\treturn rv;\n\tif (tmp != (int)tmp)\n\t\treturn -ERANGE;\n\t*res = tmp;\n\treturn 0;\n}\nEXPORT_SYMBOL(kstrtoint);\n",
  "kstrtoll": "noinline\nint kstrtoll(const char *s, unsigned int base, long long *res)\n{\n\tunsigned long long tmp;\n\tint rv;\n\n\tif (s[0] == '-') {\n\t\trv = _kstrtoull(s + 1, base, &tmp);\n\t\tif (rv < 0)\n\t\t\treturn rv;\n\t\tif ((long long)-tmp > 0)\n\t\t\treturn -ERANGE;\n\t\t*res = -tmp;\n\t} else {\n\t\trv = kstrtoull(s, base, &tmp);\n\t\tif (rv < 0)\n\t\t\treturn rv;\n\t\tif ((long long)tmp < 0)\n\t\t\treturn -ERANGE;\n\t\t*res = tmp;\n\t}\n\treturn 0;\n}\nEXPORT_SYMBOL(kstrtoll);\n",
  "kstrtos32": "static inline int __must_check kstrtos32(const char *s, unsigned int base, s32 *res)\n{\n\treturn kstrtoint(s, base, res);\n}\n",
  "kstrtou32": "static inline int __must_check kstrtou32(const char *s, unsigned int base, u32 *res)\n{\n\treturn kstrtouint(s, base, res);\n}\n",
  "kstrtouint": "noinline\nint kstrtouint(const char *s, unsigned int base, unsigned int *res)\n{\n\tunsigned long long tmp;\n\tint rv;\n\n\trv = kstrtoull(s, base, &tmp);\n\tif (rv < 0)\n\t\treturn rv;\n\tif (tmp != (unsigned int)tmp)\n\t\treturn -ERANGE;\n\t*res = tmp;\n\treturn 0;\n}\nEXPORT_SYMBOL(kstrtouint);\n",
  "kstrtoull": "noinline\nint kstrtoull(const char *s, unsigned int base, unsigned long long *res)\n{\n\tif (s[0] == '+')\n\t\ts++;\n\treturn _kstrtoull(s, base, res);\n}\nEXPORT_SYMBOL(kstrtoull);\n"
}''')

MUTATIONS = json.loads(r'''[
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-output-shape",
    "new": "compare.ge(output_size,output_exact)",
    "old": "compare.eq(output_size,output_exact)",
    "output_hex": "a5a5a5a5a5",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-capture-limit",
    "new": "ce_maximum:usize = const() {\"value\":4097}",
    "old": "ce_maximum:usize = const() {\"value\":4096}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "343200",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-raw-base-normalization",
    "new": "cb_mask:u64 = const() {\"value\":18446744073709551615}",
    "old": "cb_mask:u64 = const() {\"value\":4294967295}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "4294967306"
  },
  {
    "captured_hex": "6600",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-sixteen-admitted",
    "new": "cb_maximum:u64 = const() {\"value\":15}",
    "old": "cb_maximum:u64 = const() {\"value\":16}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-base-one-digit-bound",
    "new": "compare.le(dl_digit,dl_radix)",
    "old": "compare.lt(dl_digit,dl_radix)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "1"
  },
  {
    "captured_hex": "313030303030303030303030303030303000",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-checked-multiply",
    "new": "compare.gt(mu_mask,mu_mask)",
    "old": "compare.gt(mu_combined_high,mu_mask)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "313834343637343430373337303935353136313600",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-checked-add",
    "new": "compare.lt(ad_product,ad_product)",
    "old": "compare.lt(ad_sum,ad_product)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "31383434363734343037333730393535313631362100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-sticky-overflow-before-tail",
    "new": "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_first)",
    "old": "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3138343436373434303733373039353531363136303000",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Private trace differs after overflow: sticky states must retain U64_MAX. This is not claimed as a changed public errno.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-private-saturation",
    "new": "sa_maximum:u64 = const() {\"value\":0}",
    "old": "sa_maximum:u64 = const() {\"value\":18446744073709551615}",
    "output_hex": "a6d35c91",
    "private_trace": true,
    "raw_base": "10"
  },
  {
    "captured_hex": "3432393439363732393600",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-range-errno",
    "new": "range_errno:u64 = const() {\"value\":18446744073709551594}",
    "old": "range_errno:u64 = const() {\"value\":18446744073709551582}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "31383434363734343037333730393535313631362100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-overflow-before-tail",
    "new": "compare.ne(fi_zero,fi_zero)",
    "old": "compare.ne(fi_overflow,fi_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "310a00",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-single-newline",
    "new": "cn_newline:u64 = const() {\"value\":13}",
    "old": "cn_newline:u64 = const() {\"value\":10}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "312100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-reject-trailing-junk",
    "new": "compare.ge(ct_char,ct_zero)",
    "old": "compare.eq(ct_char,ct_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-last-output-byte",
    "new": "",
    "old": "  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "303130323033303400",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-last-output-shift",
    "new": "pu_shift_3:u64 = const() {\"value\":16}",
    "old": "pu_shift_3:u64 = const() {\"value\":24}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "00",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-at-least-one-digit",
    "new": "compare.eq(cd_index,cd_first)",
    "old": "compare.ne(cd_index,cd_first)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "343239343936373239362100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-narrow-range-before-tail",
    "new": "  fi_narrow_limit:u64 = const() {\"value\":4294967295}\n  fi_range:bool = compare.gt(fi_value,fi_narrow_limit)",
    "old": "  fi_range:bool = compare.ne(fi_overflow,fi_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-output-shape",
    "new": "compare.ge(output_size,output_exact)",
    "old": "compare.eq(output_size,output_exact)",
    "output_hex": "a5a5a5a5a5",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-capture-limit",
    "new": "ce_maximum:usize = const() {\"value\":4097}",
    "old": "ce_maximum:usize = const() {\"value\":4096}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "343200",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-raw-base-normalization",
    "new": "cb_mask:u64 = const() {\"value\":18446744073709551615}",
    "old": "cb_mask:u64 = const() {\"value\":4294967295}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "4294967306"
  },
  {
    "captured_hex": "6600",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-sixteen-admitted",
    "new": "cb_maximum:u64 = const() {\"value\":15}",
    "old": "cb_maximum:u64 = const() {\"value\":16}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-base-one-digit-bound",
    "new": "compare.le(dl_digit,dl_radix)",
    "old": "compare.lt(dl_digit,dl_radix)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "1"
  },
  {
    "captured_hex": "313030303030303030303030303030303000",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-checked-multiply",
    "new": "compare.gt(mu_mask,mu_mask)",
    "old": "compare.gt(mu_combined_high,mu_mask)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "313834343637343430373337303935353136313600",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-checked-add",
    "new": "compare.lt(ad_product,ad_product)",
    "old": "compare.lt(ad_sum,ad_product)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "31383434363734343037333730393535313631362100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-sticky-overflow-before-tail",
    "new": "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_first)",
    "old": "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3138343436373434303733373039353531363136303000",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Private trace differs after overflow: sticky states must retain U64_MAX. This is not claimed as a changed public errno.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-private-saturation",
    "new": "sa_maximum:u64 = const() {\"value\":0}",
    "old": "sa_maximum:u64 = const() {\"value\":18446744073709551615}",
    "output_hex": "a6d35c91",
    "private_trace": true,
    "raw_base": "10"
  },
  {
    "captured_hex": "3432393439363732393600",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-range-errno",
    "new": "range_errno:u64 = const() {\"value\":18446744073709551594}",
    "old": "range_errno:u64 = const() {\"value\":18446744073709551582}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "31383434363734343037333730393535313631362100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-overflow-before-tail",
    "new": "compare.ne(fi_zero,fi_zero)",
    "old": "compare.ne(fi_overflow,fi_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "310a00",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-single-newline",
    "new": "cn_newline:u64 = const() {\"value\":13}",
    "old": "cn_newline:u64 = const() {\"value\":10}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "312100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-reject-trailing-junk",
    "new": "compare.ge(ct_char,ct_zero)",
    "old": "compare.eq(ct_char,ct_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-last-output-byte",
    "new": "",
    "old": "  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "303130323033303400",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-last-output-shift",
    "new": "pu_shift_3:u64 = const() {\"value\":16}",
    "old": "pu_shift_3:u64 = const() {\"value\":24}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "00",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-at-least-one-digit",
    "new": "compare.eq(cd_index,cd_first)",
    "old": "compare.ne(cd_index,cd_first)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "343239343936373239362100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-narrow-range-before-tail",
    "new": "  fi_narrow_limit:u64 = const() {\"value\":4294967295}\n  fi_range:bool = compare.gt(fi_value,fi_narrow_limit)",
    "old": "  fi_range:bool = compare.ne(fi_overflow,fi_zero)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3432393439363732393500",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-max-inclusive",
    "new": "compare.lt(u32_value,u32_limit)",
    "old": "compare.le(u32_value,u32_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3432393439363732393600",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-range-not-truncation",
    "new": "u32_limit:u64 = const() {\"value\":4294967296}",
    "old": "u32_limit:u64 = const() {\"value\":4294967295}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtouint_v1",
    "name": "u-narrow-direction",
    "new": "compare.ge(u32_value,u32_limit)",
    "old": "compare.le(u32_value,u32_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3231343734383336343700",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-positive-max-inclusive",
    "new": "compare.lt(i32p_value,i32p_limit)",
    "old": "compare.le(i32p_value,i32p_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3231343734383336343800",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-positive-narrow-limit",
    "new": "i32p_limit:u64 = const() {\"value\":2147483648}",
    "old": "i32p_limit:u64 = const() {\"value\":2147483647}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3231343734383336343800",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-negative-min-inclusive",
    "new": "compare.lt(i32n_value,i32n_limit)",
    "old": "compare.le(i32n_value,i32n_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3231343734383336343900",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-negative-narrow-limit",
    "new": "i32n_limit:u64 = const() {\"value\":2147483649}",
    "old": "i32n_limit:u64 = const() {\"value\":2147483648}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-retained-positive64-check",
    "new": "ps_limit:u64 = const() {\"value\":0}",
    "old": "ps_limit:u64 = const() {\"value\":9223372036854775807}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-retained-negative64-check",
    "new": "ng_limit:u64 = const() {\"value\":0}",
    "old": "ng_limit:u64 = const() {\"value\":9223372036854775808}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-negative-classification",
    "new": "sg_minus:u64 = const() {\"value\":43}",
    "old": "sg_minus:u64 = const() {\"value\":45}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-negation",
    "new": "int.add.wrap(nr_zero,nr_value)",
    "old": "int.sub.wrap(nr_zero,nr_value)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3000",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "native_linux_kstrtoint_v1",
    "name": "s-negative-zero",
    "new": "  ng_zero:u64 = const() {\"value\":0}\n  ng_valid:bool = compare.ne(ng_value,ng_zero)",
    "old": "  ng_valid:bool = compare.le(ng_value,ng_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2b3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_unsigned_radix",
    "name": "u-plus-sign",
    "new": "plus_character:u64 = const() {\"value\":45}",
    "old": "plus_character:u64 = const() {\"value\":43}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3078313000",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_unsigned_radix",
    "name": "u-hex-autodetect",
    "new": "compare.gt(axd_digit,axd_limit)",
    "old": "compare.lt(axd_digit,axd_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "0"
  },
  {
    "captured_hex": "30313000",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_unsigned_radix",
    "name": "u-octal-autodetect",
    "new": "oc_base:u64 = const() {\"value\":10}",
    "old": "oc_base:u64 = const() {\"value\":8}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "0"
  },
  {
    "captured_hex": "30783100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_unsigned_radix",
    "name": "u-hex-prefix-extent",
    "new": "sp_two:u64 = const() {\"value\":1}",
    "old": "sp_two:u64 = const() {\"value\":2}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "2b2d3100",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_unsigned_radix",
    "name": "u-second-sign-not-skipped",
    "new": "ap_first:u64 = const() {\"value\":2}",
    "old": "ap_first:u64 = const() {\"value\":1}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2b3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-plus-sign",
    "new": "plus_character:u64 = const() {\"value\":45}",
    "old": "plus_character:u64 = const() {\"value\":43}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3078313000",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-hex-autodetect",
    "new": "compare.gt(axd_digit,axd_limit)",
    "old": "compare.lt(axd_digit,axd_limit)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "0"
  },
  {
    "captured_hex": "30313000",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-octal-autodetect",
    "new": "oc_base:u64 = const() {\"value\":10}",
    "old": "oc_base:u64 = const() {\"value\":8}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "0"
  },
  {
    "captured_hex": "30783100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-hex-prefix-extent",
    "new": "sp_two:u64 = const() {\"value\":1}",
    "old": "sp_two:u64 = const() {\"value\":2}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "2d2b3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-second-sign-not-skipped",
    "new": "ap_first:u64 = const() {\"value\":2}",
    "old": "ap_first:u64 = const() {\"value\":1}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "2d3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_signed_radix",
    "name": "s-minus-grammar",
    "new": "cm_minus:u64 = const() {\"value\":43}",
    "old": "cm_minus:u64 = const() {\"value\":45}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "3900",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_digit",
    "name": "shared-decimal-nine",
    "new": "decimal_maximum:u64 = const() {\"value\":8}",
    "old": "decimal_maximum:u64 = const() {\"value\":9}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "6600",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_digit",
    "name": "shared-hex-f",
    "new": "he_maximum:u64 = const() {\"value\":4}",
    "old": "he_maximum:u64 = const() {\"value\":5}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "4600",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_digit",
    "name": "shared-ascii-case",
    "new": "he_lower_mask:u64 = const() {\"value\":0}",
    "old": "he_lower_mask:u64 = const() {\"value\":32}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "16"
  },
  {
    "captured_hex": "3100",
    "entry": "native_linux_kstrtoint_v1",
    "expected_difference": "Public status or complete result differs on this witness.",
    "function": "kstrto32_v1_nul",
    "name": "shared-first-nul",
    "new": "in_zero:u64 = const() {\"value\":255}",
    "old": "in_zero:u64 = const() {\"value\":0}",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  },
  {
    "captured_hex": "31",
    "entry": "native_linux_kstrtouint_v1",
    "expected_difference": "Missing NUL reaches a checked out-of-bounds VM load in this mutant; original returns EINVAL without loading outside capture.",
    "function": "kstrto32_v1_nul",
    "name": "shared-scan-bound",
    "new": "compare.le(sc_index,sc_length)",
    "old": "compare.lt(sc_index,sc_length)",
    "output_hex": "a6d35c91",
    "private_trace": false,
    "raw_base": "10"
  }
]''')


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
    result = vm.run(PROGRAM if program is None else program, case.entry,
                    input_view, case.raw_base, output_view, trace=trace)
    expected_status, expected_args = ref.expected(case)
    expected_output = output_prefix + expected_args[2] + output_suffix
    return {
        "case": case.name, "entry": case.entry, "raw_base": case.raw_base,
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
    test.assertEqual(len(row["actual_interpreter"]["stores"]), 4 if row["return_u64"] == 0 else 0, case.name)
    return row


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unique explicit full-text mutation")
    return text.replace(old, new, 1)


def whole_inverse(test, original, expected, edits):
    current = original
    for edit in edits:
        test.assertEqual(current.count(edit["old"]), edit["count"])
        test.assertEqual(current.find(edit["old"]), edit["position"])
        current = replace_once(current, edit["old"], edit["new"])
    test.assertEqual(current, expected)
    for edit in reversed(edits):
        position = edit["position"]
        test.assertEqual(current[position:position + len(edit["new"])], edit["new"])
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    test.assertEqual(current, original)


def function_text(source, name):
    matches = [match.group(0) for match in re.finditer(r"^fn [\s\S]*?^end\n", source, re.M)
               if match.group(0).startswith("fn " + name + "(")]
    if len(matches) != 1:
        raise ValueError("one complete named HIA function")
    return matches[0]


def mutate_function(source, name, old, new):
    body = function_text(source, name)
    altered = replace_once(body, old, new)
    return replace_once(source, body, altered)

class Controls(unittest.TestCase):
    def test_01_full_source_pins_two_abi_and_function_wide_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 7, "blocks": 90, "instructions": 378})
        self.assertEqual(report["pinned_data_files"], 23)
        abi = author.abi_contract()
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), ref.EXPORTS)
        self.assertEqual(tuple(vm.EXPORTS), ref.EXPORTS)
        self.assertEqual(abi["export_count"], 2)
        for export in abi["exports"]:
            self.assertEqual(export["parameter_codes"], [6, 1, 7])
            self.assertEqual((export["result_code"], export["effect_mask"],
                              export["scalar_register_words"], export["metadata_contract"]), (1, 14, 5, 1))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["output"]["bytes"], 4)
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(len(lock["files"]), 19)
        for row in lock["files"]:
            data = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(identity(data), {key: row[key] for key in ("bytes", "sha256", "git_blob")})
        original = (ROOT / "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt").read_text(encoding="ascii")
        whole_inverse(self, original, (ROOT / "tests/linux_kstrto32_v1_text.py").read_text(encoding="ascii"), VM_EDITS)

    def test_02_complete_raw_corpus_and_whole_roots(self):
        selected = cases.selected_cases()
        self.assertEqual(len(selected), 18670)
        self.assertEqual(len(selected), len({case.name for case in selected}))
        self.assertEqual({case.entry for case in selected}, set(ref.EXPORTS))
        for case in selected:
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), len(selected))

    def test_03_literal_facts_all_eight_offsets(self):
        self.assertEqual(len(cases.LITERALS), 110)
        for name, entry, captured, base, status, value in cases.LITERALS:
            case = cases.Case("golden-" + name, entry, captured, base)
            expected = cases.POISON if value is None else (value & ref.U32).to_bytes(4, "little")
            self.assertEqual(ref.oracle(entry, captured, base, cases.POISON), (status, expected))
            for offset in range(8):
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32 + offset:36 + offset], expected)

    def test_04_overflow_precedes_tail_and_private_state_saturates(self):
        for entry in ref.EXPORTS:
            for base, raw in ((10, b"18446744073709551616"),
                              (16, b"10000000000000000"),
                              (2, b"1" + b"0" * 64)):
                for suffix in (b"", b"!", b"\n!", b"00000"):
                    case = cases.Case(f"overflow-{entry}-{base}-{suffix.hex()}",
                                      entry, raw + suffix + b"\0", base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                    self.assertEqual(row["return_u64"], ref.ERANGE)
                    states = row["actual_interpreter"]["digit_states"]
                    saturated = [index for index, state in enumerate(states) if state["dl_overflow"]]
                    self.assertTrue(saturated)
                    for state in states[saturated[0]:]:
                        self.assertEqual((state["dl_value"], state["dl_overflow"]), (ref.MASK, 1))
            for tail in (b"!", b"\n!", b"\n\n"):
                row = require_case(self, cases.Case("max-tail-" + entry + tail.hex(), entry,
                                   b"18446744073709551615" + tail + b"\0", 10), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_05_radix_one_prefixes_and_single_newline(self):
        for entry in ref.EXPORTS:
            signs = (b"", b"+", b"-") if entry == ref.SIGNED_EXPORT else (b"", b"+")
            for prefix in signs:
                for length in (1, 2, 15, 128):
                    for suffix in (b"", b"\n"):
                        case = cases.Case(f"one-{entry}-{prefix.hex()}-{length}-{suffix.hex()}",
                                          entry, prefix + b"0" * length + suffix + b"\0", 1)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], 0)
            for base in (0, 1, 2, 8, 10, 16):
                for index, raw in enumerate((b"0x", b"0xg", b"0Xf", b"0x0", b"+0Xff",
                                             b"08", b"077", b"1\n\n", b"1\r\n", b"-0")):
                    require_case(self, cases.Case(f"prefix-{entry}-{base}-{index}",
                                 entry, raw + b"\0", base), PROPERTY_OBSERVATIONS)

    def test_06_high32_base_aliases_preserve_full_raw_word(self):
        for entry in ref.EXPORTS:
            for base in range(17):
                for raw in (b"0\0", b"+0Xff\0", b"-1\0", b"000\n\0", b"18446744073709551616!\0"):
                    baseline = ref.oracle(entry, raw, base, cases.POISON)
                    for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                        case = cases.Case(f"base-alias-{entry}-{base}-{raw.hex()}-{high}",
                                          entry, raw, high | base)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["raw_base"], high | base)
                        self.assertEqual(row["return_u64"], baseline[0])
            for base in (17, 255, (1 << 32) - 1):
                row = require_case(self, cases.Case("base-refusal-" + entry + str(base),
                                   entry, b"0\0", base), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_07_shape_before_loads_and_no_failure_store(self):
        for entry in ref.EXPORTS:
            for size in (0, 1, 3, 5, 8, 16):
                case = cases.Case("shape-" + entry + str(size), entry,
                                  b"18446744073709551616!\0", 10, bytes([0xA6]) * size)
                row = require_case(self, case, PROPERTY_OBSERVATIONS)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["actual_interpreter"]["stores"], [])
                self.assertEqual(row["return_u64"], ref.EINVAL)
            for raw in (b"", b"0" * 4097):
                row = require_case(self, cases.Case("capture-shape-" + entry + str(len(raw)),
                                   entry, raw, 10), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_08_first_nul_ignores_and_never_loads_suffix(self):
        for entry in ref.EXPORTS:
            for first in (b"0", b"42", b"-42", b"+0xF", b""):
                for tail in (b"\xff" * 31, b"1234\n\0", b"!" * (4095 - len(first))):
                    raw = first + b"\0" + tail
                    for base in (0, 10, 16):
                        case = cases.Case(f"nul-tail-{entry}-{first.hex()}-{len(tail)}-{base}", entry, raw, base)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertTrue(all(index <= len(first) for _, index, _ in
                                            row["actual_interpreter"]["loads"]))
            row = require_case(self, cases.Case("missing-nul-long-" + entry,
                               entry, b"0" * 4096, 10), PROPERTY_OBSERVATIONS)
            self.assertEqual(row["return_u64"], ref.EINVAL)
            self.assertEqual([index for _, index, _ in row["actual_interpreter"]["loads"]], list(range(4096)))

    def test_09_complete_short_alphabet_cross_product(self):
        alphabet = (0, 43, 45, 48, 56, 70, 120, 10, 255)
        for entry in ref.EXPORTS:
            for length in range(4):
                for values in itertools.product(alphabet, repeat=length):
                    raw = bytes(values) + b"\0"
                    for base in (0, 1, 16):
                        case = cases.Case(f"short-{entry}-{length}-{raw.hex()}-{base}", entry, raw, base)
                        require_case(self, case, PROPERTY_OBSERVATIONS)

    def test_10_capture_limits_and_explicit_fuel_refusal(self):
        for entry in ref.EXPORTS:
            for base, raw in ((1, b"0" * 4095 + b"\0"),
                              (10, b"0" * 4094 + b"1\0"),
                              (16, b"f" * 4095 + b"\0")):
                row = require_case(self, cases.Case("maximum-" + entry + str(base),
                                   entry, raw, base), PROPERTY_OBSERVATIONS, trace=True)
                self.assertLess(row["actual_interpreter"]["instructions"], vm.INSTRUCTION_FUEL[entry])
                self.assertLess(row["actual_interpreter"]["blocks"], vm.BLOCK_FUEL[entry])
                self.assertLessEqual(row["actual_interpreter"]["active_frames_max"], 3)
            output = bytearray(cases.POISON)
            with self.assertRaisesRegex(ValueError, "instruction fuel"):
                vm.run(PROGRAM, entry, b"123\0", 10, output, fuel=1)
            self.assertEqual(output, cases.POISON)
            PROPERTY_OBSERVATIONS.append({"kind": "explicit_fuel_refusal", "entry": entry, "fuel": 1,
                                          "input": b"123\0".hex(), "output_after": output.hex()})

    def test_11_explicit_semantic_mutants_are_observed(self):
        self.assertEqual(len(MUTATIONS), 62)
        self.assertEqual(len(MUTATIONS), len({row["name"] for row in MUTATIONS}))
        for definition in MUTATIONS:
            altered = mutate_function(SOURCE, definition["function"], definition["old"], definition["new"])
            parsed = vm.parse(altered)
            case = cases.Case("mutant-" + definition["name"], definition["entry"],
                              bytes.fromhex(definition["captured_hex"]), int(definition["raw_base"]),
                              bytes.fromhex(definition["output_hex"]))
            row = {"kind": definition["name"], "function": definition["function"],
                   "source_identity": identity(altered.encode("ascii")),
                   "captured": case.captured.hex(), "raw_base": case.raw_base,
                   "entry": case.entry, "private_trace_only": definition["private_trace"],
                   "expected_difference": definition["expected_difference"]}
            difference = False
            try:
                observation = record_case(case, program=parsed, trace=definition["private_trace"])
                row["observation"] = observation
                difference = (observation["return_u64"] != observation["expected_return_u64"] or
                              observation["output_root_after"] != observation["expected_output_root_after"] or
                              observation["input_root_before"] != observation["input_root_after"])
                if definition["private_trace"]:
                    difference = difference or any(
                        state["dl_overflow"] and state["dl_value"] != ref.MASK
                        for state in observation["actual_interpreter"]["digit_states"])
            except ValueError as exc:
                self.assertEqual(definition["name"], "shared-scan-bound")
                self.assertIn("checked byte load", str(exc))
                row["observed_interpreter_refusal"] = str(exc)
                difference = True
            MUTANT_OBSERVATIONS.append(row)
            self.assertTrue(difference, definition["name"])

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
        unsigned = ref.UNSIGNED_EXPORT
        signed = ref.SIGNED_EXPORT
        definitions = (
            ("blank-line", None, "exports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)\n", "exports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)\n\n"),
            ("reversed-exports", None, "exports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)", "exports(native_linux_kstrtoint_v1,native_linux_kstrtouint_v1)"),
            ("missing-export", None, "exports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)", "exports(native_linux_kstrtouint_v1)"),
            ("duplicate-ssa-u", unsigned, "pr_token:u64 = call", "raw_base:u64 = call"),
            ("duplicate-ssa-s", signed, "pr_token:u64 = call", "raw_base:u64 = call"),
            ("duplicate-block-param", unsigned, "dl_first:u64,dl_index:u64,dl_value:u64", "dl_first:u64,dl_value:u64,dl_value:u64"),
            ("out-of-range-literal", signed, 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-json-key", unsigned, 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("unbound-ssa", unsigned, "compare.eq(output_size,output_exact)", "compare.eq(output_size,unknown)"),
            ("missing-effect", signed, "effects(read,write,trap) entry(start)", "effects(read,write) entry(start)"),
            ("unknown-call", unsigned, '{"function":"kstrto32_v1_nul"}', '{"function":"unknown"}'),
            ("unknown-edge", signed, "branch output_valid check_capture", "branch output_valid missing_block"),
            ("bad-cast", unsigned, 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"wrap"}', 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"checked"}'),
            ("readonly-store", vm.NUL, "  branch in_nul found(in_index) advance(in_input,in_length,in_index)", "  _ = buffer.store(in_input,in_index,in_octet)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)"),
            ("wrong-radix-call-graph", unsigned, '{"function":"kstrto32_v1_unsigned_radix"}', '{"function":"kstrto32_v1_signed_radix"}'),
            ("entry-edge", unsigned, "branch output_valid check_capture(captured,raw_base,output)", "branch output_valid start(captured,raw_base,output)"),
        )
        for label, function, old, new in definitions:
            altered = replace_once(SOURCE, old, new) if function is None else mutate_function(SOURCE, function, old, new)
            with self.assertRaises(ValueError) as caught:
                vm.parse(altered)
            PARSER_OBSERVATIONS.append({"kind": label, "source_identity": identity(altered.encode("ascii")),
                                        "refusal": str(caught.exception)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 16)

    def test_14_raw_carriers_and_disjoint_python_roots(self):
        for entry in ref.EXPORTS:
            for bad in (-1, 1 << 64, True, 10.0, "10", None):
                output = bytearray(cases.POISON)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, b"1\0", bad, output)
                self.assertEqual(output, cases.POISON)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, entry, b"1\0", 10, memoryview(cases.POISON))
            shared = bytearray(b"1\0\xa5\xa5")
            before = bytes(shared)
            with self.assertRaisesRegex(ValueError, "separately owned"):
                vm.run(PROGRAM, entry, memoryview(shared).toreadonly(), 10, shared)
            self.assertEqual(bytes(shared), before)
        for bad_entry in ("native_linux_kstrtou32_v1", "native_linux_kstrtos32_v1", None, True):
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, bad_entry, b"1\0", 10, bytearray(cases.POISON))

    def test_15_complete_dual_hia_parent_inverses_and_common_helpers(self):
        signed_parent = (ROOT / "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt").read_text(encoding="ascii")
        unsigned_parent = (ROOT / "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt").read_text(encoding="ascii")
        whole_inverse(self, signed_parent, SOURCE, HIA_EDITS)
        self.assertEqual(len(HIA_EDITS), 6)
        projection = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        projection += "exports(" + ref.UNSIGNED_EXPORT + ")\n"
        for name in (ref.UNSIGNED_EXPORT, vm.NUL, vm.AT, vm.DIGIT, vm.UNSIGNED_RADIX):
            projection += function_text(SOURCE, name)
        whole_inverse(self, unsigned_parent, projection, UNSIGNED_HIA_EDITS)
        self.assertEqual(len(UNSIGNED_HIA_EDITS), 6)
        for suffix in ("nul", "at", "digit"):
            current = function_text(SOURCE, "kstrto32_v1_" + suffix)
            self.assertEqual(function_text(signed_parent, "kstrtoll_v1_" + suffix).replace("kstrtoll", "kstrto32"), current)
            self.assertEqual(function_text(unsigned_parent, "kstrtoull_v1_" + suffix).replace("kstrtoull", "kstrto32"), current)
        PROPERTY_OBSERVATIONS.append({"kind": "complete_dual_hia_derivation",
                                      "signed_parent": identity(signed_parent.encode("ascii")),
                                      "unsigned_parent": identity(unsigned_parent.encode("ascii")),
                                      "candidate": identity(SOURCE.encode("ascii")),
                                      "signed_edits": 6, "unsigned_projection_edits": 6,
                                      "whole_inverses": True})

    def test_16_32bit_endpoints_all_radices_and_raw_aliases(self):
        for entry in ref.EXPORTS:
            for base in range(2, 17):
                for magnitude in (0, 1, (1 << 31) - 1, 1 << 31, (1 << 31) + 1,
                                  ref.U32, ref.U32 + 1):
                    for sign in (b"", b"+", b"-"):
                        value = -magnitude if sign == b"-" else magnitude
                        if entry == ref.UNSIGNED_EXPORT and sign == b"-":
                            expected_status = ref.EINVAL
                        elif entry == ref.UNSIGNED_EXPORT:
                            expected_status = 0 if magnitude <= ref.U32 else ref.ERANGE
                        else:
                            expected_status = 0 if -(1 << 31) <= value < (1 << 31) else ref.ERANGE
                        for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                            raw = sign + cases.encode(magnitude, base) + b"\0"
                            case = cases.Case(f"32bound-{entry}-{base}-{magnitude}-{sign.hex()}-{high}",
                                              entry, raw, high | base)
                            row = require_case(self, case, PROPERTY_OBSERVATIONS)
                            self.assertEqual(row["raw_base"], high | base)
                            self.assertEqual(row["return_u64"], expected_status)
                            if expected_status == 0:
                                actual = bytes.fromhex(row["output_root_after"])[32:36]
                                self.assertEqual(actual, (value & ref.U32).to_bytes(4, "little"))

    def test_17_one_sign_base_one_and_first_nul(self):
        for entry in ref.EXPORTS:
            allowed_signs = (b"", b"+", b"-") if entry == ref.SIGNED_EXPORT else (b"", b"+")
            for base in (0, 1, 2, 8, 10, 16):
                for sign in (b"", b"+", b"-", b"++", b"--", b"+-", b"-+"):
                    for suffix in (b"", b"\n", b"\n\n"):
                        first = sign + b"000" + suffix
                        raw = first + b"\0ignored-+999!\xff"
                        case = cases.Case(f"sign-{entry}-{base}-{sign.hex()}-{suffix.hex()}", entry, raw, base)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        expected = 0 if sign in allowed_signs and suffix in (b"", b"\n") else ref.EINVAL
                        self.assertEqual(row["return_u64"], expected)
                        self.assertTrue(all(index <= len(first) for _, index, _ in row["actual_interpreter"]["loads"]))
                        if expected == 0:
                            self.assertEqual(bytes.fromhex(row["output_root_after"])[32:36], bytes(4))

    def test_18_unsigned_overflow_tail_signed64_then_narrow_order(self):
        magnitudes = ((1 << 31) - 1, 1 << 31, (1 << 31) + 1, ref.U32, ref.U32 + 1,
                      (1 << 63) - 1, 1 << 63, (1 << 63) + 1, ref.MASK, ref.MASK + 1)
        for entry in ref.EXPORTS:
            for base in (2, 8, 10, 16):
                for magnitude in magnitudes:
                    for sign in (b"", b"+", b"-"):
                        for suffix in (b"", b"\n", b"!", b"\n!", b"\n\n"):
                            raw = sign + cases.encode(magnitude, base) + suffix + b"\0"
                            value = -magnitude if sign == b"-" else magnitude
                            sign_valid = entry == ref.SIGNED_EXPORT or sign != b"-"
                            grammar_valid = sign_valid and magnitude <= ref.MASK and suffix in (b"", b"\n")
                            signed64_valid = entry == ref.UNSIGNED_EXPORT or -(1 << 63) <= value < (1 << 63)
                            if not sign_valid:
                                expected = ref.EINVAL
                            elif magnitude > ref.MASK:
                                expected = ref.ERANGE
                            elif suffix not in (b"", b"\n"):
                                expected = ref.EINVAL
                            elif not signed64_valid:
                                expected = ref.ERANGE
                            elif entry == ref.UNSIGNED_EXPORT:
                                expected = 0 if magnitude <= ref.U32 else ref.ERANGE
                            else:
                                expected = 0 if -(1 << 31) <= value < (1 << 31) else ref.ERANGE
                            case = cases.Case(f"order-{entry}-{base}-{magnitude}-{sign.hex()}-{suffix.hex()}",
                                              entry, raw, base)
                            row = require_case(self, case, PROPERTY_OBSERVATIONS)
                            self.assertEqual(row["return_u64"], expected)
                            visits = row["actual_interpreter"]["block_visits"]
                            if entry == ref.UNSIGNED_EXPORT:
                                self.assertEqual(visits.get(entry + ":uint32_range", 0), int(grammar_valid))
                            else:
                                self.assertEqual(visits.get(entry + ":check_sign", 0), int(grammar_valid))
                                block = "negative_int32" if sign == b"-" else "positive_int32"
                                self.assertEqual(visits.get(entry + ":" + block, 0),
                                                 int(grammar_valid and signed64_valid))

    def test_19_complete_linux_definitions_and_exact_type_aliases(self):
        original = (ROOT / "tests/linux_reference/kstrto32_locked/lib/kstrtox.c").read_text(encoding="ascii")
        header = (ROOT / "tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h").read_text(encoding="ascii")
        for name in ("kstrtouint", "kstrtoint", "kstrtoull", "kstrtoll"):
            self.assertEqual(original.count(FIXED_DEFINITIONS[name]), 1)
        for name in ("kstrtou32", "kstrtos32"):
            self.assertEqual(header.count(FIXED_DEFINITIONS[name]), 1)
        self.assertIn("rv = kstrtoull(s, base, &tmp);", FIXED_DEFINITIONS["kstrtouint"])
        self.assertIn("if (tmp != (unsigned int)tmp)", FIXED_DEFINITIONS["kstrtouint"])
        self.assertIn("rv = kstrtoll(s, base, &tmp);", FIXED_DEFINITIONS["kstrtoint"])
        self.assertIn("if (tmp != (int)tmp)", FIXED_DEFINITIONS["kstrtoint"])
        kernel_types = (ROOT / "tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h").read_text(encoding="ascii")
        uapi_types = (ROOT / "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h").read_text(encoding="ascii")
        self.assertIn("typedef __s32 s32;", kernel_types)
        self.assertIn("typedef __u32 u32;", kernel_types)
        self.assertIn("typedef __signed__ int __s32;", uapi_types)
        self.assertIn("typedef unsigned int __u32;", uapi_types)
        abi = author.abi_contract()
        self.assertEqual(abi["output"]["ranges"], {
            ref.UNSIGNED_EXPORT: {"minimum": "0", "maximum": "4294967295"},
            ref.SIGNED_EXPORT: {"minimum": "-2147483648", "maximum": "2147483647"},
        })
        self.assertEqual(abi["output"]["bytes"], 4)
        PROPERTY_OBSERVATIONS.append({"kind": "full_pinned_32bit_definitions_and_aliases",
                                      "definitions": {name: identity(value.encode("ascii"))
                                                      for name, value in FIXED_DEFINITIONS.items()},
                                      "output_ranges": abi["output"]["ranges"]})

    def test_20_four_byte_publication_full_guards_all_offsets(self):
        vectors = (
            (ref.UNSIGNED_EXPORT, b"16909060\0", 16909060),
            (ref.UNSIGNED_EXPORT, b"4294967295\0", ref.U32),
            (ref.UNSIGNED_EXPORT, b"2147483648\0", 1 << 31),
            (ref.SIGNED_EXPORT, b"-16909060\0", -16909060),
            (ref.SIGNED_EXPORT, b"-2147483648\0", -(1 << 31)),
            (ref.SIGNED_EXPORT, b"2147483647\0", (1 << 31) - 1),
            (ref.SIGNED_EXPORT, b"-0\0", 0),
        )
        for entry, raw, value in vectors:
            expected = (value & ref.U32).to_bytes(4, "little")
            for offset in range(8):
                row = require_case(self, cases.Case("stores-" + entry + raw.hex(),
                                   entry, raw, 10), PROPERTY_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], 0)
                self.assertEqual(row["actual_interpreter"]["stores"], list(enumerate(expected)))
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32 + offset:36 + offset], expected)

    def test_21_signed_and_unsigned_intersection_without_aliasing_outputs(self):
        for value in (0, 1, 255, 65535, 65536, (1 << 31) - 1):
            for base in (2, 8, 10, 16):
                raw = cases.encode(value, base) + b"\0"
                results = []
                for entry in ref.EXPORTS:
                    row = require_case(self, cases.Case(f"intersection-{entry}-{base}-{value}",
                                       entry, raw, base), PROPERTY_OBSERVATIONS)
                    results.append((row["return_u64"], row["output_root_after"]))
                self.assertEqual(results[0], results[1])
        for raw in (b"-0\0", b"-1\0", b"-2147483648\0"):
            unsigned = require_case(self, cases.Case("minus-u-" + raw.hex(),
                                    ref.UNSIGNED_EXPORT, raw, 10), PROPERTY_OBSERVATIONS)
            signed = require_case(self, cases.Case("minus-s-" + raw.hex(),
                                  ref.SIGNED_EXPORT, raw, 10), PROPERTY_OBSERVATIONS)
            self.assertEqual(unsigned["return_u64"], ref.EINVAL)
            self.assertEqual(signed["return_u64"], 0)

    def test_22_reference_carriers_and_complete_clone_ownership(self):
        for entry in ref.EXPORTS:
            for bad in (-1, 1 << 64, True, 10.0, "10", None):
                with self.assertRaises(ValueError):
                    ref.oracle(entry, b"1\0", bad, cases.POISON)
            for bad in (bytearray(b"1\0"), memoryview(b"1\0"), "1", None):
                with self.assertRaises(TypeError):
                    ref.oracle(entry, bad, 10, cases.POISON)
            with self.assertRaises(TypeError):
                ref.oracle(entry, b"1\0", 10, bytearray(cases.POISON))
            case = cases.Case("independent-clones-" + entry, entry, b"1\0", 10)
            first, second = ref.clone_args(case), ref.clone_args(case)
            self.assertIsNot(first[2], second[2])
            first[2][0] ^= 255
            self.assertEqual(second[2], cases.POISON)
            self.assertEqual(case.output, cases.POISON)
            self.assertEqual(first[:2], second[:2])
        for entry in ("native_linux_kstrtou32_v1", "native_linux_kstrtos32_v1", None, True):
            with self.assertRaises(ValueError):
                ref.oracle(entry, b"1\0", 10, cases.POISON)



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
    author = importlib.import_module("author_linux_kstrto32_v1")
    ref = importlib.import_module("linux_kstrto32_v1_reference")
    cases = importlib.import_module("linux_kstrto32_v1_cases")
    vm = importlib.import_module("linux_kstrto32_v1_text")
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
        "schema": "heptakernel.linux-kstrto32-v1-source-controls.v1",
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
