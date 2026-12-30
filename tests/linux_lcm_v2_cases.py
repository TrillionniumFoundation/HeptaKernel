#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve complete paired LCM inputs and retain full LP64 C results and numeric32 projections."""
from __future__ import annotations
import ast
from copy import deepcopy
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import linux_lcm_native_cases as original
import linux_lcm_v1_reference as independent
ROOT=Path(__file__).resolve().parents[1]
MASK=(1<<64)-1
U32=(1<<32)-1
ENTRIES=independent.EXPORTS
WIDTHS=dict(independent.BITS)
NOT_ZERO=independent.NOT_ZERO
RETURN_TYPES={entry:"unsigned long" for entry in ENTRIES}
EXPECTED_COUNTS=dict(zip(ENTRIES,(7216,7664,7216,7664)))
ref=independent

def case(name,entry,left,right):
 assert type(name) is str and name
 assert type(entry) is str and entry in WIDTHS
 assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
 return dict(id=name,entry=entry,left=left,right=right)

def model(row):
 assert type(row) is dict and set(row)=={"id","entry","left","right"}
 case(row["id"],row["entry"],row["left"],row["right"])
 entry=row["entry"];mask=(1<<WIDTHS[entry])-1;args=[row["left"]&mask,row["right"]&mask]
 result=independent.expected(entry,row["left"],row["right"])
 full_entry=ENTRIES[3] if entry in NOT_ZERO else ENTRIES[1]
 c_result=independent.expected(full_entry,*args)
 assert type(result) is int and 0<=result<=mask and type(c_result) is int and 0<=c_result<=MASK
 assert result==(c_result&mask)
 return dict(return_u64=result,original_c_args=args,original_c_return=c_result,original_c_return_type="unsigned long")

def cases():
 rows=original.selected_cases();assert len(rows)==29760 and len({row["id"] for row in rows})==29760
 counts={entry:0 for entry in WIDTHS}
 for row in rows:
  assert row["entry"] in WIDTHS and row["output_index"] is None and len(row["args"])==2
  counts[row["entry"]]+=1;yield case(row["id"],row["entry"],*row["args"])
 assert counts==EXPECTED_COUNTS

# Exact pure mutation-data function; the historical test module is never imported.
def semantic_mutations():
    rows = []
    for width, entry in zip((32, 64), ref.EXPORTS[:2]):
        cap, other = (1 << width) - 1, (1 << (64 if width == 32 else 32)) - 1
        mutations = (
            ("left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
             b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 1)),
            ("right-add", b"normalized_right:u64 = bit.and(right,word_mask)",
             b"normalized_right:u64 = int.add.wrap(right,word_mask)", (1, 0)),
            ("zero-input-mask", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'word_mask:u64 = const() {"value":0}', (6, 9)),
            ("wrong-left-zero", b"branch left_is_zero done(initial_zero)",
             b"branch left_is_zero done(normalized_right)", (0, 7)),
            ("wrong-right-zero", b"branch right_is_zero done(second_zero)",
             b"branch right_is_zero done(nz_left)", (7, 0)),
            ("divide-right", b"exact_quotient:u64 = call(co_left,common_divisor)",
             b"exact_quotient:u64 = call(co_right,common_divisor)", (6, 9)),
            ("gcd-left-left", b"common_divisor:u64 = call(co_left,co_right)",
             b"common_divisor:u64 = call(co_left,co_left)", (6, 9)),
            ("add-instead-of-product", b"wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)",
             b"wrapped_product:u64 = int.add.wrap(exact_quotient,co_right)", (6, 9)),
            ("zero-output-mask", ('output_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'output_mask:u64 = const() {"value":0}', (6, 9)),
            ("multiply-before-divide",
             b'exact_quotient:u64 = call(co_left,common_divisor) {"function":"lcm_div_u64_v1"}\n'
             b'  wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)',
             b'early_product:u64 = int.mul.wrap(co_left,co_right)\n'
             + ('  early_mask:u64 = const() {"value":' + str(cap) + '}\n').encode()
             + b'  early_narrowed:u64 = bit.and(early_product,early_mask)\n'
             b'  exact_quotient:u64 = call(early_narrowed,common_divisor) {"function":"lcm_div_u64_v1"}\n'
             b'  wrapped_product:u64 = bit.and(exact_quotient,early_mask)', (cap, cap)),
            ("divide-by-right-not-gcd", b"exact_quotient:u64 = call(co_left,common_divisor)",
             b"exact_quotient:u64 = call(co_left,co_right)", (6, 9)),
            ("wrong-input-width", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             ('word_mask:u64 = const() {"value":' + str(other) + '}').encode(), ((1 << 32) + 6, 9)),
        )
        rows.extend((str(width) + ":" + label, entry, entry, old, new, args)
                    for label, old, new, args in mutations)
    for width, entry in zip((32, 64), ref.EXPORTS[2:]):
        cap = (1 << width) - 1
        mutations = (
            ("wrong-right-fallback", b"branch right_is_nonzero done(fallback_right)",
             b"branch right_is_nonzero done(fallback_left)", (0, 7)),
            ("lost-left-fallback", b"done(fallback_right) done(fallback_left)",
             b"done(fallback_right) done(fallback_zero)", (7, 0)),
            ("reverse-result-test", b"lcm_is_nonzero:bool = compare.gt(lcm_value,initial_zero)",
             b"lcm_is_nonzero:bool = compare.eq(lcm_value,initial_zero)", (6, 9)),
            ("return-left-not-lcm", b"branch lcm_is_nonzero done(lcm_value)",
             b"branch lcm_is_nonzero done(normalized_left)", (6, 9)),
            ("left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
             b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 0)),
            ("zero-input-mask", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'word_mask:u64 = const() {"value":0}', (6, 9)),
        )
        rows.extend(("not-zero" + str(width) + ":" + label, entry, entry, old, new, args)
                    for label, old, new, args in mutations)
    for width, entry in zip((32, 64), ref.EXPORTS[:2]):
        rows.append(("gcd-correction-or" + str(width), "lcm_gcd" + str(width) + "_v1", entry,
                     b"corrected_half:u64 = int.add.wrap(co_half,co_b)",
                     b"corrected_half:u64 = bit.or(co_half,co_b)", (21, 15)))
    for label, old, new, args in (
        ("missing-top-bit", b'bit_count:u64 = const() {"value":64}',
         b'bit_count:u64 = const() {"value":63}', (1 << 63, 1)),
        ("strict-remainder-comparison", b"takes_one:bool = compare.ge(remainder_candidate,bit_divisor)",
         b"takes_one:bool = compare.gt(remainder_candidate,bit_divisor)", (6, 9)),
        ("negative-quotient-digit", b"advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)",
         b"advanced_quotient:u64 = int.sub.wrap(subtract_quotient,subtract_one)", (6, 9)),
        ("add-remainder", b"reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)",
         b"reduced_remainder:u64 = int.add.wrap(subtract_remainder,subtract_divisor)", (6, 9)),
    ):
        rows.append(("divider:" + label, "lcm_div_u64_v1", ref.EXPORTS[1], old, new, args))
    if len(rows) != 42 or len({row[0] for row in rows}) != 42:
        raise AssertionError("exact scoped semantic-mutant inventory")
    return tuple(rows)

WRONG_RESULTS={'lcm-32-left-add': 4294967295, 'lcm-32-right-add': 4294967295, 'lcm-32-zero-input-mask': 0, 'lcm-32-wrong-left-zero': 7, 'lcm-32-wrong-right-zero': 7, 'lcm-32-divide-right': 27, 'lcm-32-gcd-left-left': 9, 'lcm-32-add-instead-of-product': 11, 'lcm-32-zero-output-mask': 0, 'lcm-32-multiply-before-divide': 0, 'lcm-32-divide-by-right-not-gcd': 0, 'lcm-32-wrong-input-width': 15, 'lcm-64-left-add': 18446744073709551615, 'lcm-64-right-add': 18446744073709551615, 'lcm-64-zero-input-mask': 0, 'lcm-64-wrong-left-zero': 7, 'lcm-64-wrong-right-zero': 7, 'lcm-64-divide-right': 27, 'lcm-64-gcd-left-left': 9, 'lcm-64-add-instead-of-product': 11, 'lcm-64-zero-output-mask': 0, 'lcm-64-multiply-before-divide': 0, 'lcm-64-divide-by-right-not-gcd': 0, 'lcm-64-wrong-input-width': 18, 'lcm-not-zero32-wrong-right-fallback': 0, 'lcm-not-zero32-lost-left-fallback': 0, 'lcm-not-zero32-reverse-result-test': 9, 'lcm-not-zero32-return-left-not-lcm': 6, 'lcm-not-zero32-left-add': 4294967295, 'lcm-not-zero32-zero-input-mask': 0, 'lcm-not-zero64-wrong-right-fallback': 0, 'lcm-not-zero64-lost-left-fallback': 0, 'lcm-not-zero64-reverse-result-test': 9, 'lcm-not-zero64-return-left-not-lcm': 6, 'lcm-not-zero64-left-add': 18446744073709551615, 'lcm-not-zero64-zero-input-mask': 0, 'lcm-gcd-correction-or32': 315, 'lcm-gcd-correction-or64': 315, 'lcm-divider-missing-top-bit': 0, 'lcm-divider-strict-remainder-comparison': 9, 'lcm-divider-negative-quotient-digit': 18446744073709551598, 'lcm-divider-add-remainder': 27}

@lru_cache(maxsize=1)
def verify_original_mutation_data():
 raw=(ROOT/"tests/test_linux_lcm_v1.py").read_bytes()
 assert len(raw)==54705 and hashlib.sha256(raw).hexdigest()=="6d70ce73160562fb6513578f5d05ecc8000f68c8c6867b0f3058b77da8633d2f"
 old=ast.parse(raw);new=ast.parse(Path(__file__).read_bytes())
 old_fn=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name=="semantic_mutations")
 new_fn=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=="semantic_mutations")
 assert ast.dump(old_fn,include_attributes=False)==ast.dump(new_fn,include_attributes=False)
 return True

def changes():
 assert verify_original_mutation_data();result={}
 for label,function,entry,old,new,(left,right) in semantic_mutations():
  name="lcm-"+label.replace(":","-");assert name not in result and old and old!=new
  result[name]=(function,entry,left,right,old.decode("ascii"),new.decode("ascii"),WRONG_RESULTS[name])
 assert len(result)==42 and set(result)==set(WRONG_RESULTS)
 result["lcm64-return-plus-u32-limit"]=(ENTRIES[1],ENTRIES[1],0,0,"  ret(done_value)\n",
  '  wide_increment:u64 = const() {"value":4294967296}\n'
  '  wide_wrong:u64 = int.add.wrap(done_value,wide_increment)\n  ret(wide_wrong)\n',4294967296)
 assert len(result)==43;return result

def variants(source):
 for name,(function,entry,left,right,old,new,wrong) in changes().items():
  start=source.index("fn "+function+"(")
  end=source.index("\nend\n",start)+len("\nend\n");body=source[start:end];assert body.count(old)==1,name
  changed=body.replace(old,new,1);candidate=source[:start]+changed+source[end:]
  assert candidate[:start]==source[:start] and candidate[start+len(changed):]==source[end:]
  witness=case("incorrect/"+name,entry,left,right);assert model(witness)["return_u64"]!=wrong,name
  yield name,candidate,deepcopy(witness)

def incorrect_outcome(name,witness):
 function,entry,left,right,old,new,wrong=changes()[name]
 assert witness==case("incorrect/"+name,entry,left,right)
 result=model(witness);assert result["return_u64"]!=wrong;result["return_u64"]=wrong;return result
