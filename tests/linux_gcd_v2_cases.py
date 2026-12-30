#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve complete paired GCD inputs and distinguish both LP64 C value profiles."""
from __future__ import annotations
import ast
from copy import deepcopy
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import linux_gcd_native_cases as original
import linux_gcd_v1_reference as independent
ROOT=Path(__file__).resolve().parents[1]
MASK=(1<<64)-1
U32=(1<<32)-1
EXPORTS={"gcd"+str(width):"native_linux_gcd"+str(width)+"_v1" for width in (32,64)}
WIDTHS={EXPORTS["gcd"+str(width)]:width for width in (32,64)}
RETURN_TYPES={entry:"unsigned long" for entry in WIDTHS}
EXPECTED_COUNTS=dict(zip(WIDTHS,(7216,7664)))
ref=independent

def case(name,entry,left,right):
 assert type(name) is str and name
 assert type(entry) is str and entry in WIDTHS
 assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
 return dict(id=name,entry=entry,left=left,right=right)

def model(row):
 assert type(row) is dict and set(row)=={"id","entry","left","right"}
 case(row["id"],row["entry"],row["left"],row["right"])
 entry=row["entry"];mask=(1<<WIDTHS[entry])-1;result=independent.expected(entry,row["left"],row["right"])
 assert type(result) is int and 0<=result<=mask
 return dict(return_u64=result,original_c_args=[row["left"]&mask,row["right"]&mask],original_c_return=result,original_c_return_type="unsigned long")

def cases():
 rows=original.selected_cases();assert len(rows)==14880 and len({row["id"] for row in rows})==14880
 counts={entry:0 for entry in WIDTHS}
 for row in rows:
  assert row["entry"] in WIDTHS and row["output_index"] is None and len(row["args"])==2
  counts[row["entry"]]+=1;yield case(row["id"],row["entry"],*row["args"])
 assert counts==EXPECTED_COUNTS

# Complete pure mutation-data function copied from the pinned historical test.
# The original test module and its source suite are never imported or run.
def semantic_mutations(entry):
    width = ref.BITS[entry]
    mask, other_mask = (1 << width) - 1, (1 << (64 if width == 32 else 32)) - 1
    return (
        ("normalize-left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
         b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 0)),
        ("normalize-right-add", b"normalized_right:u64 = bit.and(right,word_mask)",
         b"normalized_right:u64 = int.add.wrap(right,word_mask)", (0, 0)),
        ("zero-word-mask", ('word_mask:u64 = const() {"value":' + str(mask) + '}').encode(),
         b'word_mask:u64 = const() {"value":0}', (6, 9)),
        ("union-and", b"either_bits:u64 = bit.or(normalized_left,normalized_right)",
         b"either_bits:u64 = bit.and(normalized_left,normalized_right)", (0, 7)),
        ("lost-left-zero-return", b"branch left_is_zero done(either_bits)",
         b"branch left_is_zero done(initial_zero)", (0, 7)),
        ("lost-right-zero-return", b"branch right_is_zero done(nz_bits)",
         b"branch right_is_zero done(second_zero)", (7, 0)),
        ("lost-common-power", b"lowest_bit:u64 = bit.and(iso_bits,negative_bits)",
         b'lowest_bit:u64 = const() {"value":1}', (6, 10)),
        ("wrong-right-early-comparison", b"right_is_lowest:bool = compare.eq(br_b,br_r)",
         b"right_is_lowest:bool = compare.gt(br_b,br_r)", (3, 9)),
        ("wrong-left-early-comparison", b"left_is_lowest:bool = compare.eq(ar_a,ar_r)",
         b"left_is_lowest:bool = compare.gt(ar_a,ar_r)", (9, 3)),
        ("premature-equal-return", b"equal_words:bool = compare.eq(eq_a,eq_b)",
         b"equal_words:bool = compare.ge(eq_a,eq_b)", (9, 3)),
        ("bypassed-ordered-descent",
         b"branch right_is_larger subtract(or_b,or_a,or_r) subtract(or_a,or_b,or_r)",
         b"branch right_is_larger done(or_b) done(or_a)", (3, 9)),
        ("correction-or", b"corrected_half:u64 = int.add.wrap(co_half,co_b)",
         b"corrected_half:u64 = bit.or(co_half,co_b)", (21, 15)),
        ("right-shift-two", b'right_one:u64 = const() {"value":1}',
         b'right_one:u64 = const() {"value":2}', (3, 6)),
        ("final-shift-two", b'final_one:u64 = const() {"value":1}',
         b'final_one:u64 = const() {"value":2}', (21, 15)),
        ("other-word-width", ('word_mask:u64 = const() {"value":' + str(mask) + '}').encode(),
         ('word_mask:u64 = const() {"value":' + str(other_mask) + '}').encode(), (1 << 32, 0)),
        ("reversed-correction-test", b"correction_needed:bool = compare.gt(correction_bit,correction_zero)",
         b"correction_needed:bool = compare.eq(correction_bit,correction_zero)", (21, 15)),
    )

def original_wrong_results(width):
 cap=(1<<width)-1
 return (cap, cap, 0, 0, 0, 0, 1, 1, 1, 9, 9, 1, 1, 1,
                             (1 << 32) if width == 32 else 0, 1)

@lru_cache(maxsize=1)
def verify_original_mutation_data():
 raw=(ROOT/"tests/test_linux_gcd_v1.py").read_bytes()
 assert len(raw)==52143 and hashlib.sha256(raw).hexdigest()=="acb8f9b3dfd4de53b36684ffc30f48733d972e7f60627cc026dd728d85454dea"
 old=ast.parse(raw);new=ast.parse(Path(__file__).read_bytes())
 old_fn=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name=="semantic_mutations")
 new_fn=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=="semantic_mutations")
 assert ast.dump(old_fn,include_attributes=False)==ast.dump(new_fn,include_attributes=False)
 method=next(n for n in ast.walk(old) if isinstance(n,ast.FunctionDef) and n.name=="test_11_thirty_two_scoped_numeric_hia_mutants")
 assignment=next(n for n in ast.walk(method) if isinstance(n,ast.Assign) and any(isinstance(q,ast.Name) and q.id=="wrong_results" for q in n.targets))
 current=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name=="original_wrong_results")
 returned=next(n for n in current.body if isinstance(n,ast.Return))
 assert ast.dump(assignment.value,include_attributes=False)==ast.dump(returned.value,include_attributes=False)
 return True

def changes():
 assert verify_original_mutation_data();result={}
 for entry,width in WIDTHS.items():
  rows=semantic_mutations(entry);wrong=original_wrong_results(width);assert len(rows)==len(wrong)==16
  for (label,old,new,(left,right)),value in zip(rows,wrong,strict=True):
   name="gcd"+str(width)+"-"+label;assert name not in result and old and old!=new
   result[name]=(width,left,right,old.decode("ascii"),new.decode("ascii"),value)
 result["gcd64-return-plus-u32-limit"]=(64,0,0,"  ret(done_value)\n",
  '  wide_increment:u64 = const() {"value":4294967296}\n'
  '  wide_wrong:u64 = int.add.wrap(done_value,wide_increment)\n  ret(wide_wrong)\n',4294967296)
 assert len(result)==33;return result

NATIVE_PRUNED_VARIANTS=frozenset("gcd"+str(width)+"-bypassed-ordered-descent" for width in (32,64))

def native_mutation_body(name,body):
 """Remove only the unreachable suffix of the two historical bypass fixtures.

 The original mutation data and its faulty branch stay byte-identical. This
 adapts text-interpreter fixtures to the native compiler's reachable-CFG
 requirement without changing any reachable instruction or witness.
 """
 if name not in NATIVE_PRUNED_VARIANTS:return body
 parts=re.split(r"(?m)(?=^block )",body);header=parts[0];blocks={};edges={}
 start=re.search(r" entry\(([A-Za-z_]\w*)\)\n$",header);assert start
 for text in parts[1:]:
  label=re.match(r"block ([A-Za-z_]\w*)\(",text);assert label
  key=label.group(1);assert key not in blocks;blocks[key]=text
  transfers=re.findall(r"(?m)^  (?:jump|branch) (.+)$",text)
  returns=re.findall(r"(?m)^  ret\([^\n]*\)$",text)
  assert len(transfers)+len(returns)==1,key
  edges[key]=set(re.findall(r"\b([A-Za-z_]\w*)\(",transfers[0])) if transfers else set()
  assert len(edges[key])<=2,key
 assert len(blocks)==15 and all(target in blocks for targets in edges.values() for target in targets)
 reachable=set();pending=[start.group(1)]
 while pending:
  key=pending.pop()
  if key in reachable:continue
  reachable.add(key);pending.extend(edges[key]-reachable)
 assert set(blocks)-reachable=={"subtract","correct","finish"}
 assert edges["order"]=={"done"}
 assert "  branch right_is_larger done(or_b) done(or_a)\n" in blocks["order"]
 result=header+"".join(text for key,text in blocks.items() if key in reachable)
 assert result.count("\nblock ")==12 and result.endswith("\nend\n")
 return result

def _variants(source,*,native):
 for name,(width,left,right,old,new,wrong) in changes().items():
  entry=EXPORTS["gcd"+str(width)];start=source.index("fn "+entry+"(")
  end=source.index("\nend\n",start)+len("\nend\n");body=source[start:end];assert body.count(old)==1,name
  changed=body.replace(old,new,1)
  if native:changed=native_mutation_body(name,changed)
  candidate=source[:start]+changed+source[end:]
  assert candidate[:start]==source[:start] and candidate[start+len(changed):]==source[end:]
  witness=case("incorrect/"+name,entry,left,right);assert model(witness)["return_u64"]!=wrong,name
  yield name,candidate,deepcopy(witness)

def variants(source):
 yield from _variants(source,native=True)

def historical_variants(source):
 """Exact pre-adaptation text fixtures, including their unreachable blocks."""
 yield from _variants(source,native=False)

def native_mutation_adaptations(source):
 originals={name:(text,row) for name,text,row in historical_variants(source)};result={}
 for name,text,row in variants(source):
  old,witness=originals[name];assert row==witness
  if name not in NATIVE_PRUNED_VARIANTS:
   assert text==old;continue
  identify=lambda value:dict(bytes=len(value.encode()),sha256=hashlib.sha256(value.encode()).hexdigest())
  result[name]=dict(entry=row["entry"],adaptation="delete-only-unreachable-blocks",
   removed_blocks=["subtract","correct","finish"],original_subject=identify(old),native_subject=identify(text),
   original_function_blocks=15,native_function_blocks=12,reachable_instructions_unchanged=True,
   other_export_unchanged=True,witness=deepcopy(row),wrong_return_u64=changes()[name][-1])
 assert set(result)==NATIVE_PRUNED_VARIANTS;return result

def incorrect_outcome(name,witness):
 width,left,right,old,new,wrong=changes()[name]
 assert witness==case("incorrect/"+name,EXPORTS["gcd"+str(width)],left,right)
 result=model(witness);assert result["return_u64"]!=wrong;result["return_u64"]=wrong;return result
