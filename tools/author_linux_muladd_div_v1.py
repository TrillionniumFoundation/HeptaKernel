#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author fixed generic LP64 multiply/add/divide scalar adapters; no native execution."""
from __future__ import annotations
import argparse, hashlib, itertools, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_muladd_div_v1.hepta"
ABI=ROOT/"compatibility/native-linux-muladd-div-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-muladd-div-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/muladd_div_v1_locked"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
EXPORTS=("native_linux_mul_u64_add_u64_div_u64_v1",
         "native_linux_mul_u64_u64_div_u64_v1",
         "native_linux_mul_u64_u64_div_u64_roundup_v1")
EXPORT=EXPORTS[0]
DIVIDER="muladd128_div_u64_v1"
VARIANTS=("correct","drop-add-carry","drop-remainder-carry","roundup-drop-addend")
MASK32=(1<<32)-1
MASK64=(1<<64)-1
INVALID=HIA_INVALID=MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
MUTATIONS={
 "drop-add-carry":(
  "  carry_added_high:u64 = int.add.wrap(carry_high,carry_one)",
  "  carry_added_high:u64 = int.add.wrap(carry_high,carry_zero)"),
 "drop-remainder-carry":(
  "  bit_carry_present:bool = compare.gt(bit_carry,bit_zero)",
  "  bit_carry_present:bool = compare.gt(bit_zero,bit_zero)"),
 "roundup-drop-addend":(
  "  roundup_addend:u64 = int.sub.wrap(roundup_d,roundup_one)",
  "  roundup_addend:u64 = int.add.wrap(roundup_zero,roundup_zero)")}
def require(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
def encoded(value):
    return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode("utf-8")
def fixed_inputs():
    result={}
    for path,size,blob,digest in PINS:
        raw=(ROOT/LOCKED/path).read_bytes()
        require(len(raw)==size and sha(raw)==digest and git_blob(raw)==blob,
                "Pinned original differs: "+path)
        result[path]=raw
    return result
def template(variant="correct"):
    require(type(variant) is str and variant in VARIANTS,"Unknown variant")
    raw=CORRECT_TEMPLATE.encode("ascii")
    if variant!="correct":
        before,after=(item.encode("ascii") for item in MUTATIONS[variant])
        require(raw.count(before)==1,"Mutation is not a unique single site")
        raw=raw.replace(before,after,1)
    return raw

PINS=(
 ("lib/math/div64.c",8383,"0b10ded09a9bc1a571e4c699c788c06d3f88000d","f27bd0c693458c929a770c48dd6020f504dd806e7e0295cb5f6150d518d6984b"),
 ("include/linux/math64.h",11555,"99189410d4bb73dd8ecaf63f998b87ca47d31506","818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4"),
 ("include/vdso/math64.h",1325,"22ae212f8b28fe0323d3e5b707c09d516a282b83","3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75"),
 ("include/asm-generic/div64.h",6173,"25e7b4b58dcf55a395b9db72e01f2cd220da58a0","288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"),
)
CORRECT_TEMPLATE="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_mul_u64_add_u64_div_u64_v1,native_linux_mul_u64_u64_div_u64_v1,native_linux_mul_u64_u64_div_u64_roundup_v1)\nfn native_linux_mul_u64_add_u64_div_u64_v1(a:u64,b:u64,c:u64,d:u64) -> (u64) effects(trap) entry(start)\nblock start(a:u64,b:u64,c:u64,d:u64)\n  entry_zero:u64 = const() {\"value\":0}\n  entry_invalid:bool = compare.eq(d,entry_zero)\n  branch entry_invalid rejected() product(a,b,c,d)\nblock product(product_a:u64,product_b:u64,product_c:u64,product_d:u64)\n  product_mask:u64 = const() {\"value\":4294967295}\n  product_32:u64 = const() {\"value\":32}\n  product_a_low:u64 = bit.and(product_a,product_mask)\n  product_a_high:u64 = int.shr.checked(product_a,product_32)\n  product_b_low:u64 = bit.and(product_b,product_mask)\n  product_b_high:u64 = int.shr.checked(product_b,product_32)\n  product_00:u64 = int.mul.wrap(product_a_low,product_b_low)\n  product_01:u64 = int.mul.wrap(product_a_low,product_b_high)\n  product_10:u64 = int.mul.wrap(product_a_high,product_b_low)\n  product_11:u64 = int.mul.wrap(product_a_high,product_b_high)\n  product_00_high:u64 = int.shr.checked(product_00,product_32)\n  product_01_low:u64 = bit.and(product_01,product_mask)\n  product_10_low:u64 = bit.and(product_10,product_mask)\n  product_middle_first:u64 = int.add.wrap(product_00_high,product_01_low)\n  product_middle:u64 = int.add.wrap(product_middle_first,product_10_low)\n  product_middle_low:u64 = bit.and(product_middle,product_mask)\n  product_low_upper:u64 = int.shl.checked(product_middle_low,product_32)\n  product_low_lower:u64 = bit.and(product_00,product_mask)\n  product_low:u64 = bit.or(product_low_upper,product_low_lower)\n  product_01_high:u64 = int.shr.checked(product_01,product_32)\n  product_10_high:u64 = int.shr.checked(product_10,product_32)\n  product_middle_high:u64 = int.shr.checked(product_middle,product_32)\n  product_high_first:u64 = int.add.wrap(product_11,product_01_high)\n  product_high_second:u64 = int.add.wrap(product_high_first,product_10_high)\n  product_high:u64 = int.add.wrap(product_high_second,product_middle_high)\n  product_added_low:u64 = int.add.wrap(product_low,product_c)\n  product_add_carry:bool = compare.gt(product_low,product_added_low)\n  branch product_add_carry add_carry(product_added_low,product_high,product_d) saturation(product_added_low,product_high,product_d)\nblock add_carry(carry_low:u64,carry_high:u64,carry_d:u64)\n  carry_one:u64 = const() {\"value\":1}\n  carry_zero:u64 = const() {\"value\":0}\n  carry_added_high:u64 = int.add.wrap(carry_high,carry_one)\n  jump saturation(carry_low,carry_added_high,carry_d)\nblock saturation(saturation_low:u64,saturation_high:u64,saturation_d:u64)\n  saturation_needed:bool = compare.ge(saturation_high,saturation_d)\n  branch saturation_needed rejected() divide(saturation_low,saturation_high,saturation_d)\nblock divide(divide_low:u64,divide_high:u64,divide_d:u64)\n  divide_result:u64 = call(divide_low,divide_high,divide_d) {\"function\":\"muladd128_div_u64_v1\"}\n  ret(divide_result)\nblock rejected()\n  rejected_result:u64 = const() {\"value\":18446744073709551615}\n  ret(rejected_result)\nend\nfn native_linux_mul_u64_u64_div_u64_v1(a:u64,b:u64,d:u64) -> (u64) effects(trap) entry(start)\nblock start(a:u64,b:u64,d:u64)\n  entry_zero:u64 = const() {\"value\":0}\n  entry_invalid:bool = compare.eq(d,entry_zero)\n  branch entry_invalid rejected() multiply(a,b,d)\nblock multiply(multiply_a:u64,multiply_b:u64,multiply_d:u64)\n  multiply_zero:u64 = const() {\"value\":0}\n  multiply_result:u64 = call(multiply_a,multiply_b,multiply_zero,multiply_d) {\"function\":\"native_linux_mul_u64_add_u64_div_u64_v1\"}\n  ret(multiply_result)\nblock rejected()\n  rejected_result:u64 = const() {\"value\":18446744073709551615}\n  ret(rejected_result)\nend\nfn native_linux_mul_u64_u64_div_u64_roundup_v1(a:u64,b:u64,d:u64) -> (u64) effects(trap) entry(start)\nblock start(a:u64,b:u64,d:u64)\n  entry_zero:u64 = const() {\"value\":0}\n  entry_invalid:bool = compare.eq(d,entry_zero)\n  branch entry_invalid rejected() roundup(a,b,d)\nblock roundup(roundup_a:u64,roundup_b:u64,roundup_d:u64)\n  roundup_one:u64 = const() {\"value\":1}\n  roundup_zero:u64 = const() {\"value\":0}\n  roundup_addend:u64 = int.sub.wrap(roundup_d,roundup_one)\n  roundup_result:u64 = call(roundup_a,roundup_b,roundup_addend,roundup_d) {\"function\":\"native_linux_mul_u64_add_u64_div_u64_v1\"}\n  ret(roundup_result)\nblock rejected()\n  rejected_result:u64 = const() {\"value\":18446744073709551615}\n  ret(rejected_result)\nend\nfn muladd128_div_u64_v1(low:u64,high:u64,divisor:u64) -> (u64) effects(trap) entry(start)\nblock start(low:u64,high:u64,divisor:u64)\n  initial_index:u64 = const() {\"value\":64}\n  initial_quotient:u64 = const() {\"value\":0}\n  jump loop(low,initial_index,initial_quotient,high,divisor)\nblock loop(loop_low:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64,loop_divisor:u64)\n  loop_zero:u64 = const() {\"value\":0}\n  loop_more:bool = compare.gt(loop_index,loop_zero)\n  branch loop_more next_bit(loop_low,loop_index,loop_quotient,loop_remainder,loop_divisor) done(loop_quotient)\nblock next_bit(bit_low:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64,bit_divisor:u64)\n  bit_one:u64 = const() {\"value\":1}\n  bit_two:u64 = const() {\"value\":2}\n  bit_zero:u64 = const() {\"value\":0}\n  bit_63:u64 = const() {\"value\":63}\n  bit_next_index:u64 = int.sub.wrap(bit_index,bit_one)\n  bit_shifted_low:u64 = int.shr.checked(bit_low,bit_next_index)\n  bit_digit:u64 = bit.and(bit_shifted_low,bit_one)\n  bit_carry:u64 = int.shr.checked(bit_remainder,bit_63)\n  bit_double_remainder:u64 = int.mul.wrap(bit_remainder,bit_two)\n  bit_candidate:u64 = int.add.wrap(bit_double_remainder,bit_digit)\n  bit_double_quotient:u64 = int.mul.wrap(bit_quotient,bit_two)\n  bit_carry_present:bool = compare.gt(bit_carry,bit_zero)\n  branch bit_carry_present subtract(bit_low,bit_next_index,bit_double_quotient,bit_candidate,bit_divisor) compare(bit_low,bit_next_index,bit_double_quotient,bit_candidate,bit_divisor)\nblock compare(compare_low:u64,compare_index:u64,compare_quotient:u64,compare_remainder:u64,compare_divisor:u64)\n  compare_takes_one:bool = compare.ge(compare_remainder,compare_divisor)\n  branch compare_takes_one subtract(compare_low,compare_index,compare_quotient,compare_remainder,compare_divisor) keep(compare_low,compare_index,compare_quotient,compare_remainder,compare_divisor)\nblock subtract(subtract_low:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64,subtract_divisor:u64)\n  subtract_one:u64 = const() {\"value\":1}\n  subtract_next_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)\n  subtract_next_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)\n  jump loop(subtract_low,subtract_index,subtract_next_quotient,subtract_next_remainder,subtract_divisor)\nblock keep(keep_low:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64,keep_divisor:u64)\n  jump loop(keep_low,keep_index,keep_quotient,keep_remainder,keep_divisor)\nblock done(done_quotient:u64)\n  ret(done_quotient)\nend\n"

def parameters(text):
    if not text:return []
    result=[]
    for item in text.split(","):
        match=re.fullmatch("("+IDENTIFIER+r"):(u64|bool)",item)
        require(match is not None,"Malformed typed parameter")
        result.append(match.groups())
    require(len({name for name,_ in result})==len(result),"Duplicate parameter")
    return result

def operands(text):
    if not text:return []
    result=text.split(",")
    require(all(re.fullmatch(IDENTIFIER,name) for name in result),"Malformed operand")
    return result

def parse_structure(raw):
    text=raw.decode("ascii");lines=text.splitlines()
    require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
    require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                        "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
    functions=[];names=set();current=None;block=None
    binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap",
            "int.shl.checked","int.shr.checked"}
    compares={"compare.eq","compare.gt","compare.ge"}
    for line in lines[2:]:
        match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(trap\) entry\(start\)",line)
        if match:
            require(current is None,"Nested function")
            name,params=match.groups();require(name not in names,"Duplicate function")
            names.add(name)
            current=dict(name=name,parameters=parameters(params),blocks={},definitions=set(),
                         instructions=0,terminators=0,edges=[],calls=[])
            block=None;continue
        require(current is not None,"Line outside function")
        if line=="end":
            require(block is not None and block["terminated"],"Function has incomplete block")
            require("start" in current["blocks"],"Missing entry")
            require(current["blocks"]["start"]["parameters"]==current["parameters"],
                    "Entry parameters differ from function")
            functions.append(current);current=None;block=None;continue
        match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
        if match:
            require(block is None or block["terminated"],"Block missing terminator")
            name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
            pairs=parameters(params)
            for value,kind in pairs:
                require(value not in current["definitions"],"Duplicate function-wide value")
                current["definitions"].add(value)
            block=dict(parameters=pairs,locals=dict(pairs),terminated=False)
            current["blocks"][name]=block;block["name"]=name;continue
        require(block is not None and not block["terminated"],"Statement outside open block")
        match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
        if match:
            name,kind,op,args,attrs=match.groups();args=operands(args)
            require(name not in current["definitions"],"Duplicate function-wide value")
            require(all(value in block["locals"] for value in args),"Undefined block-local operand")
            types=[block["locals"][value] for value in args]
            attributes=json.loads(attrs) if attrs else {}
            if op=="const":
                require(not args and kind=="u64" and set(attributes)=={"value"} and
                        type(attributes["value"]) is int and 0<=attributes["value"]<=INVALID,
                        "Invalid u64 constant")
            elif op in binary:
                require(kind=="u64" and types==["u64","u64"] and not attributes,"Invalid integer operation")
            elif op in compares:
                require(kind=="bool" and types==["u64","u64"] and not attributes,"Invalid comparison")
            elif op=="call":
                require(kind=="u64" and set(attributes)=={"function"} and
                        type(attributes["function"]) is str,"Invalid internal call")
                current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
            else:raise ValueError("Unsupported operation: "+op)
            block["locals"][name]=kind;current["definitions"].add(name);current["instructions"]+=1
            continue
        match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
        if match:
            require(block["locals"].get(match.group(1))=="u64","Invalid return type")
            block["terminated"]=True;current["terminators"]+=1;continue
        match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
        if match:targets=[match.groups()]
        else:
            match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
            require(match is not None,"Malformed terminator")
            condition,left,la,right,ra=match.groups()
            require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
            targets=[(left,la),(right,ra)]
        for target,args in targets:
            args=operands(args)
            require(all(value in block["locals"] for value in args),"Undefined edge operand")
            current["edges"].append(dict(source=block["name"],target=target,
                                         types=[block["locals"][value] for value in args]))
        block["terminated"]=True;current["terminators"]+=1
    require(current is None and functions,"Unclosed or missing function")
    by_name={fn["name"]:fn for fn in functions}
    require(set(by_name)==set((*EXPORTS,DIVIDER)),"Wrong function set")
    for fn in functions:
        for edge in fn["edges"]:
            require(edge["target"] in fn["blocks"],"Unknown block target")
            require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],
                    "Wrong edge arity or types")
        for call in fn["calls"]:
            require(call["callee"] in by_name,"Unknown internal callee")
            require(call["types"]==[kind for _,kind in by_name[call["callee"]]["parameters"]],
                    "Wrong internal call arity or types")
    expected={EXPORTS[0]:4,EXPORTS[1]:3,EXPORTS[2]:3,DIVIDER:3}
    for name,arity in expected.items():
        require([kind for _,kind in by_name[name]["parameters"]]==["u64"]*arity,"Wrong scalar signature")
    for fn in functions:
        reached={"start"};pending=["start"]
        while pending:
            here=pending.pop()
            for edge in fn["edges"]:
                if edge["source"]==here and edge["target"] not in reached:
                    reached.add(edge["target"]);pending.append(edge["target"])
        require(reached==set(fn["blocks"]),"Unreachable block")
    active=set();depths={}
    def depth(name):
        require(name not in active,"Recursive internal calls")
        if name in depths:return depths[name]
        active.add(name)
        result=1+max((depth(call["callee"]) for call in by_name[name]["calls"]),default=0)
        active.remove(name);depths[name]=result
        return result
    require(max(depth(name) for name in by_name)==3,"Unexpected maximum call depth")
    return [dict(name=fn["name"],blocks=len(fn["blocks"]),instructions=fn["instructions"]+fn["terminators"],
                  assignment_operations=fn["instructions"],terminators=fn["terminators"],
                 definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),
                 typed_internal_calls=len(fn["calls"]),
                 callees=sorted({call["callee"] for call in fn["calls"]}),
                 function_wide_definitions_unique=True,block_local_operands_typed=True)
            for fn in functions]

def validate(raw):
    require(type(raw) is bytes,"Exact source bytes are required")
    choices={template(name):name for name in VARIANTS}
    require(len(choices)==4,"Declared complete templates are not distinct")
    require(raw in choices,"Source differs from all four complete declared templates")
    return dict(variant=choices[raw],functions=parse_structure(raw),
                complete_template_binding=True,all_CFG_instructions_and_edges_bound=True,
                general_unrestricted_HIA_verifier=False,external_imports=0,
                target_memory_reads=0,target_memory_writes=0)
def generate(variant="correct"):
    fixed_inputs();raw=template(variant);validate(raw)
    return raw
def source_lock():
    fixed_inputs()
    return dict(schema="heptakernel.linux-muladd-div-source-lock.v1",
        repository="gregkh/linux",commit=LINUX_COMMIT,
        files=[dict(upstream_path=path,local_path=LOCKED+"/"+path,bytes=size,
                    git_blob=blob,sha256=digest,
                    url="https://github.com/gregkh/linux/blob/"+LINUX_COMMIT+"/"+path)
               for path,size,blob,digest in PINS],
        reference_originals=[row[0] for row in PINS],
        original_function="Generic mul_u64_add_u64_div_u64 in lib/math/div64.c",
        original_macros=["mul_u64_u64_div_u64","mul_u64_u64_div_u64_roundup"],
        compiled_originals=[],original_source_modifications=[],
        host_environment_required=dict(CHAR_BIT=8,u32_bits=32,u64_bits=64,
            unsigned_int_bits=32,unsigned_long_bits=64,unsigned_long_long_bits=64,
            BITS_PER_LONG=64,LONG_WIDTH=64,generic_BITS_PER_ITER=32),
        host_reference_contract=dict(
            originals="Compile the unchanged generic lib/math/div64.c and include the three unchanged locked headers under retained host shims.",
            generic_selection="No architecture-specific mul_u64_add_u64_div_u64 override; use the generic LP64 function and the two exact original math64.h macros.",
            numerator="The exact unsigned 128-bit a*b+c is at most 2^128-2^64, so the original u128 and split-u32 helpers have no 128-bit overflow.",
            rejected_inputs="The adapter returns U64MAX for d==0 before entering the original function or evaluating the original roundup macro.",
            original_entry_observation="Original algorithm entries are 1 iff d>0; never derive entry counts from the returned value.",
            overlapping_result="U64MAX is shared by zero-divisor refusal, representable exact-maximum output and positive-divisor saturation.",
            warning_requests=0,
            exclusions="No claim for original zero-divisor exception/trap behavior, architecture overrides, BITS_PER_LONG=32, macro argument side effects, guest execution or full kernel integration."),
        stage="source_only",compiler_calls=0,native_calls=0,guest_calls=0)
def contract(raw):
    fixed_inputs()
    checked=validate(raw);require(checked["variant"]=="correct","ABI is for the correct subject")
    counts={name:sum(fn[name] for fn in checked["functions"])
            for name in ("blocks","assignment_operations","terminators","instructions")}
    counts["functions"]=len(checked["functions"])
    return dict(schema="heptakernel.native-linux-muladd-div-abi.v1",
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
        profile="hepta.hia.program.disjoint.v1",result="u64",
        exports={EXPORTS[0]:dict(parameters=[1,1,1,1],effects=8),
                 EXPORTS[1]:dict(parameters=[1,1,1],effects=8),
                 EXPORTS[2]:dict(parameters=[1,1,1],effects=8)},
        arguments={EXPORTS[0]:["a:u64","b:u64","c:u64","d:u64"],
                   EXPORTS[1]:["a:u64","b:u64","d:u64"],
                   EXPORTS[2]:["a:u64","b:u64","d:u64"]},
        register_words={EXPORTS[0]:4,EXPORTS[1]:3,EXPORTS[2]:3},
        argument_projection="Every argument retains all 64 bits; no low32/low8 projection.",
        contracts={
          EXPORTS[0]:dict(accepted="d>0",formula="min(floor((a*b+c)/d),2^64-1) with exact non-wrapping 128-bit numerator"),
          EXPORTS[1]:dict(accepted="d>0",formula="min(floor((a*b)/d),2^64-1)",macro_addend=0),
          EXPORTS[2]:dict(accepted="d>0",formula="min(floor((a*b+d-1)/d),2^64-1)",macro_addend="d-1 after d>0 admission")},
        rejected="d==0",invalid_result=INVALID,
        sentinel_disjoint_from_every_valid_result=False,
        result_does_not_identify_admission=True,
        original_entry_count="1 iff d>0, independently of the return value",
        exact_maximum_example=dict(export=EXPORTS[0],arguments=[MASK64,1,0,1],result=MASK64),
        saturation_example=dict(export=EXPORTS[0],arguments=[MASK64,1,1,1],result=MASK64),
        rejection_example=dict(export=EXPORTS[0],arguments=[0,0,0,0],result=MASK64),
        numerator=dict(exact_bits=128,maximum="2^128-2^64",
                       method="Four exact u32*u32 products, carry-combined high/low words, then an explicit low-word add carry."),
        division=dict(admission="d>0 and numerator_high<d",
                      saturation="numerator_high>=d returns U64MAX",
                      invariant="After k consumed low-word bits: high*2^k+prefix_k(low)=q*d+r; 0<=r<d and 0<=q<2^k.",
                      high_remainder_bit="Save r>>63 before wrapped doubling; subtract once when carry!=0 or candidate>=d.",
                      rounds=64,shift_indices="63 down to 0"),
        source_bounds=dict(functions=4,division_rounds=64,maximum_call_depth=3,
                           recursive_calls=0,word_product_count=4),
        source_binding=dict(complete_correct_template=True,complete_three_single_line_variants=True,
                            all_instructions_and_CFG_edges_bound=True,general_unrestricted_HIA_verifier=False),
        external_imports=0,buffer_arguments=0,memory_reads=0,memory_writes=0,
        reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,
                       lock=str(LOCK.relative_to(ROOT)),paths=[row[0] for row in PINS]),
        qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
        compiler_calls=0,native_calls=0,guest_calls=0,default_runtime_adopted=False,
        full_linux_acceptance="HOLD",
        scope="Ordinary generic LP64 scalar numeric adapters. d==0 is a versioned numeric refusal, not the original divide-by-zero effect. No architecture trap, BITS32, macro side-effect evaluation, buffer ABI or full-kernel claim.")

def split_words(a,b,c,drop_add_carry=False):
    """Pure Python scalar check of the limb arithmetic; never executes HIA."""
    for word in (a,b,c):
        require(type(word) is int and 0<=word<=MASK64,"Invalid arithmetic-check word")
    al,ah=a&MASK32,a>>32;bl,bh=b&MASK32,b>>32
    p00,p01,p10,p11=al*bl,al*bh,ah*bl,bh*ah
    middle=(p00>>32)+(p01&MASK32)+(p10&MASK32)
    require(middle<=3*(1<<32)-4,"Middle limb bound")
    low=((middle&MASK32)<<32)|(p00&MASK32)
    high=p11+(p01>>32)+(p10>>32)+(middle>>32)
    require(0<=high<=MASK64-1,"Product high-word bound")
    added_low=(low+c)&MASK64
    added_high=high+int(not drop_add_carry and added_low<low)
    require(0<=added_high<=MASK64,"Added high-word bound")
    return added_low,added_high
def restoring(low,high,d,drop_remainder_carry=False):
    require(0<d<=MASK64 and 0<=high<d and 0<=low<=MASK64,"Private division precondition")
    q,r=0,high;carry_rounds=0
    for shift in range(63,-1,-1):
        digit=(low>>shift)&1;carry=r>>63
        candidate=(2*r+digit)&MASK64
        takes_one=(bool(carry) and not drop_remainder_carry) or candidate>=d
        q=2*q+int(takes_one)
        r=(candidate-d)&MASK64 if takes_one else candidate
        carry_rounds+=int(bool(carry))
        if not drop_remainder_carry:
            consumed=64-shift
            prefix=(high<<consumed)|(low>>shift)
            require(prefix==q*d+r and 0<=r<d and 0<=q<(1<<consumed),
                    "Restoring prefix invariant")
    return q,carry_rounds
def arithmetic_subject(export,arguments,variant="correct"):
    require(export in EXPORTS and variant in VARIANTS,"Invalid arithmetic-check entry")
    require(len(arguments)==(4 if export==EXPORTS[0] else 3),"Wrong arithmetic-check arity")
    for word in arguments:
        require(type(word) is int and 0<=word<=MASK64,"Invalid arithmetic-check argument")
    if export==EXPORTS[0]:a,b,c,d=arguments
    else:
        a,b,d=arguments
        c=0 if export==EXPORTS[1] or variant=="roundup-drop-addend" else d-1
    if d==0:return INVALID
    low,high=split_words(a,b,c,variant=="drop-add-carry")
    if high>=d:return MASK64
    return restoring(low,high,d,variant=="drop-remainder-carry")[0]
def arithmetic_expected(export,arguments):
    if export==EXPORTS[0]:a,b,c,d=arguments
    else:
        a,b,d=arguments;c=0 if export==EXPORTS[1] else d-1
    return MASK64 if d==0 else min((a*b+c)//d,MASK64)
def integer_sanity():
    edges=(0,1,2,3,MASK32,1<<32,(1<<32)+1,(1<<63)-1,1<<63,(1<<63)+1,MASK64-1,MASK64)
    split_checks=full_checks=wrapper_checks=0
    for a,b,c in itertools.product(edges,repeat=3):
        low,high=split_words(a,b,c)
        require(((high<<64)|low)==a*b+c,"Split multiplication/addition differs from exact integer")
        split_checks+=1
        d=edges[(a+3*b+7*c)%len(edges)]
        arguments=[a,b,c,d]
        require(arithmetic_subject(EXPORTS[0],arguments)==arithmetic_expected(EXPORTS[0],arguments),
                "Pure multiply/add/divide differs from exact integer")
        full_checks+=1
    for a,b,d in itertools.product(edges,repeat=3):
        for export in EXPORTS[1:]:
            arguments=[a,b,d]
            require(arithmetic_subject(export,arguments)==arithmetic_expected(export,arguments),
                    "Pure macro adapter differs from exact integer")
            wrapper_checks+=1
    division_cases=set()
    for d in edges[1:]:
        for high in (0,min(1,d-1),d//2,d-1):
            for low in edges:
                division_cases.add((low,high,d))
    carry_rounds=0
    for low,high,d in sorted(division_cases):
        quotient,carries=restoring(low,high,d)
        require(quotient==((high<<64)|low)//d,"Pure restoring division differs from exact integer")
        carry_rounds+=carries
    require(carry_rounds>0,"No 65-bit remainder intermediate was checked")
    specifications=(
      ("drop-add-carry",EXPORTS[0],[MASK64,1,1,2],1<<63,0),
      ("drop-remainder-carry",EXPORTS[0],[MASK64,MASK64,0,MASK64],MASK64,0),
      ("roundup-drop-addend",EXPORTS[2],[1,1,2],1,0))
    witnesses=[]
    for variant,export,arguments,correct,wrong in specifications:
        require(arithmetic_expected(export,arguments)==correct,"Incorrect independent witness literal")
        require(arithmetic_subject(export,arguments)==correct,"Correct pure arithmetic witness failed")
        require(arithmetic_subject(export,arguments,variant)==wrong and correct!=wrong,
                "Single-site pure arithmetic variant was not distinguished")
        witnesses.append(dict(variant=variant,export=export,arguments=arguments,
                              correct=correct,wrong=wrong,kind="pure Python integer calculation"))
    shared_value=[
        dict(arguments=[0,0,0,0],entry_count=0,category="refusal"),
        dict(arguments=[MASK64,1,0,1],entry_count=1,category="exact maximum"),
        dict(arguments=[MASK64,1,1,1],entry_count=1,category="positive-divisor saturation")]
    for item in shared_value:
        require(arithmetic_expected(EXPORTS[0],item["arguments"])==MASK64,"Shared-result example changed")
    return dict(split_word_checks=split_checks,multiply_add_divide_checks=full_checks,
                macro_adapter_checks=wrapper_checks,private_division_checks=len(division_cases),
                private_division_remainder_carry_rounds=carry_rounds,witnesses=witnesses,
                overlapping_result_examples=shared_value,
                independent_oracle="Python unbounded integer multiplication/addition/floor division",
                HIA_interpretation=False,compiler_calls=0,native_calls=0,guest_calls=0)

def selfcheck(raw):
    checked=validate(raw);require(checked["variant"]=="correct","Wrong subject")
    variants={name:generate(name) for name in VARIANTS}
    require(len(set(variants.values()))==4,"Variant bytes are not distinct")
    contract_refusals=[]
    for name in VARIANTS[1:]:
        old,new=raw.splitlines(),variants[name].splitlines()
        require(len(old)==len(new) and sum(a!=b for a,b in zip(old,new))==1,"Variant is not one line")
        try:contract(variants[name])
        except ValueError:contract_refusals.append(name)
        else:raise ValueError("Incorrect template received a correct ABI")
    changes=[
      ("base-zero-admission-bypass",
       "  branch entry_invalid rejected() product(a,b,c,d)",
       "  branch entry_invalid product(a,b,c,d) product(a,b,c,d)"),
      ("multiply-zero-admission-bypass",
       "  branch entry_invalid rejected() multiply(a,b,d)",
       "  branch entry_invalid multiply(a,b,d) multiply(a,b,d)"),
      ("roundup-zero-admission-bypass",
       "  branch entry_invalid rejected() roundup(a,b,d)",
       "  branch entry_invalid roundup(a,b,d) roundup(a,b,d)"),
      ("saturation-equality-dropped",
       "  saturation_needed:bool = compare.ge(saturation_high,saturation_d)",
       "  saturation_needed:bool = compare.gt(saturation_high,saturation_d)"),
      ("saturation-admission-bypass",
       "  branch saturation_needed rejected() divide(saturation_low,saturation_high,saturation_d)",
       "  branch saturation_needed divide(saturation_low,saturation_high,saturation_d) divide(saturation_low,saturation_high,saturation_d)"),
      ("private-high-low-argument-swap",
       '  divide_result:u64 = call(divide_low,divide_high,divide_d) {"function":"muladd128_div_u64_v1"}',
       '  divide_result:u64 = call(divide_high,divide_low,divide_d) {"function":"muladd128_div_u64_v1"}'),
      ("initial-remainder-parameter-misbinding",
       "  jump loop(low,initial_index,initial_quotient,high,divisor)",
       "  jump loop(low,initial_index,initial_quotient,low,divisor)"),
      ("low-add-carry-equality",
       "  product_add_carry:bool = compare.gt(product_low,product_added_low)",
       "  product_add_carry:bool = compare.ge(product_low,product_added_low)"),
      ("word-limb-mask-widened",
       '  product_mask:u64 = const() {"value":4294967295}',
       '  product_mask:u64 = const() {"value":18446744073709551615}'),
      ("remainder-top-bit-misidentified",
       '  bit_63:u64 = const() {"value":63}',
       '  bit_63:u64 = const() {"value":62}'),
      ("divider-round-removed",
       '  initial_index:u64 = const() {"value":64}',
       '  initial_index:u64 = const() {"value":63}'),
      ("divider-zero-index-guard-weakened",
       "  loop_more:bool = compare.gt(loop_index,loop_zero)",
       "  loop_more:bool = compare.ge(loop_index,loop_zero)"),
      ("quotient-doubling-changed",
       "  bit_double_quotient:u64 = int.mul.wrap(bit_quotient,bit_two)",
       "  bit_double_quotient:u64 = int.add.wrap(bit_quotient,bit_two)"),
      ("typed-edge-arity-changed",
       "  jump saturation(carry_low,carry_added_high,carry_d)",
       "  jump saturation(carry_low,carry_added_high)"),
      ("function-wide-value-collision",
       "  product_a_high:u64 = int.shr.checked(product_a,product_32)",
       "  product_a_low:u64 = int.shr.checked(product_a,product_32)"),
      ("empty-operand-name",
       "  product_low:u64 = bit.or(product_low_upper,product_low_lower)",
       "  product_low:u64 = bit.or(,product_low_lower)"),
      ("boolean-u64-constant",
       '  carry_one:u64 = const() {"value":1}',
       '  carry_one:u64 = const() {"value":true}'),
      ("undeclared-helper",
       '  divide_result:u64 = call(divide_low,divide_high,divide_d) {"function":"muladd128_div_u64_v1"}',
       '  divide_result:u64 = call(divide_low,divide_high,divide_d) {"function":"unknown_divider"}'),
      ("extra-wire-line",
       "end\nfn native_linux_mul_u64_u64_div_u64_v1",
       "end\n\nfn native_linux_mul_u64_u64_div_u64_v1")]
    negatives=[]
    for label,before,after in changes:
        left,right=before.encode("ascii"),after.encode("ascii")
        require(raw.count(left)==1,"Negative-control site is not unique: "+label)
        changed=raw.replace(left,right,1)
        try:validate(changed)
        except ValueError as error:
            negatives.append(dict(label=label,rejected=True,reason=str(error),
                                  changes=[dict(before=before,after=after,count=1)],
                                  bytes=len(changed),sha256=sha(changed)))
        else:raise ValueError("Malformed source accepted: "+label)
    combined=raw;combined_changes=[]
    for name in VARIANTS[1:3]:
        before,after=MUTATIONS[name]
        require(combined.count(before.encode("ascii"))==1,"Combined change site differs")
        combined=combined.replace(before.encode("ascii"),after.encode("ascii"),1)
        combined_changes.append(dict(before=before,after=after,count=1))
    try:validate(combined)
    except ValueError as error:
        negatives.append(dict(label="two-incorrect-variants-combined",rejected=True,
                              reason=str(error),changes=combined_changes,bytes=len(combined),sha256=sha(combined)))
    else:raise ValueError("Undeclared combined template accepted")
    require(len(negatives)==20,"Wrong structural negative count")
    return dict(complete_allowed_template_count=4,functions=checked["functions"],
                template_sha256={name:sha(value) for name,value in variants.items()},
                changed_lines_per_incorrect_variant={name:1 for name in VARIANTS[1:]},
                incorrect_contract_refusals=contract_refusals,
                malformed_source_rejection_count=len(negatives),malformed_source_rejections=negatives,
                integer_sanity=integer_sanity(),
                checks_are_pure_source_file_identity_and_Python_integer_only=True,
                HIA_interpretation=False,compiler_calls=0,native_calls=0,guest_calls=0)

def write_or_require(path,raw,write):
    if write and not path.exists():
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    require(path.read_bytes()==raw,"Canonical output differs: "+str(path))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write",action="store_true")
    mode.add_argument("--check",action="store_true")
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    report_path=args.report.resolve()
    require(not report_path.exists(),"Refuse to replace a prior report")
    report=dict(schema="heptakernel.linux-muladd-div-author.v1",status="FAIL",
                base_commit=BASE_COMMIT,upstream_commit=LINUX_COMMIT,
                compiler_calls=0,native_calls=0,guest_calls=0,HIA_interpretation=False,
                default_runtime_adopted=False,full_linux_acceptance="HOLD")
    try:
        raw=generate()
        outputs=((SOURCE,raw),(ABI,encoded(contract(raw))),(LOCK,encoded(source_lock())))
        for path,value in outputs:write_or_require(path,value,args.write)
        report.update(status="PASS",exports=list(EXPORTS),source_bytes=len(raw),
                      source_sha256=sha(raw),source_git_blob=git_blob(raw),
                      abi_bytes=ABI.stat().st_size,abi_sha256=sha(ABI.read_bytes()),
                      lock_bytes=LOCK.stat().st_size,lock_sha256=sha(LOCK.read_bytes()),
                      author_sha256=sha(Path(__file__).read_bytes()),static_checks=selfcheck(raw))
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:
        report_path.parent.mkdir(parents=True,exist_ok=True)
        with report_path.open("xb") as stream:stream.write(encoded(report))
    print(json.dumps(dict(status=report["status"],source_bytes=report["source_bytes"],
                          source_sha256=report["source_sha256"],report=str(report_path),
                          report_bytes=report_path.stat().st_size,report_sha256=sha(report_path.read_bytes()),
                          malformed_source_rejections=report["static_checks"]["malformed_source_rejection_count"],
                          compiler_calls=0,native_calls=0,guest_calls=0),sort_keys=True))
if __name__=="__main__":main()
