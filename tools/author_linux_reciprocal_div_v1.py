#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author three fixed reciprocal APIs with an exact four-template acceptance set."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_reciprocal_div_v1.hepta"
ABI=ROOT/"compatibility/native-linux-reciprocal-div-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/reciprocal_div_v1_locked"
EXPORTS=("native_linux_reciprocal_value_v1","native_linux_reciprocal_divide_v1",
         "native_linux_reciprocal_value_adv_v1")
EXPORT=EXPORTS[0]
VARIANTS=("correct","basic-drop-increment","divide-drop-correction","advanced-strict-stop")
INVALID=(1<<64)-1
HIA_INVALID=INVALID
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
PINS=(
 ("lib/math/reciprocal_div.c",1513,"6cb4adbb81d27b497d91e538c46cf1359fdbb051",
  "a0e97e0360905b87dc3d7e7d50fe3c4194404724f34ad45abaa29f62ebfb7e4a"),
 ("include/linux/reciprocal_div.h",3356,"585ce89c0f336d0d5ab6895be6ccf9fe1b0a1c02",
  "617d09a170e68e5d427da8ae30860cd9f2f2504ab5265ac5050bea7f61aa6961"))
DIVIDER="reciprocal64_div_u64_v1"
FLS="reciprocal32_fls_v1"
DIVIDER_SOURCE=dict(repository="TrillionniumFoundation/HeptaKernel",commit=BASE_COMMIT,
 path="src/linux_lcm_v1.hepta",bytes=12355,
 git_blob="c7bc47060b5ddad3755ed037ff5b5e29271c920d",
 sha256="46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995")
DIVIDER_ORIGINAL_NAME="lcm_div_u64_v1"
DIVIDER_ORIGINAL_BYTES=1950
DIVIDER_ORIGINAL_SHA256="e13907012f03b3ed55ab1f82ed14df1f8c5f5c338f270dfefa90f84cdd8dac67"
MUTATIONS={
 "basic-drop-increment":(
  "  basic_incremented:u64 = int.add.wrap(basic_quotient,admitted_one)",
  "  basic_incremented:u64 = int.add.wrap(basic_quotient,admitted_zero)"),
 "divide-drop-correction":(
  "  calc_sum:u64 = int.add.wrap(calc_t,calc_correction)",
  "  calc_sum:u64 = int.add.wrap(calc_t,calc_zero)"),
 "advanced-strict-stop":(
  "  advanced_stop:bool = compare.ge(examine_lo,examine_hi)",
  "  advanced_stop:bool = compare.gt(examine_lo,examine_hi)")}
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"

def require(value,message):
    if not value:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()

def fixed_inputs():
    result={}
    for path,size,blob,digest in PINS:
        raw=(ROOT/LOCKED/path).read_bytes()
        require(len(raw)==size and sha(raw)==digest and git_blob(raw)==blob,"Pinned Linux input differs: "+path)
        result[path]=raw
    return result

def borrowed_divider():
    raw=(ROOT/DIVIDER_SOURCE["path"]).read_bytes()
    require(len(raw)==DIVIDER_SOURCE["bytes"] and sha(raw)==DIVIDER_SOURCE["sha256"] and
            git_blob(raw)==DIVIDER_SOURCE["git_blob"],"Complete borrowed source differs")
    marker=("fn "+DIVIDER_ORIGINAL_NAME+"(").encode("ascii")
    require(raw.count(marker)==1,"Borrowed declaration is not unique")
    start=raw.index(marker);end=raw.index(b"\nend\n",start)+5
    function=raw[start:end]
    require(len(function)==DIVIDER_ORIGINAL_BYTES and sha(function)==DIVIDER_ORIGINAL_SHA256,
            "Complete original private divider differs")
    return function.replace(marker,("fn "+DIVIDER+"(").encode("ascii"),1)

def template(variant="correct"):
    require(variant in VARIANTS,"Unknown variant")
    prefix=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+
            ",".join(EXPORTS)+")\n").encode("ascii")
    raw=prefix+(BASIC+DIVIDE+ADVANCED+FLS_TEXT).encode("ascii")+borrowed_divider()
    if variant!="correct":
        before,after=(x.encode("ascii") for x in MUTATIONS[variant])
        require(raw.count(before)==1,"Mutation no longer identifies exactly one site")
        raw=raw.replace(before,after,1)
    return raw

BASIC="fn native_linux_reciprocal_value_v1(raw_d:u64) -> (u64) effects(trap) entry(start)\nblock start(raw_d:u64)\n  entry_mask:u64 = const() {\"value\":4294967295}\n  entry_zero:u64 = const() {\"value\":0}\n  basic_d:u64 = bit.and(raw_d,entry_mask)\n  basic_invalid:bool = compare.eq(basic_d,entry_zero)\n  branch basic_invalid invalid() admitted(basic_d)\nblock admitted(admitted_d:u64)\n  admitted_one:u64 = const() {\"value\":1}\n  admitted_zero:u64 = const() {\"value\":0}\n  admitted_mask:u64 = const() {\"value\":4294967295}\n  basic_scale:u64 = const() {\"value\":4294967296}\n  basic_minus_one:u64 = int.sub.wrap(admitted_d,admitted_one)\n  basic_l:u64 = call(basic_minus_one) {\"function\":\"reciprocal32_fls_v1\"}\n  basic_power:u64 = int.shl.checked(admitted_one,basic_l)\n  basic_delta:u64 = int.sub.wrap(basic_power,admitted_d)\n  basic_numerator:u64 = int.mul.wrap(basic_scale,basic_delta)\n  basic_quotient:u64 = call(basic_numerator,admitted_d) {\"function\":\"reciprocal64_div_u64_v1\"}\n  basic_incremented:u64 = int.add.wrap(basic_quotient,admitted_one)\n  basic_m:u64 = bit.and(basic_incremented,admitted_mask)\n  basic_zero_l:bool = compare.eq(basic_l,admitted_zero)\n  branch basic_zero_l pack_zero(basic_m) pack_nonzero(basic_m,basic_l)\nblock pack_zero(zero_m:u64)\n  ret(zero_m)\nblock pack_nonzero(nonzero_m:u64,nonzero_l:u64)\n  nonzero_one:u64 = const() {\"value\":1}\n  nonzero_32:u64 = const() {\"value\":32}\n  nonzero_40:u64 = const() {\"value\":40}\n  nonzero_sh2:u64 = int.sub.wrap(nonzero_l,nonzero_one)\n  nonzero_sh1_word:u64 = int.shl.checked(nonzero_one,nonzero_32)\n  nonzero_sh2_word:u64 = int.shl.checked(nonzero_sh2,nonzero_40)\n  nonzero_first:u64 = bit.or(nonzero_m,nonzero_sh1_word)\n  nonzero_result:u64 = bit.or(nonzero_first,nonzero_sh2_word)\n  ret(nonzero_result)\nblock invalid()\n  invalid_result:u64 = const() {\"value\":18446744073709551615}\n  ret(invalid_result)\nend\n"
DIVIDE="fn native_linux_reciprocal_divide_v1(raw_a:u64,packed:u64) -> (u64) effects(trap) entry(start)\nblock start(raw_a:u64,packed:u64)\n  entry_48:u64 = const() {\"value\":48}\n  entry_zero:u64 = const() {\"value\":0}\n  entry_high:u64 = int.shr.checked(packed,entry_48)\n  entry_invalid:bool = compare.gt(entry_high,entry_zero)\n  branch entry_invalid invalid() shifts(raw_a,packed)\nblock shifts(shift_a:u64,shift_packed:u64)\n  shift_32:u64 = const() {\"value\":32}\n  shift_40:u64 = const() {\"value\":40}\n  shift_mask:u64 = const() {\"value\":255}\n  shift_first_word:u64 = int.shr.checked(shift_packed,shift_32)\n  shift_second_word:u64 = int.shr.checked(shift_packed,shift_40)\n  shift_first:u64 = bit.and(shift_first_word,shift_mask)\n  shift_second:u64 = bit.and(shift_second_word,shift_mask)\n  shift_first_invalid:bool = compare.ge(shift_first,shift_32)\n  branch shift_first_invalid invalid() check_second(shift_a,shift_packed,shift_first,shift_second)\nblock check_second(second_a:u64,second_packed:u64,second_sh1:u64,second_sh2:u64)\n  second_32:u64 = const() {\"value\":32}\n  second_invalid:bool = compare.ge(second_sh2,second_32)\n  branch second_invalid invalid() calculate(second_a,second_packed,second_sh1,second_sh2)\nblock calculate(calc_a:u64,calc_packed:u64,calc_sh1:u64,calc_sh2:u64)\n  calc_mask:u64 = const() {\"value\":4294967295}\n  calc_32:u64 = const() {\"value\":32}\n  calc_zero:u64 = const() {\"value\":0}\n  calc_dividend:u64 = bit.and(calc_a,calc_mask)\n  calc_m:u64 = bit.and(calc_packed,calc_mask)\n  calc_product:u64 = int.mul.wrap(calc_dividend,calc_m)\n  calc_t:u64 = int.shr.checked(calc_product,calc_32)\n  calc_difference:u64 = int.sub.wrap(calc_dividend,calc_t)\n  calc_difference32:u64 = bit.and(calc_difference,calc_mask)\n  calc_correction:u64 = int.shr.checked(calc_difference32,calc_sh1)\n  calc_sum:u64 = int.add.wrap(calc_t,calc_correction)\n  calc_sum32:u64 = bit.and(calc_sum,calc_mask)\n  calc_result:u64 = int.shr.checked(calc_sum32,calc_sh2)\n  ret(calc_result)\nblock invalid()\n  invalid_result:u64 = const() {\"value\":18446744073709551615}\n  ret(invalid_result)\nend\n"
ADVANCED="fn native_linux_reciprocal_value_adv_v1(raw_d:u64,raw_prec:u64) -> (u64) effects(trap) entry(start)\nblock start(raw_d:u64,raw_prec:u64)\n  entry_mask:u64 = const() {\"value\":4294967295}\n  entry_byte_mask:u64 = const() {\"value\":255}\n  entry_zero:u64 = const() {\"value\":0}\n  advanced_d:u64 = bit.and(raw_d,entry_mask)\n  advanced_prec:u64 = bit.and(raw_prec,entry_byte_mask)\n  advanced_zero:bool = compare.eq(advanced_d,entry_zero)\n  branch advanced_zero invalid() upper(advanced_d,advanced_prec)\nblock upper(upper_d:u64,upper_prec:u64)\n  upper_limit:u64 = const() {\"value\":2147483648}\n  upper_invalid:bool = compare.gt(upper_d,upper_limit)\n  branch upper_invalid invalid() normalized(upper_d,upper_prec)\nblock normalized(normal_d:u64,normal_prec:u64)\n  normal_one:u64 = const() {\"value\":1}\n  normal_32:u64 = const() {\"value\":32}\n  normal_minus_one:u64 = int.sub.wrap(normal_d,normal_one)\n  normal_l:u64 = call(normal_minus_one) {\"function\":\"reciprocal32_fls_v1\"}\n  normal_exponent:u64 = int.add.wrap(normal_32,normal_l)\n  normal_invalid:bool = compare.gt(normal_prec,normal_exponent)\n  branch normal_invalid invalid() calculate(normal_d,normal_prec,normal_l,normal_exponent)\nblock calculate(calc_d:u64,calc_prec:u64,calc_l:u64,calc_exponent:u64)\n  calc_one:u64 = const() {\"value\":1}\n  calc_power:u64 = int.shl.checked(calc_one,calc_exponent)\n  calc_low:u64 = call(calc_power,calc_d) {\"function\":\"reciprocal64_div_u64_v1\"}\n  calc_extra_exponent:u64 = int.sub.wrap(calc_exponent,calc_prec)\n  calc_extra:u64 = int.shl.checked(calc_one,calc_extra_exponent)\n  calc_high_numerator:u64 = int.add.wrap(calc_power,calc_extra)\n  calc_high:u64 = call(calc_high_numerator,calc_d) {\"function\":\"reciprocal64_div_u64_v1\"}\n  jump reduce(calc_low,calc_high,calc_l,calc_l)\nblock reduce(reduce_low:u64,reduce_high:u64,reduce_shift:u64,reduce_exp:u64)\n  reduce_zero:u64 = const() {\"value\":0}\n  reduce_done:bool = compare.eq(reduce_shift,reduce_zero)\n  branch reduce_done pack(reduce_high,reduce_shift,reduce_exp) examine(reduce_low,reduce_high,reduce_shift,reduce_exp)\nblock examine(examine_low:u64,examine_high:u64,examine_shift:u64,examine_exp:u64)\n  examine_one:u64 = const() {\"value\":1}\n  examine_lo:u64 = int.shr.checked(examine_low,examine_one)\n  examine_hi:u64 = int.shr.checked(examine_high,examine_one)\n  advanced_stop:bool = compare.ge(examine_lo,examine_hi)\n  branch advanced_stop pack(examine_high,examine_shift,examine_exp) advance(examine_lo,examine_hi,examine_shift,examine_exp)\nblock advance(advance_low:u64,advance_high:u64,advance_shift:u64,advance_exp:u64)\n  advance_one:u64 = const() {\"value\":1}\n  advance_next_shift:u64 = int.sub.wrap(advance_shift,advance_one)\n  jump reduce(advance_low,advance_high,advance_next_shift,advance_exp)\nblock pack(pack_high:u64,pack_shift:u64,pack_exp:u64)\n  pack_mask:u64 = const() {\"value\":4294967295}\n  pack_32:u64 = const() {\"value\":32}\n  pack_40:u64 = const() {\"value\":40}\n  pack_m:u64 = bit.and(pack_high,pack_mask)\n  pack_shift_word:u64 = int.shl.checked(pack_shift,pack_32)\n  pack_exp_word:u64 = int.shl.checked(pack_exp,pack_40)\n  pack_first:u64 = bit.or(pack_m,pack_shift_word)\n  pack_base:u64 = bit.or(pack_first,pack_exp_word)\n  pack_wide:bool = compare.gt(pack_high,pack_mask)\n  branch pack_wide wide(pack_base) done(pack_base)\nblock wide(wide_base:u64)\n  wide_bit:u64 = const() {\"value\":281474976710656}\n  wide_result:u64 = bit.or(wide_base,wide_bit)\n  ret(wide_result)\nblock done(done_result:u64)\n  ret(done_result)\nblock invalid()\n  invalid_result:u64 = const() {\"value\":18446744073709551615}\n  ret(invalid_result)\nend\n"
FLS_TEXT="fn reciprocal32_fls_v1(value:u64) -> (u64) effects(trap) entry(start)\nblock start(value:u64)\n  input_mask:u64 = const() {\"value\":4294967295}\n  input_zero:u64 = const() {\"value\":0}\n  input_word:u64 = bit.and(value,input_mask)\n  jump loop(input_word,input_zero)\nblock loop(loop_word:u64,loop_count:u64)\n  loop_zero:u64 = const() {\"value\":0}\n  loop_done:bool = compare.eq(loop_word,loop_zero)\n  branch loop_done done(loop_count) next_bit(loop_word,loop_count)\nblock next_bit(next_word:u64,next_count:u64)\n  next_one:u64 = const() {\"value\":1}\n  next_value:u64 = int.shr.checked(next_word,next_one)\n  next_result:u64 = int.add.wrap(next_count,next_one)\n  jump loop(next_value,next_result)\nblock done(fls_result:u64)\n  ret(fls_result)\nend\n"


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
                         instructions=0,edges=[],calls=[])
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
            block["terminated"]=True;continue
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
        block["terminated"]=True
    require(current is None and functions,"Unclosed or missing function")
    by_name={fn["name"]:fn for fn in functions}
    require(set(by_name)==set((*EXPORTS,FLS,DIVIDER)),"Wrong function set")
    for fn in functions:
        for edge in fn["edges"]:
            require(edge["target"] in fn["blocks"],"Unknown block target")
            require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],
                    "Wrong edge arity or types")
        for call in fn["calls"]:
            require(call["callee"] in by_name,"Unknown internal callee")
            require(call["types"]==[kind for _,kind in by_name[call["callee"]]["parameters"]],
                    "Wrong internal call arity or types")
    expected={EXPORTS[0]:1,EXPORTS[1]:2,EXPORTS[2]:2,FLS:1,DIVIDER:2}
    for name,arity in expected.items():
        require([kind for _,kind in by_name[name]["parameters"]]==["u64"]*arity,"Wrong scalar signature")
    return [dict(name=fn["name"],blocks=len(fn["blocks"]),instructions=fn["instructions"],
                 definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),
                 typed_internal_calls=len(fn["calls"]),
                 callees=sorted({call["callee"] for call in fn["calls"]}),
                 function_wide_definitions_unique=True,block_local_operands_typed=True)
            for fn in functions]

def validate(raw):
    """Accept only the full correct bytes or one of three exact single-line changes."""
    require(type(raw) is bytes,"Exact source bytes are required")
    choices={template(name):name for name in VARIANTS}
    require(len(choices)==4,"Template variants are not distinct")
    require(raw in choices,"Source differs from all four complete declared templates")
    return dict(variant=choices[raw],functions=parse_structure(raw),
                complete_template_binding=True,all_CFG_instructions_and_edges_bound=True,
                external_imports=0,target_memory_reads=0,target_memory_writes=0)

def generate(variant="correct"):
    fixed_inputs();raw=template(variant);validate(raw)
    return raw


def borrowed_record():
    copied=borrowed_divider()
    return dict(source=DIVIDER_SOURCE,original_function=DIVIDER_ORIGINAL_NAME,
                original_function_bytes=DIVIDER_ORIGINAL_BYTES,original_function_sha256=DIVIDER_ORIGINAL_SHA256,
                copied_function=DIVIDER,copied_function_bytes=len(copied),copied_function_sha256=sha(copied),
                change="Only the declaration name differs; every other byte is unchanged.")

def source_lock():
    originals=fixed_inputs()
    return dict(schema="heptakernel.linux-reciprocal-div-source-lock.v1",
        repository="gregkh/linux",commit=LINUX_COMMIT,
        files=[dict(upstream_path=path,local_path=LOCKED+"/"+path,bytes=size,git_blob=blob,sha256=digest,
                    url="https://github.com/gregkh/linux/blob/"+LINUX_COMMIT+"/"+path)
               for path,size,blob,digest in PINS],
        reference_originals=["lib/math/reciprocal_div.c","include/linux/reciprocal_div.h"],
        compiled_originals=[],original_source_modifications=[],borrowed_hia_divider=borrowed_record(),
        host_environment_required=dict(CHAR_BIT=8,u8_bits=8,u32_bits=32,u64_bits=64,
                                       unsigned_int_bits=32,unsigned_long_long_bits=64),
        host_reference_contract=dict(
            originals="Compile the unchanged C once and the unchanged reciprocal header, under explicitly retained host shims.",
            do_div="Use the 64-bit Linux do_div semantics: update the u64 dividend to its quotient and return its u32 remainder; evaluate the u32 base once.",
            fls="generic_fls on unsigned int: zero maps to zero; otherwise the 1-based highest set bit.",
            min_max="For this C file l is int in [0,32]; min(l,1) and max(l-1,0) retain signed int comparisons and single evaluation.",
            warning="The valid advanced domain has l<=31, so the WARN request count is zero. Never enter the original function on l==32 or an invalid shift exponent.",
            packing="Read assigned struct members individually and pack explicitly; do not reinterpret struct storage or padding.",
            rejected_inputs="Return the numeric adapter sentinel without invoking an original routine whose C operations would be undefined."),
        stage="source_only",compiler_calls=0,native_calls=0,guest_calls=0)

def contract(raw):
    checked=validate(raw);require(checked["variant"]=="correct","ABI is for the correct subject")
    counts=dict(functions=len(checked["functions"]),
                blocks=sum(fn["blocks"] for fn in checked["functions"]),
                instructions=sum(fn["instructions"] for fn in checked["functions"]))
    return dict(schema="heptakernel.native-linux-reciprocal-div-abi.v1",
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
        profile="hepta.hia.program.disjoint.v1",result="u64",invalid_result=INVALID,
        exports={EXPORTS[0]:dict(parameters=[1],effects=8),
                 EXPORTS[1]:dict(parameters=[1,1],effects=8),
                 EXPORTS[2]:dict(parameters=[1,1],effects=8)},
        register_words={EXPORTS[0]:1,EXPORTS[1]:2,EXPORTS[2]:2},
        arguments={EXPORTS[0]:["raw_d:u64"],EXPORTS[1]:["raw_a:u64","packed:u64"],
                   EXPORTS[2]:["raw_d:u64","raw_prec:u64"]},
        contracts={
            EXPORTS[0]:dict(projection="d=raw_d & 0xffffffff",
                accepted="1 <= d <= 0xffffffff",rejected="d == 0",
                formula="l=fls(d-1); m=low32(floor((2^32*(2^l-d))/d)+1); sh1=min(l,1); sh2=max(l-1,0)",
                result="m | (sh1<<32) | (sh2<<40)"),
            EXPORTS[1]:dict(projection="a=raw_a & 0xffffffff; m=low32(packed); sh1=(packed>>32)&255; sh2=(packed>>40)&255",
                accepted="packed>>48 == 0 and sh1 < 32 and sh2 < 32",
                manually_supplied_defined_records_accepted=True,
                formula="t=high32(a*m); result=low32(t+(low32(a-t)>>sh1))>>sh2",
                result="u32 zero-extended to u64"),
            EXPORTS[2]:dict(projection="d=raw_d & 0xffffffff; p=raw_prec & 255",
                accepted="1 <= d <= 2^31 and p <= 32+fls(d-1)",
                original_variables="l=fls(d-1); post_shift=l; mlow=floor(2^(32+l)/d); mhigh=floor(wrap64(2^(32+l)+2^(32+l-p))/d)",
                halving="While post_shift>0, break when (mlow>>1)>=(mhigh>>1); otherwise halve both and decrement post_shift.",
                result="low32(mhigh) | (post_shift<<32) | (l<<40) | ((mhigh>0xffffffff)<<48)",
                legal_precision_zero_wrap="When l=31,p=0, the original unsigned-u64 sum wraps to zero. No u128 substitution.",
                warning_requests_on_admitted_inputs=0)},
        output_fields={
            "basic":[dict(name="m",lsb=0,width=32),dict(name="sh1",lsb=32,width=8),dict(name="sh2",lsb=40,width=8)],
            "advanced":[dict(name="m",lsb=0,width=32),dict(name="sh",lsb=32,width=8),
                        dict(name="exp",lsb=40,width=8),dict(name="is_wide_m",lsb=48,width=1)]},
        rejected_inputs_return_before_invalid_operations=True,
        sentinel_disjoint_from_every_valid_result=True,
        source_binding=dict(complete_correct_template=True,
                            complete_three_single_line_variants=True,
                            all_instructions_and_CFG_edges_bound=True,
                            general_unrestricted_HIA_verifier=False),
        borrowed_divider=borrowed_record(),
        source_bounds=dict(fls_rounds=32,division_rounds_per_call=64,advanced_halving_rounds=31,
                           basic_private_division_calls=1,advanced_private_division_calls=2,
                           maximum_call_depth=2,recursive_calls=0),
        shift_safety=dict(basic_power_exponent="l in [0,32]",
                          advanced_power_exponents="32+l and 32+l-p both in [0,63] after admission",
                          supplied_record_shifts="sh1/sh2 checked below32",
                          divider_bit_index="63 down to0",packing_constants=[32,40,48]),
        external_imports=0,buffer_arguments=0,memory_reads=0,memory_writes=0,
        reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,
                       lock=str(LOCK.relative_to(ROOT)),paths=[row[0] for row in PINS]),
        qualification_variants=list(VARIANTS[1:]),
        qualification_stage="source_only",compiler_calls=0,native_calls=0,guest_calls=0,
        default_runtime_adopted=False,full_linux_acceptance="HOLD",
        scope="Ordinary pure scalar numeric adapters. No kernel WARN logging, arbitrary struct storage/padding ABI, device integration, guest execution or default runtime adoption.")


def selfcheck(raw):
    checked=validate(raw);require(checked["variant"]=="correct","Wrong subject")
    all_variants={name:generate(name) for name in VARIANTS}
    hashes={name:sha(value) for name,value in all_variants.items()}
    require(len(set(hashes.values()))==4,"Variants are not byte-distinct")
    for name in VARIANTS[1:]:
        old,new=raw.splitlines(),all_variants[name].splitlines()
        require(len(old)==len(new) and sum(a!=b for a,b in zip(old,new))==1,
                "Incorrect implementation must change exactly one line")
    changes=[
        ("basic-zero-admission-bypass",
         "  branch basic_invalid invalid() admitted(basic_d)",
         "  branch basic_invalid admitted(basic_d) admitted(basic_d)"),
        ("basic-zero-divisor-call",
         '  basic_quotient:u64 = call(basic_numerator,admitted_d) {"function":"reciprocal64_div_u64_v1"}',
         '  basic_quotient:u64 = call(basic_numerator,admitted_zero) {"function":"reciprocal64_div_u64_v1"}'),
        ("record-reserved-bits-admission-bypass",
         "  branch entry_invalid invalid() shifts(raw_a,packed)",
         "  branch entry_invalid shifts(raw_a,packed) shifts(raw_a,packed)"),
        ("record-shift-bound-weakened",
         '  second_32:u64 = const() {"value":32}',
         '  second_32:u64 = const() {"value":33}'),
        ("advanced-zero-admission-bypass",
         "  branch advanced_zero invalid() upper(advanced_d,advanced_prec)",
         "  branch advanced_zero upper(advanced_d,advanced_prec) upper(advanced_d,advanced_prec)"),
        ("advanced-l32-admission",
         '  upper_limit:u64 = const() {"value":2147483648}',
         '  upper_limit:u64 = const() {"value":4294967295}'),
        ("advanced-precision-admission-bypass",
         "  branch normal_invalid invalid() calculate(normal_d,normal_prec,normal_l,normal_exponent)",
         "  branch normal_invalid calculate(normal_d,normal_prec,normal_l,normal_exponent) calculate(normal_d,normal_prec,normal_l,normal_exponent)"),
        ("advanced-u64-sum-changed",
         "  calc_high_numerator:u64 = int.add.wrap(calc_power,calc_extra)",
         "  calc_high_numerator:u64 = int.sub.wrap(calc_power,calc_extra)"),
        ("basic-high-word-projection-removed",
         "  basic_d:u64 = bit.and(raw_d,entry_mask)",
         "  basic_d:u64 = int.add.wrap(raw_d,entry_zero)"),
        ("advanced-precision-byte-projection-removed",
         "  advanced_prec:u64 = bit.and(raw_prec,entry_byte_mask)",
         "  advanced_prec:u64 = int.add.wrap(raw_prec,entry_zero)"),
        ("borrowed-divider-round-removed",
         '  bit_count:u64 = const() {"value":64}',
         '  bit_count:u64 = const() {"value":63}'),
        ("function-wide-name-collision",
         '  admitted_zero:u64 = const() {"value":0}',
         '  admitted_one:u64 = const() {"value":0}'),
        ("typed-edge-arity-changed",
         "  branch basic_invalid invalid() admitted(basic_d)",
         "  branch basic_invalid invalid(basic_d) admitted(basic_d)"),
        ("undeclared-internal-call",
         '  basic_l:u64 = call(basic_minus_one) {"function":"reciprocal32_fls_v1"}',
         '  basic_l:u64 = call(basic_minus_one) {"function":"missing_fls"}'),
        ("wire-extra-empty-line",
         "end\nfn native_linux_reciprocal_divide_v1",
         "end\n\nfn native_linux_reciprocal_divide_v1"),
    ]
    controls=[]
    for label,before,after in changes:
        left,right=before.encode("ascii"),after.encode("ascii")
        require(raw.count(left)==1,"Malformed control site is not unique")
        corrupted=raw.replace(left,right,1)
        try:validate(corrupted)
        except ValueError as error:
            controls.append(dict(label=label,rejected=True,reason=str(error),
                                 exact_changes=[dict(before=before,after=after,count=1)],
                                 bytes=len(corrupted),sha256=sha(corrupted)))
        else:raise ValueError("Malformed source accepted: "+label)
    combined=raw;combined_changes=[]
    for name in VARIANTS[1:3]:
        before,after=MUTATIONS[name]
        require(combined.count(before.encode("ascii"))==1,"Combined mutation site changed")
        combined=combined.replace(before.encode("ascii"),after.encode("ascii"),1)
        combined_changes.append(dict(before=before,after=after,count=1))
    try:validate(combined)
    except ValueError as error:
        controls.append(dict(label="two-incorrect-variants-combined",rejected=True,
                             reason=str(error),exact_changes=combined_changes,
                             bytes=len(combined),sha256=sha(combined)))
    else:raise ValueError("Combined undeclared template was accepted")
    return dict(complete_allowed_template_count=4,template_sha256=hashes,
                changed_lines_per_incorrect_variant={name:1 for name in VARIANTS[1:]},
                functions=checked["functions"],malformed_source_rejections=controls,
                malformed_source_rejection_count=len(controls),
                negative_inputs_reconstruct_from_frozen_correct_source=True,
                parsed_block_count=sum(fn["blocks"] for fn in checked["functions"]),
                checks_are_pure_source_and_file_identity_only=True,
                compiler_calls=0,native_calls=0,guest_calls=0,
                declared_witnesses=[
                    dict(variant=VARIANTS[1],export=EXPORTS[0],arguments=[3]),
                    dict(variant=VARIANTS[2],export=EXPORTS[1],
                         arguments=[3,1431655766+(1<<32)+(1<<40)]),
                    dict(variant=VARIANTS[3],export=EXPORTS[2],arguments=[3,32])],
                witnesses_executed_here=False)

def canonical_json(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode("utf-8")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    require(args.write!=args.check,"Choose exactly one of --write/--check")
    require(not args.report.exists(),"A fresh report path is required")
    args.report.parent.mkdir(parents=True,exist_ok=True)
    result=dict(schema="heptakernel.linux-reciprocal-div-author.v1",status="FAIL",
                compiler_calls=0,native_calls=0,guest_calls=0,default_runtime_adopted=False)
    try:
        raw=generate();checks=selfcheck(raw)
        abi,lock=canonical_json(contract(raw)),canonical_json(source_lock())
        outputs=((SOURCE,raw),(ABI,abi),(LOCK,lock))
        if args.write:
            require(not any(path.exists() for path,_ in outputs),"Generated destinations must be absent")
            for path,data in outputs:
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open("xb") as stream:stream.write(data)
        require(all(path.read_bytes()==data for path,data in outputs),"Generated file bytes differ")
        result.update(status="PASS",base_commit=BASE_COMMIT,source_bytes=len(raw),
            source_sha256=sha(raw),source_git_blob=git_blob(raw),abi_bytes=len(abi),abi_sha256=sha(abi),
            lock_bytes=len(lock),lock_sha256=sha(lock),author_sha256=sha(Path(__file__).read_bytes()),
            exports=list(EXPORTS),static_checks=checks,full_linux_acceptance="HOLD")
    except BaseException as error:
        result["error"]=repr(error);raise
    finally:
        with args.report.open("xb") as stream:stream.write(canonical_json(result))
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
