# SPDX-License-Identifier: GPL-2.0-only
"""Independent exact-integer oracle for bounded scaled-decimal string adapters.

Original test rows are parsed as data. No original test, C function, HIA source
or native target is executed by this module.
"""
from __future__ import annotations
import ast
from collections import Counter
from fractions import Fraction
import hashlib
from pathlib import Path
import random
import re

ROOT=Path(__file__).resolve().parents[1]
LOCKED=ROOT/"tests/linux_reference/kstrtodec64_v1_locked"
UNSIGNED="native_linux_kstrtoudec64_v1"
SIGNED="native_linux_kstrtodec64_v1"
EXPORTS=(UNSIGNED,SIGNED)
VARIANTS=("drop-fraction","retain-scale-high32","reject-int64-min")
MASK64=(1<<64)-1
MASK32=(1<<32)-1
SIGN=1<<63
EINVAL=(-22)&MASK64
ERANGE=(-34)&MASK64
SOURCE_SHA256="b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
TEST_SHA256="44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab"
BASE_FIELDS={"id","family","export","captured_hex","raw_scale","initial_output_hex"}
CONTROL_FIELDS={"variant","wrong_return_code","wrong_output_hex"}

def validate(export,captured,raw_scale,initial_output):
    if export not in EXPORTS or type(captured) is not bytes or type(initial_output) is not bytes:
        raise ValueError("Known export and exact complete byte roots required")
    if type(raw_scale) is not int or not 0<=raw_scale<=MASK64:
        raise ValueError("Full raw scale must be an exact u64")

def unpack_case(case):
    if type(case) is not dict or set(case) not in (BASE_FIELDS,BASE_FIELDS|CONTROL_FIELDS):
        raise ValueError("Unexpected case fields")
    if not all(type(case[name]) is str and case[name] for name in ("id","family")):
        raise ValueError("Nonempty exact case labels required")
    buffers=[]
    for field in ("captured_hex","initial_output_hex"):
        value=case[field]
        if type(value) is not str:raise ValueError("Canonical full-buffer hex required")
        try:raw=bytes.fromhex(value)
        except ValueError as error:raise ValueError("Invalid buffer hex") from error
        if raw.hex()!=value:raise ValueError("Noncanonical buffer hex")
        buffers.append(raw)
    validate(case["export"],buffers[0],case["raw_scale"],buffers[1])
    if "variant" in case:
        if case["variant"] not in VARIANTS:raise ValueError("Unknown incorrect variant")
        if type(case["wrong_return_code"]) is not int or not 0<=case["wrong_return_code"]<=MASK64:
            raise ValueError("Exact incorrect status required")
        value=case["wrong_output_hex"]
        if type(value) is not str or bytes.fromhex(value).hex()!=value:
            raise ValueError("Canonical incorrect output required")
    return buffers[0],case["raw_scale"],buffers[1]

def admitted(captured,initial_output):
    return len(initial_output)==8 and 1<=len(captured)<=4096 and b"\0" in captured

def original_entries(case):
    captured,_,initial=unpack_case(case)
    return int(admitted(captured,initial))

def decimal_segments(text,scale,signed):
    """Whole decimal segments and unbounded integers, with original error order."""
    negative=signed and text.startswith(b"-")
    if negative:text=text[1:]
    elif text.startswith(b"+"):text=text[1:]
    integer_digits=re.match(rb"[0-9]*",text).group()
    integer=int(integer_digits or b"0",10)
    if integer>MASK64:return ERANGE,None,"integer-overflow"
    rest=text[len(integer_digits):]
    if rest.startswith(b"."):rest=rest[1:]
    fractional_digits=re.match(rb"[0-9]*",rest).group()
    retained=fractional_digits[:scale]
    accumulated=integer*(10**len(retained))+int(retained or b"0",10)
    if accumulated>MASK64:return ERANGE,None,"retained-fraction-overflow"
    if not integer_digits and not retained and not fractional_digits:
        return EINVAL,None,"no-decimal-digit"
    tail=rest[len(fractional_digits):]
    if tail not in (b"",b"\n"):return EINVAL,None,"truncated-tail-syntax"
    padding=scale-len(retained)
    if accumulated:
        if padding>19:return ERANGE,None,"padding-overflow"
        accumulated*=10**padding
        if accumulated>MASK64:return ERANGE,None,"padding-overflow"
    if signed and accumulated>(SIGN if negative else SIGN-1):
        return ERANGE,None,"signed-range"
    value=(-accumulated if negative else accumulated)&MASK64
    return 0,value,"success"

def model(export,captured,raw_scale,initial_output):
    validate(export,captured,raw_scale,initial_output)
    if not admitted(captured,initial_output):
        return dict(return_code=EINVAL,output_hex=initial_output.hex(),original_entries=0)
    text=captured.split(b"\0",1)[0]
    status,value,_=decimal_segments(text,raw_scale&MASK32,export==SIGNED)
    output=initial_output if status else value.to_bytes(8,"little")
    return dict(return_code=status,output_hex=output.hex(),original_entries=1)

def expected(case):
    captured,scale,initial=unpack_case(case)
    return model(case["export"],captured,scale,initial)

def classification(case):
    captured,scale,initial=unpack_case(case)
    if len(initial)!=8:return "refused-output-shape"
    if not 1<=len(captured)<=4096:return "refused-capture-shape"
    if b"\0" not in captured:return "refused-missing-NUL"
    return decimal_segments(captured.split(b"\0",1)[0],scale&MASK32,case["export"]==SIGNED)[2]

def kunit_vectors():
    """Extract the four pinned decimal arrays; their original tests are not run."""
    raw=(LOCKED/"lib/test-kstrtox.c").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=TEST_SHA256:raise ValueError("Original test bytes changed")
    source=raw.decode("ascii")
    configs=(
        ("kstrtoudec64","test_udec64_ok",43,True,UNSIGNED),
        ("kstrtoudec64","test_udec64_fail",17,False,UNSIGNED),
        ("kstrtodec64","test_dec64_ok",33,True,SIGNED),
        ("kstrtodec64","test_dec64_fail",15,False,SIGNED),
    )
    result=[]
    for function,array,count,success,export in configs:
        begin=source.index("static void __init test_"+function+("_ok" if success else "_fail")+"(void)")
        end=source.index("\n}\n",begin)
        function_body=source[begin:end]
        array_begin=function_body.index(" = {")+len(" = {")
        array_end=function_body.index("\n\t};",array_begin)
        content=function_body[array_begin:array_end]
        content=re.sub(r"/\*.*?\*/",lambda m:"".join("\n" if c=="\n" else " " for c in m.group()),content,flags=re.S)
        pattern=re.compile(r'\s*\{\s*("(?:\\.|[^"\\])*")\s*,\s*(\d+)\s*(?:,\s*([A-Z_]+|[-+]?\d+(?:ULL|LL|UL|L|U)?))?\s*\}\s*,')
        cursor=0;rows=[]
        for match in pattern.finditer(content):
            if content[cursor:match.start()].strip():raise ValueError("Unparsed original C test text")
            literal,scale,expression=match.groups()
            value=ast.literal_eval(literal)
            if type(value) is not str:raise ValueError("Unsupported original C string")
            text=value.encode("ascii")
            constants={"ULLONG_MAX":MASK64,"LLONG_MAX":SIGN-1,"LLONG_MIN":-SIGN}
            if success:
                if expression is None:raise ValueError("Missing original expected value")
                expected_value=constants[expression] if expression in constants else int(re.sub(r"[UL]+$","",expression),10)
            else:
                if expression is not None:raise ValueError("Original failure row unexpectedly has an errno")
                expected_value=None
            row_start=begin+array_begin+match.start()+match.group().index("{")
            rows.append(dict(array=array,index=len(rows),original_function=function,export=export,
                             string_literal=literal,captured_hex=(text+b"\0").hex(),raw_scale=int(scale),
                             expected_literal=expression,expected_value=expected_value,
                             expected_return="zero" if success else "negative",
                             source_line=source.count("\n",0,row_start)+1))
            cursor=match.end()
        if content[cursor:].strip() or len(rows)!=count:raise ValueError("Incomplete original decimal test extraction")
        result.extend(rows)
    if len(result)!=108:raise ValueError("Wrong original decimal row count")
    return result

def literals():
    """Independently specified values and error-priority witnesses."""
    U,S=UNSIGNED,SIGNED;I,R=EINVAL,ERANGE
    return [
        (U,b"0\0",MASK32,0,0),(S,b"-0.0\0",MASK64,0,0),
        (U,b".5\0",0,0,0),(S,b"-.5\0",0,0,0),
        (U,b".\0",0,I,None),(S,b"-.\0",MASK32,I,None),
        (U,b"1.\0",0,0,1),(U,b"1.\0",1,0,10),
        (U,b"+.5\0",1,0,5),(S,b"-.5\0",1,0,(-5)&MASK64),
        (U,b"18446744073709551615\0",0,0,MASK64),
        (U,b"18446744073709551616x\0",0,R,None),
        (U,b"18446744073709551615.0x\0",1,R,None),
        (U,b"18446744073709551615.0x\0",0,I,None),
        (U,b"1844674407370955161.6x\0",1,R,None),
        (U,b"2x\0",19,I,None),(U,b"2\0",19,R,None),
        (U,b"1\0",19,0,10**19),(U,b"1\0",20,R,None),
        (U,b"0.00000000000000000001\0",20,0,1),
        (U,b"0.1\0",20,0,10**19),(S,b"0.1\0",20,R,None),
        (U,b"1.5\0",1,0,15),(U,b"1\0",(1<<32)+1,0,10),
        (U,b"1\0\xffinvalid",0,0,1),
        (U,b"\0ignored",0,I,None),
        (U,b"1\n\0",0,0,1),(U,b"1\n\n\0",0,I,None),
        (U,b"1\r\n\0",0,I,None),(U,b" 1\0",0,I,None),
        (U,b"++1\0",0,I,None),(S,b"-+1\0",0,I,None),
        (U,b"-0\0",0,I,None),(S,b"+-1\0",0,I,None),
        (S,b"9223372036854775807\0",0,0,SIGN-1),
        (S,b"-9223372036854775808\0",0,0,SIGN),
        (S,b"-9223372036854775809\0",0,R,None),
        (S,b"9223372036854775808\0",0,R,None),
        (S,b"-9223372036854775809x\0",0,I,None),
        (S,b"9223372036854775808x\0",0,I,None),
        (S,b"-18446744073709551616x\0",0,R,None),
        (U,b"0.000x\0",MASK32,I,None),
        (U,b"0."+b"0"*100+b"\0",MASK32,0,0),
        (S,b"-0."+b"0"*100+b"\n\0",MASK32,0,0),
    ]

def controls():
    initial=bytes.fromhex("a55ac33c96696996")
    records=[
        ("drop-fraction",UNSIGNED,b"1.5\0",1,0,(10).to_bytes(8,"little")),
        ("retain-scale-high32",UNSIGNED,b"1\0",(1<<32)+1,ERANGE,initial),
        ("reject-int64-min",SIGNED,b"-9223372036854775808\0",0,ERANGE,initial),
    ]
    return [dict(id="control/"+variant,family="incorrect-witness",export=export,
                 captured_hex=captured.hex(),raw_scale=scale,initial_output_hex=initial.hex(),
                 variant=variant,wrong_return_code=code,wrong_output_hex=out.hex())
            for variant,export,captured,scale,code,out in records]

def cases():
    rows=[];seen=set()
    def add(export,captured,scale,family,initial=None):
        if initial is None:initial=bytes.fromhex("a55ac33c96696996")
        validate(export,captured,scale,initial)
        key=(export,captured,scale,initial)
        if key in seen:return
        seen.add(key)
        rows.append(dict(id=family+"/"+format(len(rows),"05d"),family=family,export=export,
                         captured_hex=captured.hex(),raw_scale=scale,initial_output_hex=initial.hex()))
    for i,row in enumerate(kunit_vectors()):
        initial=(0xa55ac33c00000000+i).to_bytes(8,"little")
        add(row["export"],bytes.fromhex(row["captured_hex"]),row["raw_scale"],"original-"+row["array"],initial)
    for export,captured,scale,_,_ in literals():add(export,captured,scale,"literal-priority")
    for export in EXPORTS:
        for cap in (b"",b"\0",b"1",b"1\0",b"\xff"*4096,b"1\0"+b"x"*4095):
            for length in (0,1,7,8,9,16):
                add(export,cap,MASK64,"shape-admission",bytes((i*29+165)&255 for i in range(length)))
    integers=(0,1,9,10,SIGN-1,SIGN,SIGN+1,MASK64-1,MASK64,MASK64+1)
    for value in integers:
        for scale in (0,1,19,20,MASK32):
            for sign in (b"",b"+",b"-"):
                for tail in (b"",b"\n",b"x"):
                    for export in EXPORTS:
                        add(export,sign+str(value).encode()+tail+b"\0",scale,"integer-boundary")
    for value in (0,1,9,SIGN-1,SIGN,SIGN+1,MASK64-1,MASK64,MASK64+1):
        for scale in (1,9,19,20,21,23,34):
            digits=str(value).rjust(scale+1,"0")
            token=(digits[:-scale]+"."+digits[-scale:]).encode()
            for export in EXPORTS:
                for sign in (b"",b"-"):
                    for extra in (b"",b"99",b"99x"):
                        add(export,sign+token+extra+b"\0",scale,"fraction-boundary")
    for token in (b"0",b"-0",b".5",b"1",b"1.5",b"0.1",b"0.00001",b"1.2x",b".",b"+42\n"):
        for low in (0,1,20,MASK32):
            for high in (0,1<<32,1<<63):
                for export in EXPORTS:add(export,token+b"\0",high|low,"raw-scale-projection")
    for octet in range(256):
        for export in EXPORTS:
            for prefix,scale in ((b"",0),(b"1",1),(b".3",0)):
                add(export,prefix+bytes([octet])+b"\0",(1<<32)|scale,"all-byte-classes")
    for export in EXPORTS:
        for token in (b"0",b"1",b".5",b"-0",b"bad",b"18446744073709551616"):
            for tail in (b"x",b"\xff"*8,b"\0different\n",bytes(range(256))):
                add(export,token+b"\0"+tail,1,"ignored-NUL-suffix")
        for count in (1,18,19,20,63,255,1023,4094):
            add(export,b"." + b"0"*count+b"\0",MASK32,"long-zero-huge-scale")
            add(export,b"." + b"9"*count+b"\0",0,"long-discarded-fraction")
            add(export,b"9"*count+b"\0",0,"long-integer")
        add(export,b"0"*4095+b"\0",MASK64,"maximum-capture")
        add(export,b"0"*4095+b"1",0,"maximum-missing-NUL")
        add(export,b"\0"+b"\xff"*4095,MASK64,"first-NUL-at-start")
        add(export,b"0"*4096+b"\0",0,"capture-over-limit")
    rng=random.Random(0xdec640173)
    scales=(0,1,2,9,18,19,20,21,23,34,63,MASK32)
    for i in range(800):
        export=EXPORTS[i&1]
        left=bytes(rng.randrange(48,58) for _ in range(rng.randrange(0,26)))
        right=bytes(rng.randrange(48,58) for _ in range(rng.randrange(0,45)))
        sign=rng.choice((b"",b"+",b"-"))
        token=sign+left+(b"." if rng.randrange(4) else b"")+right
        suffix=rng.choice((b"",b"\n",b"x",b" ",b".",b"\n\n",b"\xff"))
        tail=rng.randbytes(rng.randrange(0,9))
        scale=rng.choice(scales)|rng.choice((0,1<<32,1<<63,0xffffffff00000000))
        add(export,token+suffix+b"\0"+tail,scale,"deterministic-mixed",rng.randbytes(8))
    return rows

def literal_checks():
    initial=bytes.fromhex("fedcba9876543210")
    for export,captured,scale,status,value in literals():
        answer=model(export,captured,scale,initial)
        wanted=initial if status else value.to_bytes(8,"little")
        assert answer==dict(return_code=status,output_hex=wanted.hex(),original_entries=1)
    return dict(rows=len(literals()),status="PASS",method="Explicit scalar/error-priority literals")

def independent_properties():
    vectors=kunit_vectors();initial=bytes.fromhex("0123456789abcdef")
    successes=failures=0
    for row in vectors:
        answer=model(row["export"],bytes.fromhex(row["captured_hex"]),row["raw_scale"],initial)
        if row["expected_return"]=="zero":
            assert answer["return_code"]==0
            assert int.from_bytes(bytes.fromhex(answer["output_hex"]),"little")==row["expected_value"]&MASK64
            successes+=1
        else:
            assert answer["return_code"] in (EINVAL,ERANGE) and answer["output_hex"]==initial.hex()
            failures+=1
        assert answer["original_entries"]==1
    rational_checks=0
    for sign in (1,-1):
        for integer in range(8):
            for fraction in range(10):
                for digits in (1,2):
                    value=Fraction(integer,1)+Fraction(fraction,10**digits)
                    token=(("-" if sign<0 else "")+str(integer)+"."+str(fraction).zfill(digits)).encode()+b"\0"
                    for scale in range(5):
                        expected_abs=value.numerator*(10**scale)//value.denominator
                        answer=model(SIGNED,token,scale,initial)
                        assert answer["return_code"]==0
                        assert int.from_bytes(bytes.fromhex(answer["output_hex"]),"little")==((sign*expected_abs)&MASK64)
                        rational_checks+=1
    projection=0
    for export,captured,scale,_,_ in literals():
        low=scale&MASK32
        baseline=model(export,captured,low,initial)
        for high in (1<<32,1<<63,0xffffffff00000000):
            assert model(export,captured,high|low,initial)==baseline
            projection+=1
    for case in controls():
        answer=expected(case)
        assert answer["original_entries"]==1
        assert (answer["return_code"],answer["output_hex"])!=(case["wrong_return_code"],case["wrong_output_hex"])
    return dict(status="PASS",original_rows=108,original_success_rows=successes,
                original_failure_rows=failures,original_test_execution=False,
                original_test_predicates="success status/value or negative status, exactly as declared",
                rational_checks=rational_checks,scale_projection_checks=projection,
                source_algorithm_interpreter_used=False,incorrect_witnesses=3)
