# SPDX-License-Identifier: GPL-2.0-only
"""Independent exact-integer catalog for the pinned generic Linux mul/add/div APIs."""
from __future__ import annotations
from collections import Counter
import random

MASK64=(1<<64)-1
MASK32=(1<<32)-1
ADD="native_linux_mul_u64_add_u64_div_u64_v1"
DIVIDE="native_linux_mul_u64_u64_div_u64_v1"
ROUNDUP="native_linux_mul_u64_u64_div_u64_roundup_v1"
EXPORTS=(ADD,DIVIDE,ROUNDUP)
ARITIES={ADD:4,DIVIDE:3,ROUNDUP:3}
SOURCE_SHA256="f27bd0c693458c929a770c48dd6020f504dd806e7e0295cb5f6150d518d6984b"
SOURCE_GIT_BLOB="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
VARIANTS=("drop-add-carry","drop-remainder-carry","roundup-drop-addend")

def validate_arguments(export,arguments):
    if export not in EXPORTS or type(arguments) is not list or len(arguments)!=ARITIES[export]:
        raise ValueError("Unknown scalar export or wrong argument arity")
    if any(type(value) is not int or not 0<=value<=MASK64 for value in arguments):
        raise ValueError("Every raw scalar must be an exact full-width u64 integer")

def original_entries(export,arguments):
    """Admission depends on the divisor, never on a sentinel-looking result."""
    validate_arguments(export,arguments)
    return int(arguments[-1]!=0)

def exact_numerator(export,arguments):
    validate_arguments(export,arguments)
    if not arguments[-1]:
        raise ValueError("No original zero-divisor operation is defined")
    a,b=arguments[:2];d=arguments[-1]
    c=arguments[2] if export==ADD else (d-1 if export==ROUNDUP else 0)
    result=a*b+c
    assert 0<=result<(1<<128)
    return result

def expected(export,arguments):
    validate_arguments(export,arguments)
    if not arguments[-1]:return MASK64
    return min(exact_numerator(export,arguments)//arguments[-1],MASK64)

def classification(export,arguments):
    validate_arguments(export,arguments)
    if not arguments[-1]:return "refused-zero-divisor"
    quotient=exact_numerator(export,arguments)//arguments[-1]
    if quotient>MASK64:return "accepted-saturated-max"
    if quotient==MASK64:return "accepted-exact-max"
    if quotient==0:return "accepted-zero-quotient"
    return "accepted-finite-quotient"

def literals():
    return [
        (ADD,[0,0,0,0],MASK64),
        (ADD,[0,0,0,1],0),
        (ADD,[0,MASK64,MASK64,1],MASK64),
        (ADD,[MASK64,1,0,1],MASK64),
        (ADD,[MASK64,1,1,1],MASK64),
        (ADD,[MASK64,1,1,2],1<<63),
        (ADD,[MASK64,MASK64,0,MASK64],MASK64),
        (ADD,[MASK64,MASK64,MASK64,MASK64],MASK64),
        (ADD,[MASK64,MASK64,MASK64-1,MASK64],MASK64),
        (ADD,[MASK64,MASK64,0,MASK64-1],MASK64),
        (ADD,[MASK32,MASK32,0,1],0xfffffffe00000001),
        (ADD,[1<<32,1<<32,0,1],MASK64),
        (ADD,[1<<32,1<<32,0,2],1<<63),
        (ADD,[1<<63,2,0,2],1<<63),
        (ADD,[1<<63,2,1,MASK64],1),
        (ADD,[1<<63,2,MASK64,MASK64],2),
        (ADD,[MASK64,MASK64-1,1,MASK64-1],MASK64),
        (ADD,[MASK64,1,0,2],(1<<63)-1),
        (ADD,[0,MASK64,MASK64,0],MASK64),
        (ADD,[MASK64,MASK64,MASK64,0],MASK64),
        (DIVIDE,[0,0,0],MASK64),
        (DIVIDE,[0,MASK64,1],0),
        (DIVIDE,[3,3,2],4),
        (DIVIDE,[MASK64,MASK64,MASK64],MASK64),
        (DIVIDE,[MASK64,1,2],(1<<63)-1),
        (DIVIDE,[1<<32,1<<32,1],MASK64),
        (ROUNDUP,[0,0,0],MASK64),
        (ROUNDUP,[0,MASK64,MASK64],0),
        (ROUNDUP,[1,1,2],1),
        (ROUNDUP,[3,3,2],5),
        (ROUNDUP,[MASK64,1,2],1<<63),
        (ROUNDUP,[MASK64,MASK64,MASK64],MASK64),
        (ROUNDUP,[MASK64,MASK64,MASK64-1],MASK64),
        (ROUNDUP,[MASK64,MASK64,0],MASK64),
    ]

def controls():
    return [
        dict(id="control/drop-add-carry",family="incorrect-witness",export=ADD,
             arguments=[MASK64,1,1,2],variant="drop-add-carry",wrong_result=0),
        dict(id="control/drop-remainder-carry",family="incorrect-witness",export=ADD,
             arguments=[MASK64,MASK64,0,MASK64],variant="drop-remainder-carry",wrong_result=0),
        dict(id="control/roundup-drop-addend",family="incorrect-witness",export=ROUNDUP,
             arguments=[1,1,2],variant="roundup-drop-addend",wrong_result=0),
    ]

def cases():
    rows=[];seen=set()
    def add(export,arguments,family):
        arguments=list(arguments);validate_arguments(export,arguments)
        key=(export,*arguments)
        if key in seen:return
        seen.add(key)
        rows.append(dict(id=family+"/"+format(len(rows),"05d"),family=family,
                         export=export,arguments=arguments))
    for export,arguments,_ in literals():add(export,arguments,"fixed-literal")
    for a in range(6):
        for b in range(6):
            for d in range(8):
                for c in range(6):add(ADD,[a,b,c,d],"small-exhaustive")
                add(DIVIDE,[a,b,d],"small-exhaustive")
                add(ROUNDUP,[a,b,d],"small-exhaustive")

    words=[0,1,2,(1<<16)-1,1<<16,(1<<31)-1,1<<31,MASK32,1<<32,
           (1<<32)+1,(1<<63)-1,1<<63,(1<<63)+1,MASK64-1,MASK64]
    divisors=[1,2,3,7,MASK32,1<<32,(1<<32)+1,(1<<63)-1,1<<63,MASK64]
    for ia,a in enumerate(words):
        for ib,b in enumerate(words):
            d=divisors[(ia*len(words)+ib)%len(divisors)]
            low=(a*b)&MASK64
            addends=[0,MASK64]+([(1<<64)-low] if low else [])
            for c in addends:add(ADD,[a,b,c,d],"low-high-32-cross-products")
            add(DIVIDE,[a,b,d],"low-high-32-cross-products")
            add(ROUNDUP,[a,b,d],"low-high-32-cross-products")

    for bit in range(1,65):
        a=(1<<bit)-1;carry=(1<<64)-a
        for c in (carry-1,carry,carry+1):
            if c<=MASK64:
                for d in (2,MASK64):
                    add(ADD,[a,1,c,d],"low-addition-carry-boundary")

    random_source=random.Random(0xB6DE128D)
    pairs=[(0,0),(0,MASK64),(1,MASK64),(MASK64,1),(MASK64,MASK64),
           (MASK64,MASK64-1),(1<<32,1<<32),(1<<63,1<<63)]
    pairs.extend((random_source.getrandbits(64),random_source.getrandbits(64)) for _ in range(64))
    for a,b in pairs:
        low=(a*b)&MASK64
        addends=[0,1,MASK64]+([(1<<64)-low] if low else [])
        for c in addends:
            high=(a*b+c)>>64
            for d in (high-1,high,high+1):
                if 0<=d<=MASK64:
                    add(ADD,[a,b,c,d],"high-word-vs-divisor-boundary")
                    add(DIVIDE,[a,b,d],"high-word-vs-divisor-boundary")
                    add(ROUNDUP,[a,b,d],"high-word-vs-divisor-boundary")

    cap_divisors=sorted(set(divisors+[random_source.getrandbits(64)|1 for _ in range(32)]))
    for d in cap_divisors:
        for c in (0,1,d-1,d,MASK64):
            add(ADD,[MASK64,d,c,d],"exact-max-vs-saturated-max")
        add(DIVIDE,[MASK64,d,d],"exact-max-vs-saturated-max")
        add(ROUNDUP,[MASK64,d,d],"exact-max-vs-saturated-max")

    for index,d in enumerate([0,*divisors]):
        other=words[index%len(words)]
        for c in (0,1,(d-1)&MASK64,d,min(d+1,MASK64),MASK64):
            add(ADD,[0,other,c,d],"zero-product-and-addend")
            add(ADD,[other,0,c,d],"zero-product-and-addend")
        for export in (DIVIDE,ROUNDUP):
            add(export,[0,other,d],"zero-product-and-addend")
            add(export,[other,0,d],"zero-product-and-addend")

    for export in EXPORTS:
        baseline=[3,5,7,11] if export==ADD else [3,5,11]
        for position in range(ARITIES[export]):
            for bit in range(64):
                for value in (1<<bit,MASK64^(1<<bit)):
                    arguments=baseline.copy();arguments[position]=value
                    add(export,arguments,"every-full-u64-bit-position")

    for index in range(1000):
        a=random_source.getrandbits(64);b=random_source.getrandbits(64)
        c=random_source.getrandbits(64);d=random_source.getrandbits(64)
        schedule=(0,1,MASK32,1<<32,1<<63,MASK64)
        if index%17<len(schedule):d=schedule[index%17]
        add(ADD,[a,b,c,d],"fixed-seed-full-width")
        add(DIVIDE,[a,b,d],"fixed-seed-full-width")
        add(ROUNDUP,[a,b,d],"fixed-seed-full-width")
    return rows

def restoring_secondary(export,arguments):
    """Secondary 64-round invariant diagnostic; never used by expected()."""
    validate_arguments(export,arguments)
    if not arguments[-1]:return dict(result=MASK64,steps=0,carry_steps=0,refused=True,saturated=False)
    d=arguments[-1];numerator=exact_numerator(export,arguments)
    high=numerator>>64;low=numerator&MASK64
    if high>=d:
        assert numerator//d>MASK64
        return dict(result=MASK64,steps=0,carry_steps=0,refused=False,saturated=True)
    quotient=0;remainder=high;carry_steps=0
    for shift in range(63,-1,-1):
        shifted=(remainder<<1)|((low>>shift)&1)
        carry_steps+=shifted>>64
        bit=int(shifted>=d)
        remainder=shifted-d if bit else shifted
        quotient=(quotient<<1)|bit
        assert 0<=remainder<d
        assert numerator>>shift==quotient*d+remainder
        assert 0<=quotient<(1<<(64-shift))
    assert quotient==numerator//d and quotient<=MASK64
    return dict(result=quotient,steps=64,carry_steps=carry_steps,refused=False,saturated=False)

def literal_checks():
    for export,arguments,wanted in literals():
        assert expected(export,arguments)==wanted
    collision=[
        (ADD,[0,0,0,0],"refused-zero-divisor",0),
        (ADD,[MASK64,1,0,1],"accepted-exact-max",1),
        (ADD,[MASK64,1,1,1],"accepted-saturated-max",1),
    ]
    for export,arguments,kind,entries in collision:
        assert expected(export,arguments)==MASK64
        assert classification(export,arguments)==kind
        assert original_entries(export,arguments)==entries
    for row in controls():
        assert expected(row["export"],row["arguments"])!=row["wrong_result"]
        assert original_entries(row["export"],row["arguments"])==1
    second=restoring_secondary(ADD,[MASK64,MASK64,0,MASK64])
    assert second["result"]==MASK64 and second["carry_steps"]>0 and not second["saturated"]
    rejected=0
    for export,arguments in (
        ("wrong-export",[1,2,3,4]),
        (ADD,[1,2,3]),
        (ADD,[True,2,3,4]),
        (ADD,[1.0,2,3,4]),
        (ADD,[-1,2,3,4]),
        (ADD,[1<<64,2,3,4]),
        (ADD,(1,2,3,4)),
    ):
        try:expected(export,arguments)
        except ValueError:rejected+=1
        else:raise AssertionError("Malformed catalog argument accepted")
    assert rejected==7
    return dict(fixed_numeric_literals=len(literals()),same_max_value_distinct_admissions=len(collision),
                incorrect_variant_witnesses=len(controls()),invalid_catalog_argument_rejections=rejected,
                remainder_carry_witness=second,primary_oracle="Python unbounded exact integer multiply/add/divide",
                secondary_restoring_is_primary_oracle=False)

def independent_properties(rows=None):
    rows=cases() if rows is None else rows
    seen=set();ids=set();by_export=Counter();classes=Counter();by_family=Counter()
    accepted=refused=low_carries=commutativity=roundup_identities=macro_identities=0
    saturation_criteria=secondary_cases=secondary_steps=secondary_carry_steps=0
    border=Counter()
    for index,row in enumerate(rows):
        assert set(row)=={"id","family","export","arguments"}
        export=row["export"];arguments=row["arguments"];validate_arguments(export,arguments)
        key=(export,*arguments)
        assert key not in seen and row["id"] not in ids
        seen.add(key);ids.add(row["id"]);by_export[export]+=1;by_family[row["family"]]+=1
        kind=classification(export,arguments);classes[kind]+=1
        value=expected(export,arguments)
        if not arguments[-1]:
            refused+=1;assert value==MASK64 and original_entries(export,arguments)==0
            continue
        accepted+=1;assert original_entries(export,arguments)==1
        numerator=exact_numerator(export,arguments);a,b=arguments[:2];d=arguments[-1]
        c=arguments[2] if export==ADD else (d-1 if export==ROUNDUP else 0)
        if ((a*b)&MASK64)+c>MASK64:low_carries+=1
        assert ((numerator>>64)>=d)==(numerator//d>MASK64);saturation_criteria+=1
        delta=(numerator>>64)-d
        if delta in (-1,0,1):border[str(delta)]+=1
        swapped=arguments.copy();swapped[0],swapped[1]=swapped[1],swapped[0]
        assert expected(export,swapped)==value;commutativity+=1
        if export==DIVIDE:
            assert value==expected(ADD,[a,b,0,d]);macro_identities+=1
        if export==ROUNDUP:
            assert value==min(-(-(a*b)//d),MASK64);roundup_identities+=1
            assert value==expected(ADD,[a,b,d-1,d]);macro_identities+=1
        if index%29==0 or row["family"] in ("fixed-literal","high-word-vs-divisor-boundary"):
            second=restoring_secondary(export,arguments)
            assert second["result"]==value
            secondary_cases+=1;secondary_steps+=second["steps"];secondary_carry_steps+=second["carry_steps"]
    assert set(by_export)==set(EXPORTS) and all(by_export.values())
    assert all(classes[name]>0 for name in ("refused-zero-divisor","accepted-exact-max",
                                           "accepted-saturated-max","accepted-zero-quotient",
                                           "accepted-finite-quotient"))
    assert low_carries>0 and secondary_carry_steps>0
    assert all(border[name]>0 for name in ("-1","0","1"))
    return dict(cases=len(rows),by_export=dict(by_export),by_family=dict(by_family),
                classifications=dict(classes),accepted=accepted,refused=refused,
                low_addition_carry_cases=low_carries,high_word_divisor_borders=dict(border),
                saturation_criterion_checks=saturation_criteria,
                multiplication_commutativity_checks=commutativity,
                exact_ceil_identity_checks=roundup_identities,original_macro_identity_checks=macro_identities,
                secondary_restoring_cases=secondary_cases,secondary_restoring_steps=secondary_steps,
                secondary_remainder_carry_steps=secondary_carry_steps,
                secondary_restoring_is_primary_oracle=False,
                primary_oracle="Python unbounded exact integer multiply/add/divide",
                raw_parameters="all complete u64 words; no low-word projection",
                original_entry_rule="divisor > 0, independent of returned U64MAX")

