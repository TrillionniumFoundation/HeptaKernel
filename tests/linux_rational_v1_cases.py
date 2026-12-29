# SPDX-License-Identifier: GPL-2.0-only
"""Exact LP64 Linux rational-result pairs and deterministic full-width cases."""
from fractions import Fraction
MASK64=(1<<64)-1
SEED=0x4845505441524154
SOURCE_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE_SHA256="b81fc254d5f71ec9cfb5210a4a65c81f1a60b3a1357e365d0cd71aab5da09742"

def word(value):
    if type(value) is not int or not 0<=value<=MASK64:
        raise ValueError("An exact raw u64 integer is required")
    return value

def expected(n,d,max_n,max_d,trace=False):
    """Use Python divmod; preserve each original unsigned-long expression."""
    n,d,max_n,max_d=map(word,(n,d,max_n,max_d))
    n0,d0,n1,d1=0,1,1,0
    steps=[]
    while d:
        previous_d=d
        quotient,remainder=divmod(n,d)
        n,d=previous_d,remainder
        n2=(n0+quotient*n1)&MASK64
        d2=(d0+quotient*d1)&MASK64
        row=dict(quotient=quotient,remainder=remainder,n0=n0,d0=d0,n1=n1,d1=d1,n2=n2,d2=d2)
        if n2>max_n or d2>max_d:
            term=MASK64
            if d1:
                term=((max_d-d0)&MASK64)//d1
            if n1:
                term=min(term,((max_n-n0)&MASK64)//n1)
            doubled=(2*term)&MASK64
            cross_left=(d0*previous_d)&MASK64
            cross_right=(d1*d)&MASK64
            choose=(d1==0 or doubled>quotient
                    or (doubled==quotient and cross_left>cross_right))
            row.update(term=term,doubled=doubled,cross_left=cross_left,
                       cross_right=cross_right,choose_semiconvergent=choose)
            if choose:
                n1=(n0+term*n1)&MASK64
                d1=(d0+term*d1)&MASK64
            steps.append(row)
            break
        n0,d0,n1,d1=n1,d1,n2,d2
        steps.append(row)
        if len(steps)>128:
            raise AssertionError("Euclidean whole-domain bound exceeded")
    if trace:
        return (n1,d1),steps
    return n1,d1

def controls():
    return [
        dict(id="control/omit-first-semiconvergent",family="incorrect-witness",
             n=3,d=1,max_n=1,max_d=1,variant="omit-first-semiconvergent",
             wrong_result=[1,0]),
        dict(id="control/tie-ge",family="incorrect-witness",
             n=3,d=2,max_n=2,max_d=1,variant="tie-ge",wrong_result=[2,1]),
        dict(id="control/ignore-denominator-cap",family="incorrect-witness",
             n=5,d=3,max_n=100,max_d=1,variant="ignore-denominator-cap",
             wrong_result=[5,3]),
    ]

def random_words():
    state=SEED
    while True:
        state=(state+0x9e3779b97f4a7c15)&MASK64
        value=((state^(state>>30))*0xbf58476d1ce4e5b9)&MASK64
        value=((value^(value>>27))*0x94d049bb133111eb)&MASK64
        yield value^(value>>31)

def cases():
    rows=[];seen=set()
    def add(n,d,max_n,max_d,family):
        values=tuple(map(word,(n,d,max_n,max_d)))
        if values in seen:return
        seen.add(values)
        rows.append(dict(id=family+"/"+str(len(rows)).zfill(5),family=family,
                         n=n,d=d,max_n=max_n,max_d=max_d))
    for row in controls():
        add(row["n"],row["d"],row["max_n"],row["max_d"],"incorrect-witness")
    literal=[
        (0,0,0,0),(1,0,0,0),(MASK64,0,MASK64,MASK64),
        (0,1,0,0),(0,MASK64,MASK64,0),(1,2,0,2),
        (31415,10000,255,31),(355,113,255,31),
        (5,3,3,2),(1,MASK64,1,1<<63),
        (1,MASK64,1,(1<<63)-1),(1,MASK64,1,(1<<63)+1),
        (1,MASK64,1,MASK64-1),(1,MASK64,1,MASK64),
    ]
    for values in literal:add(*values,"literal-semantics")
    for n in range(8):
        for d in range(8):
            for max_n in range(8):
                for max_d in range(8):
                    add(n,d,max_n,max_d,"small-exhaustive")
    corners=(0,1,MASK64)
    for n in corners:
        for d in corners:
            for max_n in corners:
                for max_d in corners:
                    add(n,d,max_n,max_d,"full-width-corners")
    for bit in range(64):
        for baseline in ((1,1,1,1),(3,2,100,1),(MASK64,MASK64,MASK64,MASK64)):
            for position in range(4):
                values=list(baseline);values[position]=1<<bit
                add(*values,"every-raw-parameter-bit")
    left,right=1,1
    while right<=MASK64:
        for n,d in ((left,right),(right,left)):
            for max_n,max_d in ((MASK64,MASK64),(1,1),
                                (max(0,n-1),max(0,d-1)),((1<<32)-1,(1<<32)-1)):
                add(n,d,max_n,max_d,"fibonacci-division-paths")
        left,right=right,left+right
    stream=random_words()
    for _ in range(384):
        values=[next(stream) for _ in range(4)]
        add(*values,"random-full-width")
    for _ in range(384):
        n,d=next(stream),next(stream)
        max_n,max_d=next(stream)&255,next(stream)&255
        add(n,d,max_n,max_d,"random-small-limits")
    for limit in (0,1,2,3,7,31,255,(1<<31)-1,1<<31,(1<<32)-1,1<<32,
                  (1<<63)-1,1<<63,(1<<63)+1,MASK64-1,MASK64):
        for value in (0,1,2,3,(1<<32)-1,1<<32,(1<<63)-1,1<<63,MASK64):
            add(value,MASK64,limit,limit,"large-term-boundaries")
            add(MASK64,value,limit,limit,"large-term-boundaries")
    return rows

def literal_checks():
    literals=[
        ((0,0,0,0),(1,0)),((MASK64,0,0,0),(1,0)),
        ((0,1,0,0),(0,1)),((0,7,19,0),(19,1)),
        ((1,2,0,2),(1,2)),((3,1,1,1),(1,1)),
        ((3,2,2,1),(1,1)),((5,3,100,1),(2,1)),
        ((5,3,3,2),(3,2)),((1,MASK64,1,1<<63),(0,1)),
        ((1,MASK64,1,MASK64),(1,MASK64)),
    ]
    for arguments,result in literals:
        if expected(*arguments)!=result:
            raise AssertionError("Fixed-source literal differs")
    return dict(exact_pair_literals=len(literals),zero_limits_preserved=True,
                doubled_semiconvergent_term_wrap_preserved=True,
                ideal_approximation_not_used_as_full_domain_oracle=True)

def small_fraction_check(n,d,max_n,max_d):
    """Independent exact-distance check only on positive small meaningful limits."""
    if not (0<=n<8 and 1<=d<8 and 1<=max_n<8 and 1<=max_d<8):
        raise ValueError("Outside the explicitly checked small domain")
    numerator,denominator=expected(n,d,max_n,max_d)
    if not (0<=numerator<=max_n and 1<=denominator<=max_d):
        raise AssertionError("Small meaningful limits not respected")
    target=Fraction(n,d)
    best=min(abs(Fraction(p,q)-target)
             for p in range(max_n+1) for q in range(1,max_d+1))
    if abs(Fraction(numerator,denominator)-target)!=best:
        raise AssertionError("Small-domain exact minimum error differs")
    return True
