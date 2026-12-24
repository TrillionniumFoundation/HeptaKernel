#!/usr/bin/env python3
"""Audit original header extractors by comparing their historical first-match to actual directives."""
import hashlib,json,re,pathlib,sys
P=pathlib.Path
refs,compiler_h,compiler_types=map(P,sys.argv[1:4])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
cases=[
 ("math.h",refs/"int_pow_locked/include/linux/math.h",["__round_mask","round_up","round_down","DIV_ROUND_UP_POW2","roundup","rounddown","DIV_ROUND_DOWN_ULL","DIV_ROUND_UP_ULL","DIV_ROUND_CLOSEST_ULL","mult_frac","abs","__abs_choose_expr","abs_diff"]),
 ("math64.h",refs/"div_u64_locked/include/linux/math64.h",["DIV64_U64_ROUND_UP","DIV_U64_ROUND_UP","DIV64_U64_ROUND_CLOSEST","DIV_U64_ROUND_CLOSEST","DIV_S64_ROUND_CLOSEST","mul_u64_u64_div_u64_roundup"]),
 ("overflow.h",refs/"overflow_values_locked/include/linux/overflow.h",["check_add_overflow","check_sub_overflow","check_mul_overflow","check_shl_overflow","wrapping_add","wrapping_sub","wrapping_mul","__type_half_max","__type_max","type_max","__type_min","type_min","__overflows_type_constexpr","__overflows_type","overflows_type","castable_to_type"]),
 ("compiler.h",compiler_h,["__UNIQUE_ID","is_signed_type","is_unsigned_type","statically_true","__is_constexpr"]),
 ("compiler_types.h",compiler_types,["__same_type"]),
]
def macro_at(text,pos):
 out=[]
 for l in text[pos:].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
out=[];mismatch=[]
for label,path,names in cases:
    b=path.read_bytes();text=b.decode()
    for name in names:
        token="#define "+name+"("
        old=text.index(token);anchored=re.search(r"^#define "+re.escape(name)+r"\(",text,re.M)
        assert anchored
        new=anchored.start();a=macro_at(text,old);x=macro_at(text,new)
        row={"header":label,"source_blob":blob(b),"macro":name,"historical_first_line":text.count("\n",0,old)+1,"actual_directive_line":text.count("\n",0,new)+1,"same_exact_macro_bytes":a==x,"historical_sha256":sha(a.encode()),"actual_sha256":sha(x.encode())}
        out.append(row)
        if a!=x:mismatch.append((label,name))
assert mismatch==[("overflow.h","type_max"),("overflow.h","type_min")],mismatch
# Other special extraction patterns: aliases used by align suite selected via startswith;
# the LP64 asm-generic do_div block was explicitly preselected before extraction.
p=refs/"int_pow_locked/include/linux/math.h";b=p.read_bytes();t=b.decode()
for n in ("DIV_ROUND_UP","DIV_ROUND_CLOSEST"):
    line=next(l for l in t.splitlines() if l.startswith("#define "+n+" "))
    out.append({"header":"math.h","source_blob":blob(b),"macro":n,"same_exact_macro_bytes":True,"actual_sha256":sha((line+"\n").encode()),"selection":"actual startswith directive"})
p=refs/"reciprocal_div_locked/include/asm-generic/div64.h";b=p.read_bytes();raw=b.decode()
t=raw.split("#if BITS_PER_LONG == 64",1)[1].split("#elif BITS_PER_LONG == 32",1)[0]
old=t.index("# define do_div(");actual=re.search(r"^# define do_div\(",t,re.M).start()
assert old==actual
out.append({"header":"asm-generic/div64.h","source_blob":blob(b),"macro":"do_div LP64 block","same_exact_macro_bytes":True,"actual_sha256":sha(macro_at(t,actual).encode()),"selection":"same preselected original LP64 block"})
# Existing full-header and exact function extraction uses are not first-match comment macro risks.
print(json.dumps({"status":"confirmed_exactly_two_historical_comment_macro_mismatches","checked_macros_and_aliases":len(out),"actual_matches":sum(x["same_exact_macro_bytes"] for x in out),"historical_mismatch_count":len(mismatch),"mismatches":mismatch,"correction_commit":"e7d21dc47b232d9b401c9787ce5505353e8acf4b","affected_prior_receipt":"992fe71d08823d6572ba69802fcce968ac4734b2","audit":[*out],"scope":"Every named macro extraction in the ordinary math lane audited against actual original line-start directives or explicit branch/alias selection. Historical wrong type_min/type_max macro extraction corrected and actual full small suite rerun. No repeat numerical suites for unchanged exact macro bytes. Full-header inclusions are not comment extraction."},indent=2,sort_keys=True))
