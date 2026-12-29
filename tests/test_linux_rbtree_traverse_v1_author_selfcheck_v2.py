#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python regressions for the navigation author's definition-name checker."""
from __future__ import annotations
import argparse,hashlib,json,re,sys,types
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Non-optimized Python is required")
sys.dont_write_bytecode=True
BASELINE_SHA="1f13a30ccea9bfa36241bc7fe2a22bb9d364eee02d5abebbc0dab36dc21d40dd"
SOURCE_SHA="9c286356c78b6702dc1010106b1e08d269761811b347eb14053ec829e9f8de72"
ABI_SHA="cfbf63dda055c340cc97fbd91c535c2172b1795eb604b3264d83d958bc31cf96"
VARIANTS=("correct","first-direction","ignore-empty","post-right-first")
HEADER="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
BROKEN=r"(?m)^block \\w+\\(([^)]*)\\)"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw))
def need(value,message):
    if not value:raise ValueError(message)
def load(path,name):
    raw=path.read_bytes();module=types.ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module
def abi(module,raw):
    return (json.dumps(module.contract(raw),indent=2,sort_keys=True)+"\n").encode()
def program(body,signature="x:u64",name="probe"):
    return HEADER+"exports("+name+")\nfn "+name+"("+signature+") -> (u64) effects(read,trap) entry(start)\n"+body+"end\n"
def guard(event,args):
    if event in ("subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn") or event.startswith("os.exec") or event.startswith("os.spawn") or event.startswith("ctypes."):
        raise PermissionError("This qualification executes Python text checks only")
def run(baseline_path,candidate_path):
    need(identity(baseline_path)["sha256"]==BASELINE_SHA,"Frozen baseline author changed")
    baseline=load(baseline_path,"_frozen_nav_author")
    candidate=load(candidate_path,"_candidate_nav_author")
    before={str(path):identity(path) for path in (baseline_path,baseline.SOURCE,baseline.ABI,candidate_path)}
    need(before[str(baseline.SOURCE)]["sha256"]==SOURCE_SHA,"Frozen HIA changed")
    need(before[str(baseline.ABI)]["sha256"]==ABI_SHA,"Frozen ABI changed")
    need(tuple(candidate.VARIANTS)==VARIANTS and tuple(baseline.VARIANTS)==VARIANTS,"Variant inventory changed")
    variants=[];all_sources=set();common=None
    for variant in VARIANTS:
        original=baseline.generate(variant);original_abi=abi(baseline,original)
        current=candidate.generate(variant);current_abi=abi(candidate,current)
        need(current==original,"Generated HIA bytes differ: "+variant)
        need(current_abi==original_abi,"Generated ABI bytes differ: "+variant)
        if variant=="correct":
            need(current==baseline.SOURCE.read_bytes(),"Frozen correct HIA differs")
            need(current_abi==baseline.ABI.read_bytes(),"Frozen correct ABI differs")
        lint=candidate.validate_definition_names(current.decode())
        names=list(candidate.EXPORTS)+["rb_dispatch","rb_down","rb_sibling","rb_postnext","rb_field","rb_word"]
        counts=[1]*6+[12,13 if variant=="post-right-first" else 11,17,8,1,4]
        need([item["name"] for item in lint["functions"]]==names,"Function inventory differs")
        need([len(item["blocks"]) for item in lint["functions"]]==counts,"Block inventory differs")
        need(lint["function_count"]==12 and lint["block_count"]==sum(counts),"Coverage totals differ")
        contract=json.loads(current_abi);binding=contract.pop("source_sha256")
        need(binding==sha(current),"ABI source binding differs")
        if common is None:common=contract
        else:need(contract==common,"Variant contracts differ beyond source identity")
        broken_matches=re.findall(BROKEN,original.decode())
        need(not broken_matches,"Historical gap fixture no longer matches the pinned author")
        variants.append(dict(variant=variant,source_bytes=len(current),source_sha256=sha(current),
                             abi_bytes=len(current_abi),abi_sha256=sha(current_abi),
                             source_bytes_unchanged=True,abi_bytes_unchanged=True,lint=lint,
                             historical_broken_regex_matches=len(broken_matches)))
        all_sources.add(current)
    need(len(all_sources)==4,"Four variant sources must remain distinct")
    const='  v0:u64 = const() {"value":0}\n'
    valid=program("block start(x:u64)\n  ret(x)\n")
    positives=[
        ("signature-and-start-share-name",valid),
        ("empty-parameter-list",program("block start()\n"+const+"  ret(v0)\n","")),
        ("empty-later-block",program("block start(x:u64)\n  jump done()\nblock done()\n"+const+"  ret(v0)\n")),
        ("per-function-names-reset",valid.replace("exports(probe)","exports(probe,other)")+
            "fn other(x:u64) -> (u64) effects(read,trap) entry(start)\nblock start(x:u64)\n  ret(x)\nend\n"),
    ]
    f=candidate.Function("probe","x:u64");f.block("start","x:u64");f.jump("next","x")
    f.block("next","x:u64");f.jump("last","x");f.block("last","x:u64");f.ret("x")
    renamed=HEADER+"exports(probe)\n"+f.done()
    need("block next(b1_x:u64)" in renamed and "block last(b2_x:u64)" in renamed,"Actual Function rename changed")
    positives.append(("actual-Function-renames",renamed))
    positive_records=[]
    for label,text in positives:
        result=candidate.validate_definition_names(text)
        positive_records.append(dict(label=label,input=text,sha256=sha(text.encode()),result=result))
    negatives=[
        ("duplicate-one-block",program("block start(x:u64,x:u64)\n  ret(x)\n","x:u64,x:u64"),"duplicate-definition"),
        ("duplicate-different-types",program("block start(x:u64,x:readbuf)\n  ret(x)\n","x:u64,x:readbuf"),"duplicate-definition"),
        ("duplicate-across-blocks",program("block start(x:u64)\n  jump next(x)\nblock next(x:u64)\n  ret(x)\n"),"duplicate-definition"),
        ("duplicate-two-nonentry-blocks",program("block start(x:u64)\n  jump one(x)\nblock one(y:u64)\n  jump two(y)\nblock two(y:u64)\n  ret(y)\n"),"duplicate-definition"),
        ("parameter-then-SSA",program("block start(v0:u64)\n"+const+"  ret(v0)\n","v0:u64"),"duplicate-definition"),
        ("SSA-then-parameter",program("block start(x:u64)\n"+const+"  jump next(v0)\nblock next(v0:u64)\n  ret(v0)\n"),"duplicate-definition"),
        ("duplicate-SSA",program("block start(x:u64)\n"+const+const+"  ret(v0)\n"),"duplicate-definition"),
        ("nonzero-SSA-start",program("block start(x:u64)\n"+const.replace("v0","v1")+"  ret(v1)\n"),"non-dense-ssa"),
        ("SSA-gap",program("block start(x:u64)\n"+const+const.replace("v0","v2")+"  ret(v2)\n"),"non-dense-ssa"),
        ("SSA-order",program("block start(x:u64)\n"+const.replace("v0","v1")+const+"  ret(v0)\n"),"non-dense-ssa"),
        ("SSA-leading-zero",program("block start(x:u64)\n"+const.replace("v0","v00")+"  ret(v00)\n"),"non-dense-ssa"),
        ("SSA-non-ASCII-digit",program("block start(x:u64)\n"+const.replace("v0","v\u0660")+"  ret(x)\n"),"non-ascii"),
        ("no-block",program(""),"missing-block"),
        ("empty-input","","final-newline"),
        ("no-function",HEADER+"exports(probe)\n","missing-functions"),
        ("block-missing-parenthesis",valid.replace("block start(x:u64)","block start(x:u64"),"block-syntax"),
        ("block-extra-parenthesis",valid.replace("block start(x:u64)","block start(x:u64))"),"block-syntax"),
        ("block-trailing-text",valid.replace("block start(x:u64)","block start(x:u64) extra"),"block-syntax"),
        ("indented-block",valid.replace("block start"," block start"),"unclassified-line"),
        ("empty-block-name",valid.replace("block start","block "),"block-syntax"),
        ("duplicate-block-name",program("block start(x:u64)\n  jump start(x)\nblock start(y:u64)\n  ret(y)\n"),"duplicate-block"),
        ("missing-end",valid[:-4],"unclosed-function"),
        ("extra-end",valid+"end\n","outside-end"),
        ("nested-function",valid.replace("  ret(x)","fn other(x:u64) -> (u64) effects(read,trap) entry(start)\n  ret(x)"),"nested-function"),
        ("outside-block",valid+"block stray()\n","outside-block"),
        ("malformed-function",valid.replace("effects(read,trap)","effects(read)"),"function-syntax"),
        ("after-terminator",valid.replace("  ret(x)\n","  ret(x)\n"+const),"after-terminator"),
        ("missing-terminator",program("block start(x:u64)\n"),"missing-terminator"),
    ]
    for fields in ("x",":u64","x:","x:u64:extra",",x:u64","x:u64,","x:u64,,y:u64"):
        negatives.append(("parameter-syntax-"+repr(fields),valid.replace("block start(x:u64)","block start("+fields+")"),"parameter-syntax"))
    f=candidate.Function("probe","x:u64");f.block("start","x:u64");f.jump("next","x","x")
    f.block("next","y:u64,y:u64");f.ret("y")
    negatives.append(("actual-Function-duplicate-fields",HEADER+"exports(probe)\n"+f.done(),"duplicate-definition"))
    original=baseline.generate().decode()
    marker="block shape(b1_sa:readbuf"
    need(original.count(marker)==1,"Full-source regression marker differs")
    negatives.append(("full-generated-source-duplicate",original.replace(marker,"block shape(arena:readbuf"),"duplicate-definition"))
    refusals=[]
    for label,text,code in negatives:
        try:candidate.validate_definition_names(text)
        except candidate.DefinitionNameError as error:
            need(error.code==code,label+": wrong refusal reason "+error.code)
            refusals.append(dict(label=label,expected_code=code,actual_code=error.code,error=str(error),
                                 input=text,sha256=sha(text.encode()),rejected=True))
        else:raise ValueError("Invalid definition input accepted: "+label)
    correct_block=r"block ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)"
    matched=re.compile(correct_block).fullmatch("block start(arena:readbuf,base:u64,count:u64,node:u64)")
    need(matched is not None and matched.groups()==("start","arena:readbuf,base:u64,count:u64,node:u64"),"Correct block regex contract differs")
    class ReProxy:
        substitutions=0
        @staticmethod
        def fullmatch(*args,**kwargs):return re.fullmatch(*args,**kwargs)
        def compile(self,pattern,*args,**kwargs):
            if pattern==correct_block:
                self.substitutions+=1;return re.compile(BROKEN,*args,**kwargs)
            return re.compile(pattern,*args,**kwargs)
    proxy=ReProxy();saved_re=candidate.re;candidate.re=proxy
    try:
        try:candidate.validate_definition_names(original)
        except candidate.DefinitionNameError as error:
            need(error.code=="block-syntax" and proxy.substitutions==1,"Historical regex regression did not test block coverage")
            historical=dict(label="historical-overescaped-regex-cannot-pass-empty-coverage",rejected=True,
                            error=str(error),actual_code=error.code,substitutions=proxy.substitutions)
        else:raise ValueError("Historical overescaped regex passed")
    finally:candidate.re=saved_re
    after={name:identity(Path(name)) for name in before}
    need(after==before,"A frozen input or candidate changed during the test")
    return dict(schema="heptakernel.rbtree-navigation-definition-check-regression.v2",status="PASS",
                test=identity(Path(__file__)),inputs_before=before,inputs_after=after,
                variants=variants,positive_cases=positive_records,negative_cases=refusals,
                positive_count=len(positive_records),negative_count=len(refusals),
                historical_regex_control=historical,total_refusals=len(refusals)+1,
                generated_HIA_and_ABI_unchanged=True,frozen_originals_unchanged=True,
                new_compiler_calls=0,new_target_calls=0,new_library_loads=0,guest_calls=0,
                saved_native_reader_reruns=0,
                scope="Pure Python author self-check. Historical native qualification and its frozen inputs are not replaced.")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-author",type=Path,required=True)
    p.add_argument("--candidate-author",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True);a=p.parse_args()
    if a.report.exists():raise ValueError("Fresh report required")
    sys.addaudithook(guard)
    result=run(a.baseline_author.resolve(),a.candidate_author.resolve())
    a.report.parent.mkdir(parents=True,exist_ok=True)
    with a.report.open("x",encoding="utf-8") as out:out.write(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(dict(status="PASS",variants=4,positive_cases=result["positive_count"],
                          malformed_refusals=result["total_refusals"],
                          blocks=[row["lint"]["block_count"] for row in result["variants"]],
                          new_compiler_calls=0,new_target_calls=0,report=str(a.report)),sort_keys=True))
if __name__=="__main__":main()
