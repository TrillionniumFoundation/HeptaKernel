#!/usr/bin/env python3
"""Saved-source AST and fixed-fixture arithmetic only; zero HIA/C/tool invocations."""
import ast, base64, hashlib, json, pathlib, struct, sys, time
ROOT = pathlib.Path(__file__).resolve().parent
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def selected(name, functions, constants):
    raw=(ROOT/name).read_bytes()
    tree=ast.parse(raw)
    body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in functions
          or isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
          and n.targets[0].id in constants]
    assert {n.name for n in body if isinstance(n,ast.FunctionDef)}==set(functions)
    env={"struct":struct,"hashlib":hashlib,"__name__":"inert_fixed_data","__file__":str(ROOT/name)}
    exec(compile(ast.Module(body=body,type_ignores=[]),str(ROOT/name),"exec"),env)
    return env
def main():
    started=time.monotonic()
    plan=json.loads((ROOT/"data-inputs.json").read_text())
    for name,wanted in plan.items():
        raw=(ROOT/name).read_bytes()
        assert ident(raw)==wanted,(name,ident(raw),wanted)
        if name.endswith(".py"): ast.parse(raw)
    pmm=selected("original-pmm-oracle.py",{"oracle"},{"MAGIC","PAGE","LIMIT"})
    weight=selected("original-weight-oracle.py",{"need","identity","fnv1a64","intended_bit","review_fixture"},set())
    combined=selected("fixture-oracle.py",{"need","identity","review"},set())
    p=base64.b64decode((ROOT/"pmm-fixture.b64").read_bytes(),validate=True)
    w=base64.b64decode((ROOT/"weight-fixture.b64").read_bytes(),validate=True)
    report,stdout=combined["review"](p,json.loads((ROOT/"pmm-plan.json").read_bytes()),
        w,json.loads((ROOT/"weight-plan.json").read_bytes()),pmm["oracle"],weight["review_fixture"])
    assert report["original_pmm_stdout"]=={
        "bytes":30704,"sha256":"63fda04c272adf8c1a005b508215fb35cfdaa667f8e29247efc079e0de19f569",
        "git_blob":"3ff80d40ecb20912ff034718cc0832865b849156"}
    assert report["total_native_entries"]==12136 and len(stdout.splitlines())==6073
    (ROOT/"expected-native-stdout.txt").write_bytes(stdout)
    (ROOT/"fixture-data-review.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PURE_FIXED_DATA_PASS","method":ident(pathlib.Path(__file__).read_bytes()),
        "inputs":plan,"report":ident((ROOT/"fixture-data-review.json").read_bytes()),
        "expected_stdout":ident(stdout),"rows":2022,"lines":6073,"planned_direct_returns":12136,
        "seconds":round(time.monotonic()-started,6),"HIA_or_C_instructions_executed":0,
        "compiler_linker_native_invocations":0},sort_keys=True,indent=2))
if __name__=="__main__": main()
