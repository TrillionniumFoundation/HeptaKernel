#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One finite new source-data check. Never import or run old project tests."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import sys
import types

HOME=Path("/tmp/heptakernel-8180-ready-tests-r-01")
CONTROL=HOME/"control.json"
CONTROL_GIT="ca573d34aec35a708e81004d81f4cf09f3326506"
report={"schema":"heptakernel.ready-composition-test-data-check.v1",
        "status":"FAIL","old_project_test_calls":0,"HIA_program_calls":0,
        "HIA_compiler_calls":0,"native_calls":0,"guest_calls":0}
saved={}

def need(ok,label):
    if not ok:raise ValueError(label)

def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read(pin,key="file"):
    p=Path(pin[key]);raw=p.read_bytes()
    need(len(raw)<=2<<20,"input extent")
    got=ident(raw)
    need(all(got[k]==pin[k] for k in got),"whole input identity "+str(p))
    if str(p) in saved:need(saved[str(p)]==raw,"input changed between reads")
    saved[str(p)]=raw
    return raw

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
         "isolated data check")
    control_raw=CONTROL.read_bytes()
    need(ident(control_raw)["git_blob"]==CONTROL_GIT,"control identity")
    saved[str(CONTROL)]=control_raw
    control=json.loads(control_raw)
    helper=read(control["helper"]);old_mapper=read(control["remapper"])
    helper_ast=ast.parse(helper)
    imports=[ast.unparse(x) for x in helper_ast.body if isinstance(x,(ast.Import,ast.ImportFrom))]
    need(imports==["from __future__ import annotations","import hashlib","import re"],
         "only approved standard imports")
    need(all(isinstance(x,(ast.Import,ast.ImportFrom,ast.Assign,ast.FunctionDef)) or
             (isinstance(x,ast.Expr) and isinstance(x.value,ast.Constant) and
              isinstance(x.value.value,str)) for x in helper_ast.body),"helper declaration top level")
    for row in control["copied_functions"]:
        start=row["source_start_byte"];body=old_mapper[start:start+row["bytes"]]
        need(ident(body)=={k:row[k] for k in ("bytes","sha256","git_blob")},"whole copied function")
        need(helper.count(body)==1,"exact copied function present once")
    # Only this newly authored, whole-pinned, I/O-free helper is loaded.
    module=types.ModuleType("_ready_source_data_helper")
    exec(compile(helper,str(control["helper"]["file"]),"exec",dont_inherit=True,optimize=0),
         module.__dict__)
    full={row["alias"]:read(row) for row in control["sources"]}
    before=dict(full)
    cores,composed,reserved20=module.ready_composition(full)
    need(full==before and full is not cores,"full source dictionary remains separate")
    subsets=[]
    for case in control["cases"]:
        one={key:full[key] for key in case["keys"]}
        clone=dict(one)
        part,prefix,offset=module.ready_composition(one)
        need(one==clone and prefix==composed,"subset full bytes/prefix")
        need(all(part[k]==cores[k] for k in part),"subset core equality")
        need(offset==(reserved20 if "reserved" in one else None),"subset +20 result")
        subsets.append({"test":case["test"],"data_source_keys":case["keys"],"pass":True})

    def fmap(raw,changes,keep_header=True,context=()):
        header,order,bodies=module.functions(raw)
        declarations={name:changes.get(name,name) for name in order}
        need(set(changes)<=set(order),"mapping domain")
        external=set(t for b in bodies.values() for t in module.call_targets(b))-set(order)
        need(external<=set(("f38","f39")).union(context),
             "only explicit parent declarations/shared pair outside extracted functions")
        body=module._mapped_body(bodies,order,declarations,{x:x for x in external})
        return (header if keep_header else b"")+body

    header=module.HEADER+b"exports(f0)\n"
    relations=[]
    def relation(name,ok):
        need(ok,name);relations.append(name)

    relation("policy core complete prefix",cores["policy"].startswith(composed) and
             cores["policy"][len(composed):].startswith(b"fn f0("))
    relation("reserved core complete prefix",cores["reserved"].startswith(composed) and
             cores["reserved"][len(composed):].startswith(b"fn f0("))
    hand=module.functions(full["handoff"])[2]
    framebody=b"".join(hand[x] for x in ("f0","f1","f2"))
    prefix=header+fmap(framebody,{"f0":"f2","f1":"f3","f2":"f4"},False)
    prefix+=fmap(full["dispatch"],{"f0":"f1"},False)
    relation("bounded frame compose complete prefix",cores["compose"].startswith(prefix) and
             cores["compose"][len(prefix):].startswith(b"fn f0("))
    prefix2=header+fmap(cores["compose"],{"f0":"f6"},False)
    prefix2+=fmap(cores["guard"],{"f0":"f7"},False)
    relation("guarded reverse complete prefix",cores["guarded_reverse"].startswith(prefix2))
    prefix3=header+fmap(cores["guarded_reverse"],{"f0":"f9"},False)
    prefix3+=fmap(cores["reserved_comp"],{"f0":"f10","f2":"f11","f4":"f12","f5":"f13"},False)
    relation("rollback compose complete prefix",cores["rollback_compose"].startswith(prefix3))
    forward=cores["guarded_reverse"].split(b"fn f0(",1)[0]+fmap(cores["owner"],{"f0":"f15"},False)
    relation("forward compose complete prefix",cores["forward_compose"].startswith(forward))
    dp=fmap(cores["rollback_compose"],{"f0":"f17"})
    fp=module.functions(cores["forward_compose"])[2]
    dp+=fp["f15"]+fmap(fp["f0"],{"f0":"f16"},False,set(fp))+reserved20
    relation("dispatch compose explicit complete +20 prefix",cores["dispatch_compose"].startswith(dp))
    schedule=module.functions(full["schedule"])[2]
    inherited=fmap(cores["dispatch_compose"],{"f0":"f32"})
    ack=fmap(schedule["f4"],{"f4":"f33"},False)
    relation("terminal complete core prefix",cores["terminal_dispatch"].startswith(inherited+ack+b"fn f0("))
    relation("failstop complete core prefix",cores["failstop"].startswith(
        fmap(cores["terminal_dispatch"],{"f0":"f34"})+b"fn f0("))
    relation("restore complete core prefix",cores["restore_select"].startswith(
        fmap(cores["failstop"],{"f0":"f35"})+b"fn f0("))
    content=cores["restore_select"]
    replacements=[
      (b"  branch valid live(vo,vp,vt,vi,vf) fatal()",b"  branch valid live(vo,vp,vt,vi,vf,vh) fatal()"),
      (b"block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64)",b"block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64,lh:u64)"),
      (b"  branch safe chosen(lf,slot) fatal()",b"  branch safe chosen(lf,slot,lh) fatal()"),
      (b"block chosen(checkedframe:u64,checkedslot:u64)\n  ret(checkedframe)",
       b'block chosen(checkedframe:u64,checkedslot:u64,checkedtop:u64)\n  admitted:u64 = call(checkedframe,checkedtop) {"function":"f36"}\n  contentzero:u64 = const() {"value":0}\n  contentok:bool = compare.eq(admitted,contentzero)\n  branch contentok content_return(checkedframe) fatal()\nblock content_return(finalframe:u64)\n  ret(finalframe)')]
    for old,new in replacements:
        need(content.count(old)==1,"unique frame relation span")
        content=content.replace(old,new,1)
    split=content.index(b"fn f0(packed:")
    helper_end=cores["frame_content"].index(b"fn f0(packed:")
    relation("frame content exact transformed prefix",cores["frame_content"][:split]==content[:split])
    relation("frame content complete f36 insertion",cores["frame_content"][split:helper_end]==
             module.functions(cores["frame_content"])[2]["f36"])
    relation("frame content complete original public suffix",cores["frame_content"][helper_end:]==content[split:])
    stack=full["stack_bounded_dispatch"];frame=full["frame_content"]
    relation("unchanged stack-prefix assertion",stack[:stack.index(b"fn f37(")]==
             frame[:frame.index(b"fn f34(")])
    relation("unchanged stack-f36 assertion",stack[stack.index(b"fn f36("):stack.index(b"fn f0(packed:")]==
             frame[frame.index(b"fn f36("):frame.index(b"fn f0(packed:")])

    rejected=[]
    def reject(label,key,mutant):
        changed=dict(full);changed[key]=mutant
        try:module.ready_composition(changed)
        except (ValueError,UnicodeError) as e:
            rejected.append({"case":label,"message":str(e),"rejected":True})
        else:raise ValueError("negative accepted: "+label)

    reject("old two-function leaf","exchange",read(control["old_exchange"]))
    reject("missing provider suffix","exchange",full["exchange"][:-625])
    reject("canonical provider byte change","exchange",full["exchange"].replace(b"initial_count",b"initial_c0unt",1))
    reject("exported shared helper","policy",full["policy"].replace(b"exports(f0)\n",b"exports(f0,f38)\n",1))
    reject("unresolved helper reference","policy",full["policy"].replace(b'{"function":"f39"}',b'{"function":"f999"}',1))
    reject("inherited guard drift","policy",full["policy"].replace(b'{"value":140737488355328}',b'{"value":140737488355329}',1))
    rb=module.functions(full["reserved"])[2]["f4"]
    need(rb.count(b'{"function":"f38"}')==1,"dead copy witness")
    reject("unmigrated dead copy","reserved",full["reserved"].replace(rb,rb.replace(b'{"function":"f38"}',b'{"function":"f5"}',1),1))
    reject("incorrect shared plus20 reference","dispatch_compose",full["dispatch_compose"].replace(b'{"function":"f38"}',b'{"function":"f58"}',1))
    pair=module.functions(full["policy"])[2]["f38"]
    reject("duplicate shared definition","policy",full["policy"]+pair)
    reject("unaccounted trailing source byte","policy",full["policy"]+b"\n")

    actual=json.loads(read(control["actual_output_table"]))
    manifest=json.loads(read(control["candidate_manifest"]))
    need(actual["module_count"]==11 and actual["compiler_calls"]==22 and
         actual["target_executions"]==0,"actual table boundary")
    actual_by={x["module_path"]:x for x in actual["modules"]}
    for row in manifest["modules"]:
        a=actual_by[row["path"]]
        need(all(a["source"][k]==row[k] for k in ("bytes","sha256","git_blob")),
             "actual object/new source binding")
    test_rows=[];pin_total=0
    for row in control["tests"]:
        old=read(dict(row["original"],file=row["original_file"]))
        new=read(dict(row["candidate"],file=row["candidate_file"]))
        oa=ast.parse(old);na=ast.parse(new)
        inverse=new
        for edit in row["pin_edits"]:
            before=edit["before"].encode();after=edit["after"].encode()
            need(old.count(before)==1 and new.count(after)==1,"pin uniqueness")
            observed=next(x for x in actual["modules"] if x["name"]==edit["name"])
            need(observed["output"]==edit["actual_object"] and
                 observed["output"]["sha256"]==edit["after"],"pin actual object binding")
            inverse=inverse.replace(after,before,1);pin_total+=1
        if row["composition_patch"]:
            imported=row["added_import"].encode()
            need(inverse.count(imported)==1,"one new pure helper import")
            inverse=inverse.replace(imported,b"",1)
            after=row["prefix_after"].encode();before=row["prefix_before"].encode()
            need(inverse.count(after)==1,"one prefix replacement")
            inverse=inverse.replace(after,before,1)
            marker=b"    record="
            need(old[old.index(marker):]==new[new.index(marker):],"complete runtime tail unchanged")
        need(inverse==old,"complete test inverse")
        need(sum(isinstance(x,ast.Assert) for x in ast.walk(oa))==
             sum(isinstance(x,ast.Assert) for x in ast.walk(na)),"test assertions preserved")
        test_rows.append({"path":row["path"],"original":ident(old),"candidate":ident(new),
                          "composition_patch":row["composition_patch"],
                          "pin_literals":len(row["pin_edits"]),"whole_inverse":True,
                          "runtime_logic_unchanged":True,"test_executed":False})
    need(pin_total==56 and len(test_rows)==15,"fixed patch inventory")

    def source_depth(raw):
        _,order,bodies=module.functions(raw)
        edges={name:module.call_targets(bodies[name]) for name in order}
        busy=set();cache={}
        def visit(name):
            need(name not in busy,"recursive source call graph")
            if name in cache:return cache[name]
            busy.add(name)
            tail=max((visit(x) for x in edges[name]),default=[],key=len)
            busy.remove(name);cache[name]=[name]+tail
            return cache[name]
        chain=visit("f0")
        return {"maximum_function_frames":len(chain),"one_maximum_source_chain":chain,
                "functions":len(order),"bytes_bound":None}
    old_depth=source_depth(read(control["old_stack"]))
    new_depth=source_depth(stack)
    for path,raw in saved.items():need(Path(path).read_bytes()==raw,"input postread")
    report.update(status="PURE_SOURCE_COMPOSITION_DATA_PASS",helper=ident(helper),
                  source_files=len(full),source_bytes=sum(map(len,full.values())),
                  complete_static_relations=relations,subset_api_cases=subsets,
                  negative_controls=rejected,tests=test_rows,pin_literals=pin_total,
                  copied_function_texts=5,stack_source_depth={"old":old_depth,"new":new_depth,
                  "nominal_budget_bytes":15352,"stack_machine_code_bound_checked_here":False,
                  "old_196_case_runtime_qualification_transferred":False},
                  all_inputs_reread_unchanged=True,input_files=len(saved))

if __name__=="__main__":
    out=Path(sys.argv[1]);out.mkdir(mode=0o700,parents=True,exist_ok=False)
    method=Path(__file__).read_bytes()
    report["method"]=ident(method)
    try:
        main()
        need(Path(__file__).read_bytes()==method,"method postread")
    except BaseException as e:
        report["error"]=type(e).__name__+": "+str(e)
        (out/"result.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        raise
    (out/"result.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":report["status"],"result":ident((out/"result.json").read_bytes()),
                      "relations":len(report["complete_static_relations"]),
                      "negative_controls":len(report["negative_controls"]),
                      "test_files":len(report["tests"]),"pin_literals":report["pin_literals"],
                      "old_project_test_calls":0,"native_calls":0},sort_keys=True))
