#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""First Python data check of the pinned new helper; old tests remain source data."""
import __future__ as future_features
import ast
import builtins
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import sys

PINS_ID = (25437, "eda5988ca999b74f4c951954578d58cee66d2b89ff333a154acac70443c24184", "ac0b4901cca890f3a4746467676851dc81a037d0")
def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def pinned(raw, expected, label):
    value = identity(raw)
    need(tuple(value[k] for k in ("bytes", "sha256", "git_blob")) == expected,
         "whole identity mismatch: " + label)
    return value

def stable_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "regular bounded input")
        data = bytearray()
        while len(data) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        after = os.fstat(fd)
        keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, k) == getattr(after, k) for k in keys), "changed open input")
        need(len(data) == before.st_size and len(data) <= limit, "complete bounded input")
        return bytes(data)
    finally:
        os.close(fd)

def unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)

def write_copy(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            need(stream.write(raw) == len(raw), "complete data write")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "non-executable private data mode")
    need(stable_read(path, len(raw)) == raw, "complete written data readback")
    return identity(raw)


def literal_files(raw, expected_map, label):
    source_text = raw.decode("utf-8")
    tree = ast.parse(source_text, filename=label, mode="exec")
    mains = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"]
    need(len(mains) == 1, "one frozen test main as source data")
    files = None
    found_sources = False

    def file_value(node):
        need(isinstance(node, ast.Tuple) and len(node.elts) == 3, "three-field file tuple as source data")
        alias = node.elts[1]
        need(isinstance(alias, (ast.Dict, ast.DictComp)), "original alias AST data")
        return (ast.literal_eval(node.elts[0]),
                {"source":ast.get_source_segment(source_text, alias),
                 "AST":ast.dump(alias, include_attributes=False), "evaluated":False},
                ast.literal_eval(node.elts[2]))

    for statement in mains[0].body:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target = statement.targets[0]
        if isinstance(target, ast.Name) and target.id == "sources":
            found_sources = True
            break
        if isinstance(target, ast.Name) and target.id == "files":
            need(files is None and isinstance(statement.value, ast.Dict), "one literal file table")
            keys = [ast.literal_eval(key) for key in statement.value.keys]
            need(all(type(key) is str for key in keys) and len(keys) == len(set(keys)), "literal unique table keys")
            files = {key:file_value(value) for key,value in zip(keys,statement.value.values)}
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id == "files":
            need(files is not None, "table exists before literal extension")
            key = ast.literal_eval(target.slice)
            need(type(key) is str and key not in files, "unique literal table extension")
            files[key] = file_value(statement.value)
    need(found_sources and type(files) is dict, "complete literal table before source read")
    paths, aliases = {}, {}
    for key, value in files.items():
        need(type(key) is str and type(value) is tuple and len(value) == 3 and
             type(value[0]) is str and value[0].endswith(".hepta") and
             "/" not in value[0] and "\\" not in value[0], "fixed literal source filename")
        need(value[2] is None or (type(value[2]) is str and re.fullmatch(r"[0-9a-f]{64}", value[2])),
             "literal object expectation data")
        paths[key] = "src/" + value[0]
        aliases[key] = value[1]
    need(paths == expected_map, "full old test literal source map")
    return paths, aliases

def bind_new_helper(raw, expected_definitions):
    tree = ast.parse(raw.decode("ascii"), filename="fixed-candidate-helper.py", mode="exec")
    constants = {}
    definitions = []
    imports = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            need(node.module == "__future__" and node.level == 0 and
                 [(x.name,x.asname) for x in node.names] == [("annotations",None)], "fixed future source declaration")
            imports.append("future:annotations")
        elif isinstance(node, ast.Import):
            names = [(x.name,x.asname) for x in node.names]
            need(names in ([("hashlib",None)],[("re",None)]), "fixed standard-library source import")
            imports.append(names[0][0])
        elif isinstance(node, ast.Assign):
            need(len(node.targets) == 1 and isinstance(node.targets[0], ast.Name), "literal top-level constant")
            name = node.targets[0].id
            need(name not in constants, "unique helper constant")
            constants[name] = ast.literal_eval(node.value)
        elif isinstance(node, ast.FunctionDef):
            need(not node.decorator_list and not node.args.defaults and not any(node.args.kw_defaults),
                 "declaration without dynamic decorators/defaults")
            definitions.append(node)
        else:
            need(isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and
                 type(node.value.value) is str, "only inert module documentation")
    need(imports == ["future:annotations","hashlib","re"], "complete original import declarations")
    need(list(constants) == ["HEADER","EXPECTED_ORDERS","LEAVES","DERIVED","LEGACY_SELECTOR","CANONICAL_PAIR"],
         "complete original literal globals")
    need([node.name for node in definitions] == expected_definitions, "complete twelve original helper definitions")
    for function in definitions:
        for node in ast.walk(function):
            need(not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)),
                 "no nested project import or global rebinding")
            if isinstance(node, ast.Attribute):
                need(not node.attr.startswith("__"), "no reflective helper attribute")
            if isinstance(node, ast.Name):
                need(node.id not in ("open","exec","eval","compile","__import__","globals","locals","getattr","setattr"),
                     "no dynamic execution/file capability in helper")
    names = ("ValueError","all","bytes","dict","enumerate","int","len","list","map","range",
             "set","sorted","str","sum","tuple","type")
    namespace = {"__name__": "fixed_new_ready_helper",
                 "__builtins__": {name:getattr(builtins,name) for name in names},
                 "hashlib": hashlib, "re": re, **constants}
    declaration_tree = ast.Module(body=definitions, type_ignores=[])
    # Only the new pinned helper definitions are compiled; no old test node is compiled.
    code = compile(declaration_tree, "fixed-candidate-helper.py", "exec",
                   flags=future_features.annotations.compiler_flag, dont_inherit=True, optimize=0)
    exec(code, namespace, namespace)
    return namespace, {"helper_AST_parses":1, "helper_definition_count":len(definitions),
                       "literal_globals":list(constants), "source_imports_executed":False,
                       "new_helper_declaration_compiles":1}

def definitions(raw):
    positions = list(re.finditer(rb"^fn (f[0-9]+)\(", raw, re.M))
    need(positions and raw.endswith(b"\n"), "complete HIA source data")
    bodies = {}
    order = []
    for index, match in enumerate(positions):
        name = match[1].decode("ascii")
        end = positions[index+1].start() if index+1 < len(positions) else len(raw)
        body = raw[match.start():end]
        need(name not in bodies and body.endswith(b"end\n") and body.count(b"\nend\n") == 1,
             "complete unique HIA definition data")
        order.append(name)
        bodies[name] = body
    return raw[:positions[0].start()], order, bodies

def rename_body(body, old_name, new_name, calls):
    old = b"fn " + old_name.encode() + b"("
    need(body.startswith(old), "exact definition projection")
    value = b"fn " + new_name.encode() + b"(" + body[len(old):]
    seen = re.findall(rb'\{"function":"(f[0-9]+)"\}', value)
    need(all(name.decode() in calls for name in seen), "complete explicit data call map")
    return re.sub(rb'\{"function":"(f[0-9]+)"\}',
                  lambda match:b'{"function":"'+calls[match[1].decode()].encode()+b'"}', value)

def expected_comparison(sources, pair_roles):
    cores = {}
    modules = {}
    for key, raw in sources.items():
        if key not in pair_roles:
            cores[key] = raw
            continue
        preamble, order, bodies = definitions(raw)
        pair = pair_roles[key]
        need(order[-2:] == pair, "last two complete private definitions")
        suffix = b"".join(bodies[name] for name in pair)
        need(raw.endswith(suffix), "full private suffix")
        cores[key] = raw[:-len(suffix)]
        modules[key] = (preamble,order[:-2],bodies)
    policy = b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
    for number, key in enumerate(("exchange","block","idle")):
        _, order, bodies = modules[key]
        need(order == ["f1","f0"], "full original leaf order")
        mapping = {"f0":"f"+str(2+2*number),"f1":"f"+str(3+2*number),"f2":"f38","f3":"f39"}
        policy += b"".join(rename_body(bodies[name],name,mapping[name],mapping) for name in order)
    reserved = None
    if "reserved" in modules:
        _, order, bodies = modules["reserved"]
        mapping = {name:"f"+str(int(name[1:])+20) for name in order}
        mapping.update({"f38":"f38","f39":"f39"})
        reserved = b"".join(rename_body(bodies[name],name,mapping[name],mapping) for name in order)
    return cores, policy, reserved

def source_conditions(cores, policy, reserved_body):
    labels = []
    header = b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
    def check(ok, label):
        need(ok, label)
        labels.append(label)
    def body(raw):
        return b"\n".join(raw.splitlines()[2:]) + b"\n"
    def tokens(raw, mapping):
        return re.sub(rb"\bf[0-9]+\b", lambda m:mapping.get(m[0],m[0]), raw)
    def once(raw, old, new):
        need(raw.count(old) == 1, "unique frozen data replacement")
        return raw.replace(old,new,1)
    check(cores["policy"].startswith(policy) and
          cores["policy"][len(policy):].startswith(b"fn f0("), "policy complete prefix/tail")
    if "reserved" in cores:
        check(cores["reserved"].startswith(policy), "reserved complete prefix")
    if "compose" in cores:
        handoff = cores["handoff"]
        first = tokens(handoff[handoff.index(b"fn f0("):handoff.index(b"fn f3(")],
                       {b"f0":b"f2",b"f1":b"f3",b"f2":b"f4"})
        prefix = header + first + tokens(body(cores["dispatch"]),{b"f0":b"f1"})
        check(cores["compose"].startswith(prefix) and
              cores["compose"][len(prefix):].startswith(b"fn f0("), "bounded-frame complete prefix/tail")
    if "guarded_reverse" in cores:
        prefix = header + tokens(body(cores["compose"]),{b"f0":b"f6"}) + tokens(body(cores["guard"]),{b"f0":b"f7"})
        check(cores["guarded_reverse"].startswith(prefix), "guarded-reverse complete prefix")
    if "rollback_compose" in cores:
        prefix = header + tokens(body(cores["guarded_reverse"]),{b"f0":b"f9"})
        prefix += tokens(body(cores["reserved_comp"]),{b"f0":b"f10",b"f2":b"f11",b"f4":b"f12",b"f5":b"f13"})
        check(cores["rollback_compose"].startswith(prefix), "rollback complete prefix")
    if "forward_compose" in cores:
        reverse = cores["guarded_reverse"]
        prefix = reverse[:reverse.index(b"fn f0(")] + tokens(body(cores["owner"]),{b"f0":b"f15"})
        check(cores["forward_compose"].startswith(prefix), "forward complete prefix")
    if "dispatch_compose" in cores:
        rollback, forward = cores["rollback_compose"], cores["forward_compose"]
        prefix = rollback[:rollback.index(b"fn f0(")] + tokens(rollback[rollback.index(b"fn f0("):],{b"f0":b"f17"})
        prefix += forward[forward.index(b"fn f15("):forward.index(b"fn f0(")]
        prefix += tokens(forward[forward.index(b"fn f0("):],{b"f0":b"f16"}) + reserved_body
        check(cores["dispatch_compose"].startswith(prefix), "dispatch complete prefix")
    if "terminal_dispatch" in cores:
        inherited = once(cores["dispatch_compose"],b"fn f0(packed:",b"fn f32(packed:")
        schedule = cores["schedule"]
        ack = once(schedule[schedule.index(b"fn f4("):schedule.index(b"fn f5(")],b"fn f4(",b"fn f33(")
        check(cores["terminal_dispatch"].startswith(inherited+ack+b"fn f0("), "terminal complete prefix")
    if "failstop" in cores:
        prefix = once(cores["terminal_dispatch"],b"fn f0(packed:",b"fn f34(packed:")+b"fn f0("
        check(cores["failstop"].startswith(prefix), "failstop complete prefix")
    if "restore_select" in cores:
        prefix = once(cores["failstop"],b"fn f0(packed:",b"fn f35(packed:")+b"fn f0("
        check(cores["restore_select"].startswith(prefix), "restore complete prefix")
    if "frame_content" in cores:
        parent = cores["restore_select"]
        edits = [
            (b"  branch valid live(vo,vp,vt,vi,vf) fatal()",b"  branch valid live(vo,vp,vt,vi,vf,vh) fatal()"),
            (b"block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64)",b"block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64,lh:u64)"),
            (b"  branch safe chosen(lf,slot) fatal()",b"  branch safe chosen(lf,slot,lh) fatal()"),
            (b"block chosen(checkedframe:u64,checkedslot:u64)\n  ret(checkedframe)",
             b'block chosen(checkedframe:u64,checkedslot:u64,checkedtop:u64)\n  admitted:u64 = call(checkedframe,checkedtop) {"function":"f36"}\n  contentzero:u64 = const() {"value":0}\n  contentok:bool = compare.eq(admitted,contentzero)\n  branch contentok content_return(checkedframe) fatal()\nblock content_return(finalframe:u64)\n  ret(finalframe)'),
        ]
        for old,new in edits:
            parent = once(parent,old,new)
        start = parent.index(b"fn f0(packed:")
        end = cores["frame_content"].index(b"fn f0(packed:")
        check(cores["frame_content"][:start] == parent[:start], "frame-content complete parent prefix")
        check(cores["frame_content"][start:end].startswith(b"fn f36("), "frame-content helper boundary")
        check(cores["frame_content"][end:] == parent[start:], "frame-content full transformed tail")
    return labels

def changed_call(raw, function, original, replacement):
    _, _, bodies = definitions(raw)
    body = bodies[function]
    before = b'{"function":"' + original.encode() + b'"}'
    after = b'{"function":"' + replacement.encode() + b'"}'
    need(body.count(before) == 1 and raw.count(body) == 1, "one precise negative source-data call")
    return raw.replace(body,body.replace(before,after,1),1)

def run_cases(namespace, pins, raws, execution_counts):
    source_files = {row["repository_path"]:raws[row["input_path"]]
                    for row in pins["files"] if row["role"] == "source"}
    test_files = [row for row in pins["files"] if row["role"] == "composer_source_data"]
    need(len(source_files) == 26 and len(test_files) == 9, "complete 26-source/nine-composer data set")
    raw_api = namespace["ready_composition"]
    def api(sources):
        execution_counts["helper_calls_started"] += 1
        try:
            value = raw_api(sources)
        except BaseException:
            execution_counts["helper_calls_raised"] += 1
            raise
        else:
            execution_counts["helper_calls_returned"] += 1
            return value
    cases = []
    full_roles = {}
    test_AST_parses = 0
    for row in test_files:
        path = row["repository_path"]
        roles, aliases = literal_files(raws[row["input_path"]],pins["composer_input_maps"][path],path)
        test_AST_parses += 1
        for role,source in roles.items():
            need(role not in full_roles or full_roles[role] == source, "consistent full role source")
            full_roles[role] = source
        sources = {role:source_files[source] for role,source in roles.items()}
        before = tuple(sources.items())
        expected = expected_comparison(sources,pins["private_pair_roles"])
        actual = api(sources)
        need(type(actual) is tuple and len(actual) == 3 and actual == expected, "whole actual helper result equals complete source projection")
        need(tuple(sources.items()) == before, "original source map untouched")
        labels = source_conditions(*actual)
        if "reserved" in sources:
            need(sources["reserved"].startswith(actual[1]), "retained later full reserved source assertion")
            labels.append("later full reserved source assertion")
        cases.append({"composer":path,"roles":len(sources),"old_aliases_as_unevaluated_source_data":aliases,
                      "complete_core_identities":{k:identity(v) for k,v in actual[0].items()},
                      "policy_prefix":identity(actual[1]),"reserved_plus20":identity(actual[2]) if actual[2] is not None else None,
                      "source_conditions":labels,"source_map_unchanged":True})
    full_roles["stack_bounded_dispatch"] = "src/x86_native_stack_bounded_dispatch.hepta"
    need(len(full_roles) == 26 and set(full_roles.values()) == set(source_files), "full role union includes all 26 sources")
    full = {role:source_files[path] for role,path in full_roles.items()}
    before = tuple(full.items())
    expected = expected_comparison(full,pins["private_pair_roles"])
    actual = api(full)
    need(actual == expected and tuple(full.items()) == before, "full-26 actual helper projection including stack role")
    stack, frame = full["stack_bounded_dispatch"], full["frame_content"]
    need(stack[:stack.index(b"fn f37(")] == frame[:frame.index(b"fn f34(")], "unchanged stack prefix data assertion")
    need(stack[stack.index(b"fn f36("):stack.index(b"fn f0(packed:")] ==
         frame[frame.index(b"fn f36("):frame.index(b"fn f0(packed:")], "unchanged stack f36 data assertion")
    full_case = {"roles":26,"complete_core_identities":{k:identity(v) for k,v in actual[0].items()},
                 "source_conditions":source_conditions(*actual),"stack_source_assertions":2,"source_map_unchanged":True}
    negatives = []
    def refused(label, data, message):
        before = tuple(data.items())
        try:
            api(data)
        except ValueError as error:
            need(str(error) == message, "specific source-data refusal boundary")
            need(tuple(data.items()) == before, "rejected source map untouched")
            negatives.append({"case":label,"exception":"ValueError","message":str(error),"source_map_unchanged":True})
        else:
            raise ValueError("mutated source relationship accepted: "+label)
    missing = dict(full)
    del missing["idle_comp"]
    refused("missing inherited idle-compensation parent",missing,"complete reserved-compensation parents required")
    altered = dict(full)
    altered["dispatch_compose"] = changed_call(altered["dispatch_compose"],"f12","f38","f13")
    refused("retained full rollback copy calls old selector",altered,"entire rollback-to-downstream function inheritance mismatch")
    pair = dict(full)
    pair["idle_comp"] = changed_call(pair["idle_comp"],"f38","f39","f1")
    refused("shared private canonical pair changed",pair,"secondary whole shared pair mismatch")
    return {"composer_AST_parses":test_AST_parses,"composer_helper_calls":len(cases),
            "composer_cases":cases,"full_26_role_case":full_case,"full_26_role_helper_calls":1,
            "negative_helper_calls":len(negatives),"negative_cases":negatives,"total_helper_calls":len(cases)+1+len(negatives)}

def main():
    need(len(sys.argv) == 3, "usage: check_new_helper.py INPUT_ROOT NEW_OUTPUT")
    need(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux data-only observer")
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and
         sys.flags.optimize == 0 and __debug__, "use python3 -I -S -B")
    resource.setrlimit(resource.RLIMIT_CPU, (60,60))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20,256 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20,4 << 20))
    root = Path(sys.argv[1]).resolve(strict=True)
    out = Path(sys.argv[2])
    need(root.is_dir() and not out.exists() and not out.is_symlink(), "fresh private data output")
    method = Path(__file__).resolve(strict=True)
    method_raw = stable_read(method,1 << 17)
    pins_raw = stable_read(root/"input-pins.json",PINS_ID[0])
    pinned(pins_raw,PINS_ID,"complete fixed input manifest")
    pins = unique_json(pins_raw)
    need(pins["file_count"] == len(pins["files"]) == 37 and pins["file_bytes"] == 1176172 and
         pins["source_count"] == 26 and pins["source_bytes"] == 746754 and
         pins["composer_source_count"] == 9, "fixed complete input extents")
    raws = {}
    for row in pins["files"]:
        name = row["input_path"]
        need(type(name) is str and name not in raws and not name.startswith("/") and "\\" not in name and
             all(part not in ("",".","..") for part in name.split("/")), "unique fixed relative input")
        raw = stable_read(root/name,row["bytes"])
        pinned(raw,tuple(row[k] for k in ("bytes","sha256","git_blob")),name)
        raws[name] = raw
    need(sum(map(len,raws.values())) == 1176172, "all complete fixed input bytes")
    candidate = unique_json(raws["inputs/candidate-manifest.json"])
    source_pins = {row["repository_path"]:row for row in pins["files"] if row["role"] == "source"}
    need(len(candidate["modules"]) == 9 and candidate["total_source_bytes"] == 554172,
         "fixed candidate manifest scope")
    for row in candidate["modules"]:
        need(all(row[k] == source_pins[row["path"]][k] for k in ("bytes","sha256","git_blob")),
             "complete staged candidate identity")
    out.mkdir(mode=0o700)
    report = {
        "schema":"heptakernel.ready-secondary-helper-first-python-data-result.v1",
        "status":"FAIL",
        "method":identity(method_raw),
        "input_manifest":identity(pins_raw),
        "inputs":pins["files"],
        "execution_counts":{"helper_calls_started":0,"helper_calls_returned":0,"helper_calls_raised":0},
        "old_test_nodes_compiled_or_executed":0,
        "old_standalone_project_methods_executed":0,
        "production_helper_imported_or_executed":False,
        "HIA_source_executions":0,
        "compiler_or_native_or_guest_executions":0,
        "new_object_pins_bound":False,
        "new_machine_stack_bound_qualified":False,
        "scope":"Only the new fixed helper definitions execute in a limited pure namespace. Old composer sources are AST/literal data; all HIA files remain bytes.",
    }
    try:
        namespace, binding = bind_new_helper(raws["candidate-helper.py"],pins["expected_helper_definitions"])
        report["binding"] = binding
        report["data_results"] = run_cases(namespace,pins,raws,report["execution_counts"])
        need(report["execution_counts"] == {"helper_calls_started":13,"helper_calls_returned":10,"helper_calls_raised":3},
             "exact ten complete returns and three declared source refusals")
        for name, raw in raws.items():
            need(stable_read(root/name,len(raw)) == raw,"complete fixed input postread")
        need(stable_read(root/"input-pins.json",len(pins_raw)) == pins_raw and
             stable_read(method,len(method_raw)) == method_raw,"fixed input manifest and method postread")
        report["all_complete_inputs_postread_equal"] = True
        report["status"] = "NEW_HELPER_AST_AND_PURE_SOURCE_DATA_PASS"
    except BaseException as error:
        report["status"] = "FAIL"
        report["error"] = {"type":type(error).__name__,"message":str(error)}
        raise
    finally:
        encoded = (json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8")
        need(len(encoded) <= 1 << 20,"bounded complete data result")
        report_id = write_copy(out/"report.json",encoded)
    print(json.dumps({"status":report["status"],"report":report_id,
                      "execution_counts":report["execution_counts"],
                      "composer_input_sets":9,"extra_full_role_case":26,"negative_cases":3,
                      "old_test_executions":0,"HIA_or_native_executions":0},sort_keys=True))

if __name__ == "__main__":
    main()
