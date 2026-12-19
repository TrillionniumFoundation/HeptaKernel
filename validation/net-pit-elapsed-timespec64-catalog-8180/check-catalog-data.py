# SPDX-License-Identifier: MIT
"""Pure data check: select fixed builder declarations, never import/run its entrypoint."""
import ast, builtins, hashlib, json, re, struct, sys
from pathlib import Path, PurePosixPath

def need(v, m):
    if not v:
        raise ValueError(m)

def identity(b):
    return dict(bytes=len(b), sha256=hashlib.sha256(b).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())

def read(p):
    p = Path(p)
    need(p.is_file() and not p.is_symlink(), "regular data input")
    b = p.read_bytes()
    need(len(b) <= 1048576, "input limit")
    return b

def pairs(rows):
    out = {}
    for k, v in rows:
        need(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs)

need(len(sys.argv) == 8, "old new builder actual-report recipe source-change new-output")
paths = list(map(Path, sys.argv[1:7]))
raws = [read(p) for p in paths]
old_raw, new_raw, builder_raw, actual_raw, recipe_raw, change_raw = raws
pins = [(24875,"90ba4221bc205039e86154ac734cd475f74b7260"),
        (28179,"28e8af2a297a6319ac1a1dbf027c85145b828a25"),
        (33011,"9409ff448da41343935c761ab458cefb1dce706a"),
        (7969,"2f1883f1cead803bfaa837781e0fe96cf83577aa"),
        (8702,"d366b3fa940533dfa0f7f0f81adfbb4a47fba3b9")]
for raw, (size, blob) in zip(raws, pins):
    need(len(raw) == size and identity(raw)["git_blob"] == blob, "whole fixed input")
old, new, actual, recipe, change = map(parse, [old_raw,new_raw,actual_raw,recipe_raw,change_raw])
need(len(new["components"]) == 10 and new["components"][:9] == old["components"], "nine old rows retained")
exclude = ("components","scope")
need({k:v for k,v in old.items() if k not in exclude} ==
     {k:v for k,v in new.items() if k not in exclude}, "other root fields unchanged")
text = old_raw.decode()
for op in change["operations"]:
    if op["kind"] == "insert":
        at = op["character_offset"]
        need(len(text[:at].encode()) == op["utf8_byte_offset"], "insertion byte position")
        text = text[:at] + op["text"] + text[at:]
    else:
        need(op["kind"] == "exact_replace" and text.count(op["before"]) == 1, "single scope edit")
        text = text.replace(op["before"],op["after"])
need(text.encode() == new_raw, "whole forward bytes")
for op in reversed(change["operations"]):
    if op["kind"] == "insert":
        at = op["character_offset"]
        need(text[at:at+len(op["text"])] == op["text"], "inserted payload")
        text = text[:at] + text[at+len(op["text"]):]
    else:
        need(text.count(op["after"]) == 1, "single inverse scope edit")
        text = text.replace(op["after"],op["before"])
need(text.encode() == old_raw, "whole inverse bytes")
need(change["before"] == identity(old_raw) and change["after"] == identity(new_raw), "change identity joins")

tree = ast.parse(builder_raw, filename=str(paths[2]))
fnames = {"need","digest_shape","source_parts","abi_signature","validate_abi_row",
          "dependency_graph","validate_manifest","requested_component_names","resolve_components"}
cnames = {"SOURCE_PROFILE","METADATA_PROFILE","METADATA_PROFILE_V2","MAX_COMPONENTS",
          "MAX_MANIFEST_COMPONENTS","MAX_SOURCE","MAX_FILE"}
selected, found_f, found_c = [], set(), set()
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in fnames:
        need(not node.decorator_list and node.name not in found_f, "plain unique pure function")
        need(not any(isinstance(x,(ast.Import,ast.ImportFrom,ast.Global,ast.Nonlocal,
                                   ast.ClassDef,ast.AsyncFunctionDef,ast.With,ast.AsyncWith))
                     for x in ast.walk(node)), "closed declarations")
        selected.append(node)
        found_f.add(node.name)
    elif isinstance(node, ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        name = node.targets[0].id
        if name in cnames:
            need(all(isinstance(x,(ast.Constant,ast.Dict,ast.BinOp,ast.Pow)) for x in ast.walk(node.value)),
                 "closed constant expression")
            selected.append(node)
            found_c.add(name)
need(found_f == fnames and found_c == cnames, "exact frozen builder selection")
scope = {"__builtins__":{k:getattr(builtins,k) for k in
                        ("ValueError","type","dict","list","str","int","set","tuple","len","all","any")},
         "re":re,"PurePosixPath":PurePosixPath,"RELA":struct.Struct("<QQq")}
exec(compile(ast.Module(body=selected,type_ignores=[]),"<frozen pure builder data>",
             "exec",dont_inherit=True,optimize=0),scope)
need(scope["MAX_COMPONENTS"] == 10 and scope["MAX_MANIFEST_COMPONENTS"] == 64, "unchanged bounds")
need(scope["validate_manifest"](new) is new, "original builder validation")
all_rows = scope["resolve_components"](new,"all")
new_only = scope["resolve_components"](new,"pit-epoch-elapsed-lower-timespec64")
need(len(all_rows["resolved"]) == 10, "all-ten closure")
need(new_only["resolved"] == ["ns-time-pair","pit-epoch-elapsed-lower-timespec64"], "new-only closure")
row = new["components"][-1]
need(row == change["new_row"], "exact appended row")
need(row["evidence"]["native_report_git_blob"] == identity(actual_raw)["git_blob"], "actual report join")
need(actual["status"] == "PASS_FINITE_NATIVE_PIT_ELAPSED_LOWER_TIMESPEC64" and
     actual["observed_unit_summary"] == recipe["expected_success"], "actual finite observation")
need(row["evidence"]["observed_native_entries"] ==
     actual["original_executions"]["unit_export_calls"] == 264120, "observed count")
pins = {x["path"]:x for x in actual["inputs"]}
keys = ("bytes","sha256")
need({k:row["source"][k] for k in keys} == {k:pins["source.hepta.in"][k] for k in keys}, "source join")
need(row["expected_object"] == {k:pins["pit-elapsed-timespec64.o"][k] for k in keys}, "whole object join")
ex = recipe["linked_image_expectations"]
need(row["expected_text"] == {k:ex["component_text"][k] for k in keys} and
     row["expected_metadata"] == {k:ex["metadata_contributions"][0][k] for k in keys}, "whole text/ABI joins")
expected_reloc = {"offset":1333,"import":"native_linux_ns_to_timespec64","type":4,"addend":-4}
need(row["expected_relocations"] == [expected_reloc], "sole original PLT32")
for akey,bkey in (("exports","component_export"),("imports","component_import")):
    a,b = row[akey][0],recipe["ABI"][bkey]
    need([a[k] for k in ("name","parameters","result","effects","call_sites")] ==
         [b[k] for k in ("name","parameters","result","effects","calls")], "complete ABI joins")
for p,raw in zip(paths,raws):
    need(read(p) == raw, "whole post-read unchanged")
report = dict(
    schema="heptakernel.pit-time-catalog-data-validation.v1",
    status="PASS_TEN_COMPONENT_CATALOG_WITH_FROZEN_PURE_BUILDER_VALIDATION",
    method=identity(read(Path(__file__))),
    inputs=[dict(path=str(p),**identity(raw)) for p,raw in zip(paths,raws)],
    selected_original_builder_functions=sorted(fnames),
    selected_original_builder_constants=sorted(cnames),
    original_builder_imported=False,original_builder_entrypoint_called=False,
    full_old_nine_rows_unchanged=True,other_root_fields_unchanged_except_scope=True,
    exact_forward_inverse_whole_bytes_equal=True,compiler_identity_unchanged=True,
    new_row_actual_receipt_and_ABI_joins=True,
    all=all_rows,new_only=new_only,
    possible_all_compiler_calls=2*len(all_rows["resolved"]),
    possible_new_only_compiler_calls=2*len(new_only["resolved"]),
    unchanged_resolved_component_cap=scope["MAX_COMPONENTS"],
    ten_component_library_build_executed=False,HIA_compiler_invocations=0,
    C_compiler_invocations=0,linker_invocations=0,native_subject_calls=0,
    actual_kernel_caller_adoption=False,old_stopped_paths_resumed=False)
data=(json.dumps(report,indent=2)+"\n").encode()
out=Path(sys.argv[7])
with out.open("xb") as stream:
    stream.write(data)
need(read(out)==data,"whole saved result")
print(json.dumps(dict(status=report["status"],report=identity(data),
                      all_resolved=all_rows["resolved"],new_only=new_only["resolved"],
                      new_compiler_or_native_calls=0)))
