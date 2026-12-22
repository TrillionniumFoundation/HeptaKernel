#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive private v2 verification units by exact, reversible source edits."""
from __future__ import annotations
import argparse
import ast
import difflib
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Provenance v2 derivation requires assertions")

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.current102-provenance-v2-source-contract.v1"
UNIT_DIR = Path("tests/current102_provenance_v2_sources")
CONTRACT = Path("compatibility/current102-provenance-v2-source-contract.json")
OUTER = "disk_init_getcwd_owned_current_support"
HEADER = ("# GENERATED SOURCE UNIT: current102 provenance v2.\n"
          "# Only manifest-listed functions are extracted by the private loader.\n"
          "# Historical build/CLI functions in this unit are not entry points.\n")
# Cohort at 17708b0b761c011e14e29fe0118a0cc1d7fc402c: 32 pins retain the
# complete 6ffd63cc13385fa92c747b0a668727c687c38755 sources; only exec-fetch
# follows its published exact-report reader migration.
PINNED = json.loads(r'''{
  "tests/disk_init_activation_start_runtime_build_support.py": {
    "bytes": 20088,
    "sha256": "becb0e47f7f17ae00aa13a6789f10d6cace38423497116a42051c751053ac637"
  },
  "tests/disk_init_anon_start_runtime_build_support.py": {
    "bytes": 15222,
    "sha256": "90f81132a52d5531aa9ac6306cf93c9b68ab283f33eb291e628e667d1f1b2822"
  },
  "tests/disk_init_callback_dispatch_runtime_build_support.py": {
    "bytes": 25445,
    "sha256": "dddd5318a2e401e3022e78df509d4186b6b0f8f538abe4e1b81a699e4234973b"
  },
  "tests/disk_init_callback_finish_runtime_build_support.py": {
    "bytes": 11712,
    "sha256": "8a01261beff9f1d9c2633ffd264af38e76e87202b12d21530eee6407a81e5e75"
  },
  "tests/disk_init_callback_observe_runtime_build_support.py": {
    "bytes": 11711,
    "sha256": "5dff13a167625ca3f527ec65514d71873aad07583ef2dc72aaa4a8cf3843f715"
  },
  "tests/disk_init_context_start_runtime_build_support.py": {
    "bytes": 12279,
    "sha256": "d7d594a41861d9841e0f76b2fdd49796261e26bfec4690607d1a17b950d6464e"
  },
  "tests/disk_init_descriptor_start_runtime_build_support.py": {
    "bytes": 17869,
    "sha256": "cd449ad35e396da3490a50c84511a1a32bab858882e683ef7ab240a6e4e696d4"
  },
  "tests/disk_init_device_prepare_runtime_build_support.py": {
    "bytes": 15068,
    "sha256": "1f6bcb05307bb6a0839dd6899901b5b0502353276f44ebeaae5faf19c3c39dd4"
  },
  "tests/disk_init_exec_fetch_build_support.py": {
    "bytes": 17506,
    "sha256": "a93896c3dca9af3e85737841482fc80671b4d8402f4b1255686cb8406f5c7e0f"
  },
  "tests/disk_init_exec_prepare_runtime_build_support.py": {
    "bytes": 16365,
    "sha256": "ef5249cceacdf528af3deb8cb4f83b91872c4e75c03efaf4212b5ce6457e9b28"
  },
  "tests/disk_init_exec_start_runtime_build_support.py": {
    "bytes": 12352,
    "sha256": "4b9a54b4c1f609ddd6c524bb033008ec6c83a19d5ce5c21783d231ce0e1006da"
  },
  "tests/disk_init_exit_publish_runtime_build_support.py": {
    "bytes": 11657,
    "sha256": "34416712affca03d1d1bb19c9a87dec2dc32a6c1e4a3203c21b3fe44dbb0d7fa"
  },
  "tests/disk_init_fault_publish_runtime_build_support.py": {
    "bytes": 11896,
    "sha256": "f4a766f6ffecb39cdbb93c4c513b4b85464fcdf0d74bfe6f75eed0add374c0f7"
  },
  "tests/disk_init_getcwd_owned_current_support.py": {
    "bytes": 36172,
    "sha256": "23ee00a1369e01dce60f47742f801a29f956b3966879a436251b2c937b5af9eb"
  },
  "tests/disk_init_getcwd_owned_link_support.py": {
    "bytes": 29337,
    "sha256": "f81cc6c030d021172f9bb04bb72b94f526997fadfd6d2de15c70bccc8722bc43"
  },
  "tests/disk_init_getcwd_owned_provider_binding_support.py": {
    "bytes": 21528,
    "sha256": "177a7eb7af3832dd461af0ee6ea5546f7ed62fb00631ada35ee3c59c224a61ea"
  },
  "tests/disk_init_getcwd_owned_selection_support.py": {
    "bytes": 23867,
    "sha256": "c199cb37fb461ec30801d1b91e9425b90ed1cfff95d9d789a8510fa9a0fc73e5"
  },
  "tests/disk_init_import_prepare_runtime_build_support.py": {
    "bytes": 14732,
    "sha256": "9957512e837059190aedecd613ce3041704d7f0e7613b0d33ea750869fb22e4b"
  },
  "tests/disk_init_loader_alias_start_runtime_build_support.py": {
    "bytes": 20974,
    "sha256": "c7134675df807032e1adeeb4c67a1ff9f613780cd88c1f2305de7effe16afdcb"
  },
  "tests/disk_init_memory_admit_runtime_build_support.py": {
    "bytes": 16671,
    "sha256": "ddce4d96b82932cbc22440042c4481f8194f78fc7855465887b6091a59b64b03"
  },
  "tests/disk_init_memory_build_support.py": {
    "bytes": 60423,
    "sha256": "7a15aa5c32861d123f9a352e24a793c947cf6c32daad1e221b1d008dc4c08afc"
  },
  "tests/disk_init_memory_start_runtime_build_support.py": {
    "bytes": 16374,
    "sha256": "6a25cb4aad9858a1bcaba4c20c799e69ebdf6bd6dfb6d8921d2159ab634e2da1"
  },
  "tests/disk_init_pages_start_runtime_build_support.py": {
    "bytes": 12778,
    "sha256": "b801159b3a51d6c24810fb671c8b2394d6726b5835ffb07584626959e3f027b2"
  },
  "tests/disk_init_paging_activate_runtime_build_support.py": {
    "bytes": 19941,
    "sha256": "21f14875036521812fde48f26facbcb6e075120c852ae69846f1bb4bc5471386"
  },
  "tests/disk_init_paging_start_runtime_build_support.py": {
    "bytes": 12263,
    "sha256": "95bffbf46cdaa5fc84266d3863e585a697662e1bd7260d88dafce2695d8da21d"
  },
  "tests/disk_init_stack_start_runtime_build_support.py": {
    "bytes": 12192,
    "sha256": "49c44192b27a77ab43104029f6937008fb44bd3c9e89e3ddd4fcd6d03249050c"
  },
  "tests/disk_init_stop_start_runtime_build_support.py": {
    "bytes": 21453,
    "sha256": "9d1a7ae6c9c2c6a403c8093fd7104bfaa3a4e898c86840752e09a537d476622c"
  },
  "tests/disk_init_syscall_start_runtime_build_support.py": {
    "bytes": 14072,
    "sha256": "eda79d5dd4add186487d493f4550f74d12b6240bd63053c977c13a56a18da3af"
  },
  "tests/disk_init_timer_activate_runtime_build_support.py": {
    "bytes": 18080,
    "sha256": "5362488fbe071594117229e37f2b618cec354d968f1c7b42e3219f4322ca72f4"
  },
  "tests/disk_init_usercopy_runtime_build_support.py": {
    "bytes": 20029,
    "sha256": "fb4a92631b98108b02d70bbbd0a221bf392cf0b2e873f6cce854b57aef2926ef"
  },
  "tests/disk_init_vm_runtime_build_support.py": {
    "bytes": 15663,
    "sha256": "eedb124ff3bfc09aca80c99465d54779f2fa815838de665f8b925978dfc05ce9"
  },
  "tools/build_disk_init_getcwd_owned_current.py": {
    "bytes": 14988,
    "sha256": "1a5049404d4ec41b7498e4addbdb7464a1f4b1ce81ef86e19ec0f674b50018e7"
  },
  "tools/hia_object_snapshot.py": {
    "bytes": 3068,
    "sha256": "2691a290e8f94dfda828359650fbfb0ed6f7a1c590e5050cf6881e49d492df09"
  }
}''')
CHAIN = tuple(json.loads(r'''["disk_init_callback_dispatch_runtime_build_support","disk_init_loader_alias_start_runtime_build_support","disk_init_timer_activate_runtime_build_support","disk_init_syscall_start_runtime_build_support","disk_init_import_prepare_runtime_build_support","disk_init_device_prepare_runtime_build_support","disk_init_descriptor_start_runtime_build_support","disk_init_paging_activate_runtime_build_support","disk_init_activation_start_runtime_build_support","disk_init_stop_start_runtime_build_support","disk_init_callback_finish_runtime_build_support","disk_init_callback_observe_runtime_build_support","disk_init_exit_publish_runtime_build_support","disk_init_fault_publish_runtime_build_support","disk_init_paging_start_runtime_build_support","disk_init_anon_start_runtime_build_support","disk_init_pages_start_runtime_build_support","disk_init_context_start_runtime_build_support","disk_init_stack_start_runtime_build_support","disk_init_exec_start_runtime_build_support","disk_init_memory_admit_runtime_build_support","disk_init_memory_start_runtime_build_support","disk_init_exec_prepare_runtime_build_support","disk_init_exec_fetch_build_support","disk_init_usercopy_runtime_build_support","disk_init_vm_runtime_build_support","disk_init_memory_build_support"]'''))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def positions(source):
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    return offsets


def region(node, offsets):
    return (offsets[node.lineno - 1] + node.col_offset,
            offsets[node.end_lineno - 1] + node.end_col_offset)


def apply_forward(source, edits):
    result = source
    for edit in reversed(edits):
        start, end = edit["start"], edit["end"]
        require(result[start:end] == edit["before"], "Source edit text differs")
        result = result[:start] + edit["after"] + result[end:]
    return result


def inverse(derived, edits):
    shifted = []
    delta = 0
    for edit in edits:
        start = edit["start"] + delta
        shifted.append((start, start + len(edit["after"]), edit))
        delta += len(edit["after"]) - len(edit["before"])
    restored = derived
    for start, end, edit in reversed(shifted):
        require(restored[start:end] == edit["after"], "Inverse edit text differs")
        restored = restored[:start] + edit["before"] + restored[end:]
    return restored


def function_obligations(function):
    return {
        "name": function.name,
        "assertions": sum(isinstance(n, ast.Assert) for n in ast.walk(function)),
        "calls": [ast.unparse(n.func) for n in ast.walk(function) if isinstance(n, ast.Call)],
        "returns": sum(isinstance(n, ast.Return) for n in ast.walk(function)),
        "original_ast_sha256": digest(ast.dump(function, include_attributes=False).encode()),
    }


def derive_unit(module, source):
    require(source.isascii() and "_v2" not in source, "Unexpected source encoding or reserved identifier")
    tree = ast.parse(source)
    definitions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    names = ("read_inputs", "linked_binding", "verify") if module == OUTER else ("verify_build", "linked_binding")
    require(set(names) <= set(definitions), "Required source functions missing")
    offsets = positions(source)
    edits = [{"start": 0, "end": 0, "before": "", "after": HEADER,
              "obligation": "Mark the whole generated source as a private derivation unit."}]
    counts = {}

    def edit(start, end, after, obligation):
        edits.append(dict(start=start, end=end, before=source[start:end],
                          after=after, obligation=obligation))

    def retarget(call, destination, tag, first_argument=None):
        start, end = region(call.func, offsets)
        edit(start, end, destination, tag)
        if first_argument is not None:
            require(source[end] == "(", "Call opening parenthesis differs")
            edit(end + 1, end + 1, repr(first_argument) + ", ", tag + " Explicit owner.")
        counts[tag] = counts.get(tag, 0) + 1

    for name in names:
        function = definitions[name]
        line_start = offsets[function.lineno - 1]
        line_end = offsets[function.lineno]
        header = source[line_start:line_end]
        close = header.rfind("):")
        require(close >= 0 and "\n" not in header[:close], "Unsupported multiline function signature")
        addition = ", _v2" if function.args.kwonlyargs else ", *, _v2"
        edit(line_start + close, line_start + close, addition,
             "Require an explicit invocation-local capability; no optional skip flag.")
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            spelling = ast.unparse(node.func)
            if module == OUTER:
                if name == "read_inputs" and spelling == "current.verify_build":
                    retarget(node, "_v2.qualify", "Execute the complete 27-node provenance walk once.")
                elif name == "linked_binding" and spelling == "current.linked_binding":
                    retarget(node, "_v2.bind_top", "Bind the qualified 101-object prefix to both actual images.")
                elif name == "verify" and spelling in ("read_inputs", "linked_binding"):
                    retarget(node, "_v2." + spelling,
                             "Use the private derived outer " + spelling + " in this invocation.")
            else:
                index = CHAIN.index(module)
                child = CHAIN[index + 1] if index + 1 < len(CHAIN) else None
                if name == "verify_build" and spelling == "base.verify_build":
                    require(child is not None and len(node.args) == 1 and not node.keywords,
                            "Unexpected predecessor verification call")
                    retarget(node, "_v2.verify_child",
                             "Execute the complete predecessor node before the remaining parent checks.", child)
                elif name == "linked_binding" and spelling == "verify_build":
                    require(len(node.args) == 1 and not node.keywords,
                            "Unexpected own provenance check")
                    retarget(node, "_v2.require_qualified",
                             "Move the full node verification to the required provenance phase.", module)
                elif name == "linked_binding" and spelling == "base.linked_binding":
                    require(child is not None, "Unexpected terminal predecessor binding")
                    retarget(node, "_v2.bind_child",
                             "Execute all predecessor binding checks using the same qualified node.", child)
                elif spelling == "read_preserved_runtime":
                    retarget(node, "_v2.predecessor",
                             "Keep the exact predecessor reader and bind its complete result to this invocation.", module)

    if module == OUTER:
        require(counts == {
            "Execute the complete 27-node provenance walk once.": 1,
            "Bind the qualified 101-object prefix to both actual images.": 1,
            "Use the private derived outer read_inputs in this invocation.": 1,
            "Use the private derived outer linked_binding in this invocation.": 1,
        }, "Outer movement inventory differs")
    else:
        child = CHAIN.index(module) + 1 < len(CHAIN)
        require(counts.get("Move the full node verification to the required provenance phase.") == 1,
                "Each binder must require exactly one qualified node")
        require(counts.get("Execute the complete predecessor node before the remaining parent checks.", 0) == int(child),
                "Predecessor verification edge differs")
        require(counts.get("Execute all predecessor binding checks using the same qualified node.", 0) == int(child),
                "Predecessor binding edge differs")
        expected_readers = 2 if "read_preserved_runtime" in definitions else 0
        require(counts.get("Keep the exact predecessor reader and bind its complete result to this invocation.", 0) == expected_readers,
                "Predecessor reader edge differs")

    edits.sort(key=lambda row: (row["start"], row["end"]))
    require(all(a["end"] <= b["start"] and
                (a["start"], a["end"]) != (b["start"], b["end"])
                for a, b in zip(edits, edits[1:])), "Overlapping source edits")
    derived = apply_forward(source, edits)
    require(inverse(derived, edits) == source, "Complete original source inverse differs")
    ast.parse(derived)
    # The inverse is a full-file byte equality, not only an AST comparison.
    return derived, dict(
        module=module, functions=list(names), edits=edits,
        movements=counts, original_obligations=[function_obligations(definitions[n]) for n in names],
        full_original_source_recovered=True,
        all_other_source_bytes_unchanged=True,
    )


def continuation_plan(function):
    """Prove a direct child barrier and retain every other statement in order."""
    candidates = [node for node in ast.walk(function) if isinstance(node, ast.Call) and
                  ast.unparse(node.func) in ("_v2.verify_child", "_v2.bind_child")]
    if not candidates:
        return dict(kind="terminal", original_body_sha256=digest(
            ast.dump(ast.Module(body=function.body, type_ignores=[]), include_attributes=False).encode()))
    require(len(candidates) == 1, "A continuation must have exactly one child barrier")
    call = candidates[0]
    located = []
    for index, statement in enumerate(function.body):
        if isinstance(statement, ast.Expr) and statement.value is call:
            located.append((index, None))
        elif isinstance(statement, ast.Assign) and statement.value is call:
            require(len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name),
                    "Child result has a non-scalar assignment target")
            located.append((index, statement.targets[0].id))
    require(len(located) == 1, "Child call is not a direct statement boundary")
    index, target = located[0]
    require(call.args and isinstance(call.args[0], ast.Constant) and
            type(call.args[0].value) is str and call.args[0].value in CHAIN,
            "Child owner is not an explicit pinned module")
    require(all(keyword.arg is not None for keyword in call.keywords),
            "Expanded child keyword arguments are unsupported")
    prefix, barrier, suffix = function.body[:index], function.body[index], function.body[index + 1:]
    require(all(isinstance(node, (ast.Assert, ast.Assign, ast.Expr)) for node in prefix),
            "Prefix has unsupported control flow")
    require(not any(isinstance(node, (ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.Await))
                    for statement in prefix for node in ast.walk(statement)),
            "Prefix has unsupported suspended or assignment-expression state")
    require(function.args.vararg is None and function.args.kwarg is None,
            "Continuation function has variadic parameters")
    state = {argument.arg for argument in
             (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)
             if argument.arg != "_v2"}
    # Comprehension targets are scoped inside the comprehension; they are not
    # live locals of the parent function. Only assignment targets add locals.
    state |= {node.id for statement in prefix if isinstance(statement, ast.Assign)
              for target in statement.targets for node in ast.walk(target)
              if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    def identity(body):
        return digest(ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False).encode())
    require(identity(prefix + [barrier] + suffix) == identity(function.body),
            "Continuation reconstruction omitted or reordered an original statement")
    return dict(kind="prefix-child-suffix", barrier_index=index,
        child=call.args[0].value, result_target=target, state_names=sorted(state),
        child_arguments=[ast.unparse(node) for node in call.args[1:]],
        child_keywords=[dict(name=keyword.arg, expression=ast.unparse(keyword.value))
                        for keyword in call.keywords],
        prefix_sha256=identity(prefix), child_statement_sha256=identity([barrier]),
        suffix_sha256=identity(suffix), original_body_sha256=identity(function.body),
        statements_reconstructed_exactly=True,
        prefix_assertions=sum(isinstance(node, ast.Assert) for statement in prefix for node in ast.walk(statement)),
        suffix_assertions=sum(isinstance(node, ast.Assert) for statement in suffix for node in ast.walk(statement)))


def continuation_functions(function):
    """Compile-time AST split; no old statement is replaced by a success result."""
    import copy
    plan = continuation_plan(function)
    if plan["kind"] == "terminal":
        return plan, {}
    index = plan["barrier_index"]
    barrier = function.body[index]
    call = barrier.value
    state_names = plan["state_names"]
    prefix = copy.deepcopy(function)
    prefix.name += "__prefix"
    prefix.body = copy.deepcopy(function.body[:index])
    packet = ast.Dict(
        keys=[ast.Constant("child"), ast.Constant("state"), ast.Constant("args"), ast.Constant("kwargs")],
        values=[
            copy.deepcopy(call.args[0]),
            ast.Dict(keys=[ast.Constant(name) for name in state_names],
                     values=[ast.Name(id=name, ctx=ast.Load()) for name in state_names]),
            ast.Tuple(elts=copy.deepcopy(call.args[1:]), ctx=ast.Load()),
            ast.Dict(keys=[ast.Constant(keyword.arg) for keyword in call.keywords],
                     values=[copy.deepcopy(keyword.value) for keyword in call.keywords]),
        ])
    prefix.body.append(ast.Return(value=packet))
    suffix = copy.deepcopy(function)
    suffix.name += "__suffix"
    suffix.args = ast.arguments(posonlyargs=[], args=[ast.arg(arg=name) for name in state_names],
        vararg=None, kwonlyargs=[ast.arg(arg="_v2"), ast.arg(arg="_v2_child_result")],
        kw_defaults=[None, None], kwarg=None, defaults=[])
    suffix.body = []
    if plan["result_target"] is not None:
        assignment = copy.deepcopy(barrier)
        assignment.value = ast.Name(id="_v2_child_result", ctx=ast.Load())
        suffix.body.append(assignment)
    suffix.body += copy.deepcopy(function.body[index + 1:])
    require(suffix.body, "A continuation suffix is empty")
    return plan, {"prefix": ast.fix_missing_locations(prefix),
                  "suffix": ast.fix_missing_locations(suffix)}



def prepare(root=ROOT):
    root = Path(root).resolve()
    originals = {}
    for relative, expected in PINNED.items():
        raw = (root / relative).read_bytes()
        require(len(raw) == expected["bytes"] and digest(raw) == expected["sha256"],
                "Pinned original source differs: " + relative)
        originals[relative] = raw
    files = {}
    units = {}
    for module in (*CHAIN, OUTER):
        relative = "tests/" + module + ".py"
        derived, detail = derive_unit(module, originals[relative].decode("ascii"))
        target = str(UNIT_DIR / (module + ".py"))
        payload = derived.encode("ascii")
        derived_definitions = {node.name: node for node in ast.parse(derived).body if isinstance(node, ast.FunctionDef)}
        detail["continuations"] = {name: continuation_plan(derived_definitions[name])
                                   for name in detail["functions"]} if module != OUTER else {}
        detail.update(original=dict(path=relative, **PINNED[relative]),
                      derived=dict(path=target, bytes=len(payload), sha256=digest(payload)))
        units[module] = detail
        files[target] = payload
    contract = dict(
        schema=SCHEMA,
        original_revision="17708b0b761c011e14e29fe0118a0cc1d7fc402c",
        original_sources=PINNED, chain=list(CHAIN), units=units,
        scope="Experimental invocation-local source derivation; no runtime promotion or differential acceptance.",
        full_image_differential_qualified=False,
        old_sources_modified=False, old_reports_modified=False,
        old_verifier_monkeypatched=False, cross_invocation_results_reused=False,
    )
    files[str(CONTRACT)] = canonical(contract)
    return files, contract


def check(root=ROOT):
    root = Path(root).resolve()
    files, contract = prepare(root)
    for relative, expected in files.items():
        actual = (root / relative).read_bytes()
        require(actual == expected, "Derived source artifact differs: " + relative)
    for detail in contract["units"].values():
        raw = (root / detail["derived"]["path"]).read_text(encoding="ascii")
        restored = inverse(raw, detail["edits"]).encode("ascii")
        require(digest(restored) == detail["original"]["sha256"] and
                len(restored) == detail["original"]["bytes"],
                "Full inverse does not recover the pinned source")
    return contract


def difference(root=ROOT):
    files, contract = prepare(root)
    changes = []
    for detail in contract["units"].values():
        before = (Path(root) / detail["original"]["path"]).read_text().splitlines(keepends=True)
        after = files[detail["derived"]["path"]].decode().splitlines(keepends=True)
        changes.extend(difflib.unified_diff(before, after,
            fromfile=detail["original"]["path"], tofile=detail["derived"]["path"]))
    return "".join(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--diff", action="store_true")
    args = parser.parse_args()
    require(sum((args.write, args.check, args.diff)) == 1, "Choose exactly one operation")
    if args.diff:
        sys.stdout.write(difference())
        return
    if args.write:
        files, _ = prepare()
        for relative, raw in files.items():
            path = ROOT / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    result = check()
    print(json.dumps(dict(status="SOURCE_BOUND", units=len(result["units"]),
                          provenance_nodes=len(CHAIN), full_image_differential_qualified=False),
                     sort_keys=True))


if __name__ == "__main__":
    main()

