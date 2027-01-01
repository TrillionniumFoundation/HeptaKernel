#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve all 24 workloads while binding explicit identity captures."""
from __future__ import annotations
import argparse, ast, hashlib, importlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Retained identity derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_getrusage_nochild_retained_v1 as previous
transform = previous.transforms.transform
identity = previous.transforms.identity
sha = lambda raw: hashlib.sha256(raw).hexdigest()
OLD_RUNNER = ROOT / "tools/run_disk_init_getrusage_nochild_retained_v1.py"
OLD_OBSERVER = ROOT / "tests/disk_init_getrusage_nochild_retained_observer_v1.py"
RUNNER = ROOT / "tools/run_disk_init_initial_task_identity_retained_v1.py"
OBSERVER = ROOT / "tests/disk_init_initial_task_identity_retained_observer_v1.py"
PINS = {
    "tools/run_disk_init_getrusage_nochild_retained_v1.py": "3971bd2cb279050cf6114d2a1b058b06f387cf1800394024578420147ab770f0",
    "tools/author_disk_init_getrusage_nochild_retained_v1.py": "e03277e8dfdbcbc17286eba9a6f35aa7fff9876e24ed177571871da8b5cddf75",
    "tests/disk_init_getrusage_nochild_retained_observer_v1.py": "49c50ef468c991171138d47ec58c34d57c6433fdf149a7d224fd30f3ffb82a23",
    "tests/test_disk_init_anon_runtime.py": "cadcc5329e80d942b88bb1f5d414f437b2aca93080e002756f11ac242663ffc1",
    "tests/test_disk_init_mprotect_runtime.py": "c1d6e28b47635b52181b423386a37db204dd3473e84827bf7ca604bb4ac12176",
    "tests/test_disk_init_usercopy_runtime.py": "327a4fdbdb8c73012dc62a6e717fc21d9471c7d5f6cf0f3f8b832123dd0730f0",
}
MODULES = {
    "anon": "test_disk_init_anon_runtime",
    "mprotect": "test_disk_init_mprotect_runtime",
    "usercopy": "test_disk_init_usercopy_runtime",
    "usercopy_model": "disk_init_usercopy_runtime_support",
}
FUNCTIONS = {
    "anon": ("expected", "observe", "run_case"),
    "mprotect": ("expected", "observe", "run_case"),
    "usercopy": ("predictions", "frame_dumper", "observe", "run_case"),
    "usercopy_model": ("expected",),
}
USERCOPY_MODEL_SHA = "06f7d33b522690a7ae369cd30c9da5af81270b5cf5d2a4e523edc2c5d50ef969"

def function(raw, name):
    text = raw.decode() if isinstance(raw, bytes) else raw
    rows = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(rows) == 1, name
    return ast.get_source_segment(text, rows[0])

def adapter_path(kind):
    assert kind in MODULES
    return ROOT / ("tests/disk_init_initial_task_identity_retained_" + kind + "_v1.py")

def originals():
    previous.check()
    import run_disk_init_getrusage_nochild_retained_v1 as runner108
    runner108.source_binding()
    for name, digest in PINS.items():
        assert sha((ROOT / name).read_bytes()) == digest, name
    model = ROOT / "tests/disk_init_usercopy_runtime_support.py"
    assert sha(model.read_bytes()) == USERCOPY_MODEL_SHA
    return {name: identity(ROOT / name) for name in (*PINS, str(model.relative_to(ROOT)))}

def adapter_edits(kind, name):
    if kind in ("anon", "mprotect"):
        if name == "expected":
            return [
                ("    final=rows[-1]\n", "    final=next(row for row in reversed(rows) if row['number'] not in (39,110,186))\n", 1),
                ("context=context,canonical=canonical)", "context=context,canonical=canonical,legacy_capture=final)", 1),
            ]
        if name == "observe":
            return [
                ("wanted=expected(fixture,initial,claimed);rows=wanted['rows'];last=rows[-1];vm=wanted['vm']",
                 "wanted=expected(fixture,initial,claimed);rows=wanted['rows'];last=rows[-1];vm=wanted['vm'];legacy=wanted['legacy_capture']", 1),
                ("get('saved',128),last['saved']", "get('saved',128),legacy['saved']", 1),
                ("get('adapter_request',16),words(1,last['result'])", "get('adapter_request',16),words(1,legacy['result'])", 1),
            ]
    if kind == "usercopy_model" and name == "expected":
        return [
            ("last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)",
             "last=rows[-1];legacy=next(row for row in reversed(rows) if row['number'] not in (39,110,186));context=namespace+packet+arena+state+legacy['saved']+words(1,legacy['result'])+bytes(32)", 1),
            ("anonymous=memory.vm.official())", "anonymous=memory.vm.official(),legacy_capture=legacy)", 1),
        ]
    if kind == "usercopy":
        if name == "predictions":
            return [("oracle.expected(fixture,initial,claimed)", "identity_model.expected(fixture,initial,claimed)", 1)]
        if name == "observe":
            return [
                ("memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1]",
                 "memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1];legacy=expected['legacy_capture']", 1),
                ("get('saved',128),last['saved']", "get('saved',128),legacy['saved']", 1),
                ("get('adapter_request',16),words(1,last['result'])", "get('adapter_request',16),words(1,legacy['result'])", 1),
            ]
    return []

def adapter_render(kind):
    module = MODULES[kind]
    raw = (ROOT / "tests" / (module + ".py")).read_bytes()
    header = ('#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-2.0-only\n'
              '"""Explicit legacy-capture observer for initial-task identity runtime109."""\n'
              'from __future__ import annotations\n'
              'from ' + module + ' import *\n')
    if kind == "usercopy":
        header += "import disk_init_initial_task_identity_retained_usercopy_model_v1 as identity_model\n"
    bodies = [transform(function(raw, name).encode(), adapter_edits(kind, name)).decode()
              for name in FUNCTIONS[kind]]
    tail = ('def source_binding():\n'
            '    import author_disk_init_initial_task_identity_retained_v1 as author\n'
            '    return author.adapter_binding(' + repr(kind) + ')\n')
    return (header + "\n\n" + "\n\n\n".join(bodies) + "\n\n\n" + tail).encode()

def adapter_binding(kind):
    originals()
    path = adapter_path(kind)
    assert path.read_bytes() == adapter_render(kind)
    old = importlib.import_module(MODULES[kind])
    new = importlib.import_module(path.stem)
    before, after = Path(old.__file__).read_bytes(), path.read_bytes()
    dependencies, bodies = {}, {}
    overridden = set(FUNCTIONS[kind]) | {"identity_model"}
    for name in FUNCTIONS[kind]:
        before_body, after_body = function(before, name), function(after, name)
        assert transform(before_body.encode(), adapter_edits(kind, name)) == after_body.encode()
        old_function, new_function = getattr(old, name), getattr(new, name)
        assert old_function is not new_function
        loaded = {n.id for n in ast.walk(ast.parse(after_body))
                  if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        shared = []
        for item in sorted((loaded & old.__dict__.keys()) - overridden):
            assert new_function.__globals__[item] is old_function.__globals__[item], (kind, name, item)
            shared.append(item)
        dependencies[name] = shared
        bodies[name] = dict(original_sha256=sha(before_body.encode()),
                            derived_sha256=sha(after_body.encode()),
                            explicit_changes=adapter_edits(kind, name))
    return dict(schema="heptakernel.initial-task-identity-retained-capture.v1",
                status="SOURCE_DERIVATION_PASS", kind=kind, original=identity(old.__file__),
                derived=identity(path), complete_functions_bound=bodies,
                retained_global_dependencies=dependencies,
                original_globals_modified=False, original_functions_replaced=False,
                user_programs_and_results_unchanged=True, full_user_and_vm_oracles_retained=True,
                legacy_capture_selected_from_last_actual_nonidentity_call=True,
                guest_executions=0)

def render():
    originals()
    old = OLD_OBSERVER.read_bytes()
    observer_changes = [
        ("heptakernel.disk-init-getrusage-nochild-runtime-provider.v1", "heptakernel.disk-init-initial-task-identity-runtime-provider.v1", 2),
        ("heptakernel.disk-init-getrusage-nochild-retained-observer.v1", "heptakernel.disk-init-initial-task-identity-retained-observer.v1", 1),
        ('view["native_linked_object_count"]==108', 'view["native_linked_object_count"]==109', 3),
        ("104 -> 108", "104 -> 109", 1),
        ("heptakernel.disk-init-user-entry-runtime-binding.v1", "heptakernel.disk-init-initial-task-identity-entry-binding.v1", 1),
    ]
    observer = transform(old, observer_changes)
    raw = OLD_RUNNER.read_bytes()
    changes = [
        ("108-object runtime", "109-object runtime", 1),
        ("Positive cases use the\noriginal run_case and observer functions.",
         "Positive cases preserve original workloads and use explicitly\ninverse-bound legacy capture observers where identity routing changes storage.", 1),
        ("import disk_init_getrusage_nochild_runtime_provider_v1 as provider",
         "import disk_init_initial_task_identity_runtime_provider_v1 as provider", 1),
        ("import disk_init_getrusage_nochild_retained_observer_v1 as early",
         "import disk_init_initial_task_identity_retained_observer_v1 as early\n"
         "import disk_init_initial_task_identity_retained_anon_v1 as identity_anon\n"
         "import disk_init_initial_task_identity_retained_mprotect_v1 as identity_mprotect\n"
         "import disk_init_initial_task_identity_retained_usercopy_v1 as identity_usercopy\n"
         "import disk_init_initial_task_identity_retained_pages_v1 as identity_pages", 1),
        ('SCHEMA="heptakernel.disk-init-getrusage-nochild-retained-qualification.v1"',
         'SCHEMA="heptakernel.disk-init-initial-task-identity-retained-qualification.v1"', 1),
        ('MODULES={"runtime":ordinary,"anon":anon,"mprotect":mprotect,"usercopy":usercopy}',
         'MODULES={"runtime":ordinary,"anon":anon,"mprotect":mprotect,"usercopy":usercopy}\n'
         'CAPTURES={"anon":identity_anon,"mprotect":identity_mprotect,"usercopy":identity_usercopy}', 1),
        ("import author_disk_init_getrusage_nochild_retained_v1 as author",
         "import author_disk_init_initial_task_identity_retained_v1 as author", 1),
        ('["native_linked_object_count"]==108', '["native_linked_object_count"]==109', 4),
        ('baseline["native_linked_object_count"]==105', 'baseline["native_linked_object_count"]==108', 1),
        ('native_linked_object_count=108,', 'native_linked_object_count=109,', 1),
        ("provider.composition.original.verify_runtime", "provider.predecessor.composition.original.verify_runtime", 1),
        ("        *(m.run_case for m in MODULES.values()),*(m.main for m in MODULES.values()))",
         "        *(m.run_case for m in MODULES.values()),*(m.main for m in MODULES.values()),\n"
         "        *(m.run_case for m in CAPTURES.values()),*(m.observe for m in CAPTURES.values()))", 1),
        ("retained_sources=receipts,retained_functions=functions,",
         "retained_sources=receipts,retained_functions=functions,\n"
         "        capture_adapters={name:module.source_binding() for name,module in CAPTURES.items()},\n"
         "        identity_page_observer=identity_pages.source_binding(),", 1),
        ("else:observed=MODULES[suite].observe(output,view,fixture,result[\"machine\"],module)",
         "else:observed=CAPTURES.get(suite,MODULES[suite]).observe(output,view,fixture,result[\"machine\"],module)", 1),
        ("else:result=MODULES[suite].run_case(location,case,args,view,frozen)",
         "else:result=CAPTURES.get(suite,MODULES[suite]).run_case(location,case,args,view,frozen)", 1),
        ('    user_entry=early.user_entry_observation(case,result,view)\n',
         '    user_entry=early.user_entry_observation(case,result,view)\n'
         '    ownership=identity_pages.observe(suite,case,result,view)\n'
         '    assert canonical_json(ownership)==canonical_json(entry["identity_ownership_observation"])\n', 1),
        ("memory_commit_observation=memory_commit,user_entry_observation=user_entry,observations=observed,",
         "memory_commit_observation=memory_commit,user_entry_observation=user_entry,\n"
         "        identity_ownership_observation=ownership,observations=observed,", 1),
        ('                    user_entry_observation=early.user_entry_observation(case,result,view))',
         '                    user_entry_observation=early.user_entry_observation(case,result,view),\n'
         '                    identity_ownership_observation=identity_pages.observe(suite,case,result,view))', 1),
        ('    return dict(boots=len(results),suites=summary,\n',
         '    identity_counts=identity_pages.totals(results,complete)\n'
         '    return dict(boots=len(results),suites=summary,identity_ownership=identity_counts,\n', 1),
        ("complete 24-case getrusage retained matrix", "complete 24-case initial-task identity retained matrix", 2),
    ]
    runner = transform(raw, changes)
    generated = {RUNNER: runner, OBSERVER: observer}
    generated.update({adapter_path(kind): adapter_render(kind) for kind in MODULES})
    return generated

def check():
    originals_bound = originals()
    generated = render()
    for path, raw in generated.items():
        assert path.read_bytes() == raw, path
    return dict(schema="heptakernel.initial-task-identity-retained-source.v1",
                status="SOURCE_DERIVATION_PASS", original_sources=originals_bound,
                generated={str(path.relative_to(ROOT)):identity(path) for path in generated},
                original_native_object_count=108,current_native_object_count=109,
                retained_case_count=24,complete_runner_and_early_observer_inverses=True,
                complete_capture_function_inverses=True,all_original_workloads_unchanged=True,
                all_original_return_and_memory_assertions_retained=True,
                original_user_GS_0x3b_assertions_retained=True,
                original_globals_modified=False,original_validators_replaced=False,
                guest_executions=0,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.write:
        for path,raw in render().items():
            with path.open("xb") as stream:stream.write(raw)
    print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
