function ordinary32BinderSourceRelations(input) {
  const checks = [];
  function need(value, label) {
    checks.push({label, passed: Boolean(value)});
    if (!value) throw new Error("source relation failed: " + label);
  }
  const source = input.source;
  const plan = JSON.parse(input.plan_text);
  const id = input.identity(source);
  const planId = input.identity(input.plan_text);
  need(planId.bytes === 44032 && planId.git_blob === "33c31f571b0441bc07d076f86946f44c9e68e240" &&
       planId.sha256 === "f2c382700ce62c9b4a754cc8bfb90231e145cadf978796f0b8570eae1f66b58c",
       "complete frozen dependency-plan identity");
  need(source.includes('"path": "validation/ordinary32-model-source-closure-8180/dependency-plan.json"') &&
       source.includes('"bytes": 44032') && source.includes('"git_blob": "' + planId.git_blob + '"') &&
       source.includes('"sha256": "' + planId.sha256 + '"'), "source pins all complete plan identities");
  const imports = source.split("\n").filter(x => /^import |^from [^ ]+ import /.test(x));
  const expectedImports = ["from __future__ import annotations", "import __future__", "import ast", "import builtins",
    "import collections", "import copy", "import dataclasses", "import hashlib", "import itertools", "import json",
    "import operator", "import os", "from pathlib import Path", "import random", "import stat", "import struct",
    "import symtable", "import sys", "import types"];
  need(JSON.stringify(imports) === JSON.stringify(expectedImports), "exact standard-library-only import surface");
  function tupleValues(name) {
    const match = source.match(new RegExp("^" + name + " = \\(([\\s\\S]*?)\\)\\n", "m"));
    need(Boolean(match), "explicit tuple declaration " + name);
    return [...match[1].matchAll(/"([^"]+)"/g)].map(x=>x[1]);
  }
  const order = tupleValues("ORDER"), builtins = tupleValues("BUILTIN_NAMES");
  need(JSON.stringify(order) === JSON.stringify(plan.binding_order), "source keeps exact22 topological roles");
  need(!builtins.some(x => ["__import__", "open", "eval", "exec", "compile", "globals", "locals", "vars", "getattr", "setattr"].includes(x)),
       "model builtin surface excludes import, I/O and code evaluation");
  need(builtins.includes("__build_class__") && builtins.includes("super") && builtins.includes("object"),
       "ordinary Python class machinery remains explicit");
  let sourceBytes=0, functions=0, classes=0, assignments=0, edges=0, attrs=0;
  const seen = new Set();
  for (const mod of plan.modules) {
    const original = input.original_sources[mod.role];
    need(typeof original === "string", "complete original source present: " + mod.role);
    const actual = input.identity(original);
    need(["bytes", "sha256", "git_blob"].every(k => actual[k] === mod.source[k]), "whole original source identity: " + mod.role);
    sourceBytes += actual.bytes;
    functions += mod.select.functions.length;
    classes += mod.select.classes.length;
    assignments += mod.select.assignment_target_groups.length;
    for (const [local, target] of Object.entries(mod.bindings)) {
      const dep = typeof target === "string" ? target.split(".")[0] : target.module;
      const names = typeof target === "string" ? [target.split(".")[1]] : target.only;
      need(seen.has(dep) && names.length > 0 && new Set(names).size === names.length,
           "ordered complete dependency: " + mod.role + "." + local);
      edges++;
      attrs += names.length;
    }
    seen.add(mod.role);
  }
  need(seen.size===22 && sourceBytes===349033 && functions===63 && classes===9 && assignments===43 && edges===42 && attrs===76,
       "complete fixed source/declaration/dependency totals");
  const exports = {};
  const exportBlock = source.match(/^MODEL_EXPORTS = \{([\s\S]*?)^\}/m);
  need(Boolean(exportBlock), "source explicit eight-role interface");
  for (const line of exportBlock[1].split("\n").filter(x=>x.trim())) {
    const hit = line.match(/^    "([^"]+)": \((.*)\),$/);
    need(Boolean(hit), "literal model export row");
    exports[hit[1]] = [...hit[2].matchAll(/"([^"]+)"/g)].map(x=>x[1]);
  }
  need(JSON.stringify(Object.entries(exports)) === JSON.stringify(plan.top_level_exports.map(x=>[x.role,x.symbols])),
       "exact unchanged emitter role exports");
  need(source.includes('return dict(self._models)') && source.includes('self._state == "ACTIVE", "models are available only inside the active binding context"'),
       "fresh exact dict only in active context");
  need(source.includes('return json_copy(self._receipt)'), "receipt access cannot mutate internal record");
  need(source.includes('ast.parse(text, filename=filename, mode="exec", type_comments=True)'),
       "entire original source is parsed before extraction");
  need(source.includes('for node in tree.body:') && source.includes('key = statement_key(node)') &&
       source.includes('seen == wanted') && source.includes('selected.append(node)'),
       "exact direct top-level nodes retained in original order");
  need(source.includes('unit = ast.Module(body=selected, type_ignores=[])') && !source.includes('NodeTransformer'),
       "compiled unit keeps original nodes without AST rewriting");
  need(source.includes('flags = __future__.annotations.compiler_flag if specification["future_annotations"] else 0') &&
       source.includes('compile(unit, filename, "exec", flags=flags, dont_inherit=True, optimize=0)'),
       "original future semantics and explicit no-inheritance/no-optimization compile");
  need((source.match(/\bcompile\(/g)||[]).length === 1, "one explicit selected-AST compiler call site");
  need((source.match(/\bexec\(/g)||[]).length === 1 &&
       source.includes('exec(selected["code"], namespace, namespace)'), "one explicit declaration/data execution site");
  need(source.includes('ast.Import, ast.ImportFrom') && source.includes('ast.Global, ast.Nonlocal'),
       "selected AST excludes imports and global/nonlocal mutation");
  need(source.includes('symtable.symtable(text, filename, "exec")') &&
       source.includes('symbol.is_global() and symbol.is_referenced()') && source.includes('name in allowed'),
       "independent compiler symbol scopes checked against explicit closure");
  need(source.includes('all_selected_AST_and_global_closures_checked_before_definition_execution') &&
       source.indexOf('prepared[role] = select_unit(') < source.indexOf('module = types.ModuleType(name)'),
       "all22 AST/global checks precede private module creation and declaration execution");
  need(source.includes('module = types.ModuleType(name)') && source.includes('sys.modules[name] = module') &&
       source.includes('self._prefix + "_" + role'), "private per-source registered module identity");
  need(source.includes('function.__code__.co_freevars') && source.includes('cells["__class__"].cell_contents is value'),
       "zero-argument super class-cell ownership checked");
  need(source.includes('dataclasses.is_dataclass(value)') && source.includes('value.__dataclass_params__.frozen is True') &&
       source.includes('("group", "label", "before", "known_status", "known_inode")'), "original frozen Case field structure checked");
  need(source.includes('self._modules["host"].Model is self._modules["seek_model"].Model') &&
       source.includes('self._modules["model_api"].Model.__bases__ == (self._modules["otrunc_model"].Model,)'),
       "distinct host and dispatcher Model lineage retained");
  need(source.includes('bits = operator.index(value) & ((1 << 64) - 1)') &&
       source.includes('self.value = bits if bits < 1 << 63 else bits - (1 << 64)') &&
       source.includes('Facade({"c_int64": Signed64Value})'), "signed scalar adapter is explicit bit arithmetic");
  need(!imports.some(x=>/ctypes|subprocess|mmap/.test(x)), "binder imports no foreign-call or process module");
  need(source.includes('type(value) is str and value == oracle_path') &&
       source.includes('return OracleSnapshotPath(oracle_path, oracle_raw)'), "oracle adapter accepts only its complete fixed path");
  need(source.includes('def read_bytes(self):\n        return self._raw') &&
       source.includes('source_rows["component"]["path"], sources["component"]'), "oracle returns full already-verified source snapshot");
  const component = plan.modules.find(x=>x.role==="component");
  need(component.source.bytes === 41429 && component.source.git_blob === "09558b664d4076c8f7267a81b71b581d37d0e3a3" &&
       plan.fixed_oracle.source.sha256 === "93bcc78bf639634df974cfcab967278a5d09c95c98371f9e5cf7c42290d9a545",
       "full original component oracle identity remains fixed");
  need(source.includes('os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK') &&
       source.includes('os.read(fd, 1) == b""') && source.includes('before.st_nlink == 1') &&
       source.includes('stat.S_IMODE(before.st_mode) == 0o644'), "bounded no-follow whole source custody checks");
  need(source.includes('raw == snapshot["raw"] and row == snapshot["row"]') &&
       source.includes('len(rows) == 24'), "plan/binder/22 source bytes and stat identities all reread");
  need(source.includes('self._verify_inputs("post_binding")') && source.includes('self._verify_inputs("pre_cleanup")'),
       "complete readbacks after binding and before cleanup");
  need(source.includes('if sys.modules.get(name) is module:\n                del sys.modules[name]') &&
       source.includes('foreign entries were not removed'), "cleanup deletes only exact owned private modules");
  need(source.includes('if "first_failure" not in self._receipt:') && source.includes('return False\n\n\ndef bind_models'),
       "first failure and owner exception retained");
  need(source.includes('"native_subject_calls_by_binder": 0') && source.includes('"guest_boots_by_binder": 0') &&
       source.includes('"caller_callbacks_and_model_runs_not_evidenced_by_binding": True'),
       "zero native counters scoped to binder, with owner observations separate");
  const numerical = [];
  const vectors = [
    ["0","0"],["1","1"],["-1","-1"],
    ["9223372036854775807","9223372036854775807"],
    ["9223372036854775808","-9223372036854775808"],
    ["18446744073709551615","-1"],["18446744073709551616","0"],
    ["18446744073709551617","1"],["-9223372036854775808","-9223372036854775808"],
    ["-9223372036854775809","9223372036854775807"],["-18446744073709551616","0"],
    ["-18446744073709551617","-1"],
    ["340282366920938463463374607431768211455","-1"],
  ];
  for (const [value, expected] of vectors) {
    const observed = BigInt.asIntN(64,BigInt(value)).toString();
    need(observed === expected, "independent signed64 data vector " + value);
    numerical.push({input:value,expected,observed});
  }
  return {
    schema:"heptakernel.ordinary32-model-binder-source-relations.v1",
    status:"SOURCE_RELATIONS_AND_NUMERIC_DATA_PASS",
    source:id, plan:planId, checks, check_count:checks.length,
    source_relation_count:checks.length-vectors.length, signed64_data_vectors:numerical,
    complete_original_sources:22, complete_original_source_bytes:349033,
    methods:["Complete UTF-8 byte identities and literal source relationships.",
             "Standard JavaScript BigInt.asIntN(64) against fixed decimal expectations; no Python scalar adapter invocation."],
    actual_actions:{python_AST_parses:0,python_bindings:0,selected_class_instances:0,
      model_function_calls:0,native_subject_calls:0,guest_boots:0},
    limitations:["Source-text relationships are not a Python syntax or AST execution result.",
      "No model interface was constructed or invoked by these data checks.",
      "Process/callback/resource qualification belongs to the separate finite controller."]
  };
}
