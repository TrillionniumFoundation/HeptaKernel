(function assembleBitmapBinarySource(spec, texts, bindings, integrity) {
  "use strict";
  const I = integrity;
  function require(ok, message) { if (!ok) throw new Error(message); }
  function identityEqual(a, b) {
    return ["bytes", "sha256", "git_blob", "mode"].every(key => a[key] === b[key]);
  }
  require(spec.schema === "heptakernel.bitmap-binary-source-r1.assembly-spec.v1",
          "exact reviewed assembly spec");
  require(Object.keys(bindings).sort().join(",") === "base,prep_key,source_key,workspace",
          "four explicit private bindings");
  for (const [name, wanted] of Object.entries(spec.binding_sha256)) {
    require(typeof bindings[name] === "string" &&
            I.sha256(I.utf8(bindings[name])) === wanted, "exact private binding: " + name);
  }
  require(bindings.base === bindings.workspace + "/linux-bitmap-binary-v1-source-r1",
          "one frozen new base under the reviewed workspace");
  require(Object.keys(texts).sort().join(",") === Object.keys(spec.objects).sort().join(","),
          "all five complete immutable text inputs");
  for (const [name, pin] of Object.entries(spec.objects)) {
    require(typeof texts[name] === "string" && identityEqual(I.identity(texts[name], pin.mode), pin),
            "complete original immutable text: " + name);
  }
  const selection = JSON.parse(texts["selection-template.json"]);
  require(selection.schema === "heptakernel.linux-bitmap-binary-v1-source-selection-template.v1" &&
          JSON.stringify(selection.runtime_binding) ===
          JSON.stringify({base:"PRIVATE_EXACT_BASE",future_source_key:"PRIVATE_EXACT_SOURCE_KEY",
                          root:"PRIVATE_EXACT_SOURCE_ROOT"}), "exact public selection template");
  delete selection.runtime_binding;
  selection.schema = "heptakernel.linux-bitmap-binary-v1-source-selection.v1";
  selection.base = bindings.base;
  selection.root = bindings.base + "/HeptaKernel";
  selection.future_source_key = bindings.source_key;
  const selectionRaw = I.canonical(selection);
  require(identityEqual(I.identity(selectionRaw), spec.selection_identity),
          "private selection exact original computed identity");
  const bundle = JSON.parse(texts["source-bundle.json"]);
  require(bundle.schema === "heptakernel.linux-bitmap-binary-v1-complete-source-bundle.v1" &&
          Array.isArray(bundle.files) && bundle.files.length === 40, "exact external40 bundle");
  const selected = new Map(selection.files.map(row => [row.path, row]));
  require(selected.size === 40, "forty distinct complete source paths");
  for (const row of bundle.files) {
    const pin = selected.get(row.path);
    require(pin && typeof row.text === "string" && row.actual_git === row.git_blob &&
            identityEqual(I.identity(row.text, row.mode), row) && identityEqual(row, pin),
            "complete original source byte text: " + row.path);
    selected.delete(row.path);
  }
  require(selected.size === 0, "all and only frozen40 source texts");
  const files = Object.fromEntries(selection.files.map(row => [row.path,
    Object.fromEntries(["bytes", "sha256", "git_blob", "mode"].map(key => [key, row[key]]))]));
  const inputsRaw = I.canonical({schema:"heptakernel.linux-bitmap-binary-v1-source-inputs.v1",
                                root:selection.root, files});
  require(identityEqual(I.identity(inputsRaw), spec.input_manifest_identity),
          "predicted original input manifest exact identity, not actual PREP evidence");
  const inlineNames = ["prepare.py", "selection.json", "source-audit.py"];
  const inline = {...texts, "selection.json": selectionRaw};
  const payload = {schema:"heptakernel.linux-bitmap-binary-v1-preparation-bootstrap-input.v1",
    base:bindings.base,
    files:inlineNames.map(name => ({name, ...I.identity(inline[name]), content:inline[name]})),
    external_bundle:{name:spec.external_bundle.basename, identity:spec.external_bundle.physical_identity}};
  const stdinRaw = I.canonical(payload);
  require(I.utf8(stdinRaw).length <= spec.phases.PREP.stdin_limit_bytes &&
          !payload.files.some(row => row.name === "source-bundle.json"),
          "original1MiB stdin boundary; no copied bundle inside stdin");
  const common = {host:"desktop", executable:"/usr/bin/python3",
                  env:{LC_ALL:"C.UTF-8",TZ:"UTC"},memory_max_bytes:1073741824,nice:10};
  const prep = {...common,cwd:bindings.workspace,
    args:["-I","-S","-B","-c",texts["bootstrap.py"],bindings.base],
    timeout_seconds:300,idempotency_key:bindings.prep_key,stdin:stdinRaw};
  const source = {...common,cwd:bindings.base,
    args:["-I","-S","-B",bindings.base+"/review-r1/source-audit.py",
          "--selection",bindings.base+"/review-r1/selection.json",
          "--inputs",bindings.base+"/preparation-r1/inputs.json",
          "--inputs-sha256",I.identity(inputsRaw).sha256,
          "--output",bindings.base+"/source-controls-r1"],
    timeout_seconds:1200,idempotency_key:bindings.source_key};
  require(!("stdin" in source) && !("cpu_quota_percent" in source) && !("cpu_quota_percent" in prep),
          "original omitted stdin/CPU fields remain omitted");
  const prepRaw = I.canonical(prep), sourceRaw = I.canonical(source);
  return {selection_raw:selectionRaw,predicted_inputs_raw:inputsRaw,stdin_raw:stdinRaw,
          prep_request_raw:prepRaw,source_request_raw:sourceRaw,
          external_bundle_raw:texts["source-bundle.json"],
          external_bundle_path:bindings.workspace+"/"+spec.external_bundle.basename,
          computed:{selection:I.identity(selectionRaw),inputs:I.identity(inputsRaw),
                    stdin:I.identity(stdinRaw),PREP:I.identity(prepRaw),SOURCE:I.identity(sourceRaw)},
          executed:false};
})
