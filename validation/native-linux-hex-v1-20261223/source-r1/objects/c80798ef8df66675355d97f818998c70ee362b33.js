(function assembleLinuxHexSource(spec, texts, bindings, integrity) {
  "use strict";
  const I = integrity;
  function require(ok, message) { if (!ok) throw new Error(message); }
  function identityEqual(a, b) {
    return ["bytes", "sha256", "git_blob", "mode"].every(key => a[key] === b[key]);
  }
  require(spec.schema === "heptakernel.hex-source-r1.assembly-spec.v1",
          "exact reviewed assembly spec");
  require(Object.keys(bindings).sort().join(",") === "base,prep_key,source_key,workspace",
          "four explicit private bindings");
  require(I.canonical(spec.binding_order) === I.canonical(["workspace","base","prep_key","source_key"]),
          "frozen private-binding iteration order");
  for (const name of spec.binding_order) {
    require(typeof bindings[name] === "string" &&
            I.sha256(I.utf8(bindings[name])) === spec.binding_sha256[name], "exact private binding: " + name);
  }
  require(bindings.base === bindings.workspace + "/linux-hex-v1-source-r1",
          "one frozen new base under the reviewed workspace");
  require(Object.keys(texts).sort().join(",") === Object.keys(spec.objects).sort().join(","),
          "all six complete immutable text inputs, including the actual independent manifest");
  require(I.canonical(spec.input_order) === I.canonical(["bootstrap.py","prepare.py","selection-template.json",
          "source-audit.py","source-bundle.json","source-manifest.json"]) &&
          spec.input_order.length === Object.keys(spec.objects).length &&
          spec.input_order.every(name=>Object.hasOwn(spec.objects,name)), "frozen exact complete input order");
  for (const name of spec.input_order) {
    const pin = spec.objects[name];
    require(typeof texts[name] === "string" && identityEqual(I.identity(texts[name], pin.mode), pin),
            "complete original immutable text: " + name);
  }
  const selection = JSON.parse(texts["selection-template.json"]);
  require(selection.schema === "heptakernel.linux-hex-source-selection-template.v1" &&
          JSON.stringify(selection.runtime_binding) ===
          JSON.stringify({base:"PRIVATE_EXACT_BASE",future_source_key:"PRIVATE_EXACT_SOURCE_KEY",
                          root:"PRIVATE_EXACT_SOURCE_ROOT"}), "exact public selection template");
  delete selection.runtime_binding;
  selection.schema = "heptakernel.linux-hex-source-selection.v1";
  selection.base = bindings.base;
  selection.root = bindings.base + "/HeptaKernel";
  selection.future_source_key = bindings.source_key;
  const selectionRaw = I.canonical(selection);
  require(identityEqual(I.identity(selectionRaw), spec.selection_identity),
          "private selection exact original computed identity");
  const bundle = JSON.parse(texts["source-bundle.json"]);
  const manifest = JSON.parse(texts["source-manifest.json"]);
  require(Object.keys(bundle).sort().join(",") === "files,manifest_identity,schema,state" &&
          bundle.schema === "heptakernel.linux-hex-v1-source-bundle.v1" &&
          bundle.state === "UNEXECUTED_SOURCE_CANDIDATE" &&
          identityEqual(bundle.manifest_identity,spec.source_manifest_identity) &&
          Array.isArray(bundle.files) && bundle.files.length === 59, "complete actual Hex59 bundle schema");
  require(Object.keys(manifest).sort().join(",") ===
          "component,files,linux_original_count,new_component_paths,planned_source_controls,python_source_modules,qualification,qualified_donor,retained_shared_paths,review_base,schema,source_bytes,source_count,state" &&
          manifest.schema === "heptakernel.linux-hex-v1-source-manifest.v1" &&
          manifest.state === bundle.state && manifest.source_count === 59 && manifest.source_bytes === 742311 &&
          manifest.linux_original_count === 23 && manifest.new_component_paths === 58 &&
          manifest.retained_shared_paths.length === 1 &&
          manifest.retained_shared_paths[0] === "compatibility/hia-link-disjoint-toolchain-lock.json" &&
          Array.isArray(manifest.files) && manifest.files.length === 59 &&
          identityEqual(I.identity(texts["source-manifest.json"]), spec.source_manifest_identity) &&
          identityEqual(selection.core_manifest, spec.source_manifest_identity),
          "actual59 manifest with23 complete Linux originals and one unchanged shared lock");
  require(manifest.files.every(row => Object.keys(row).sort().join(",") === "bytes,git_blob,mode,path,role,sha256"),
          "exact six-field original manifest rows");
  const selected = new Map(selection.files.map(row => [row.path, row]));
  require(selected.size === 59 && selection.files.length === 59, "fifty-nine complete source paths");
  let sourceBytes = 0;
  for (let ordinal=0;ordinal<bundle.files.length;ordinal++) {
    const row=bundle.files[ordinal], manifestRow=manifest.files[ordinal];
    const path = row.path, pin = selected.get(path);
    require(Object.keys(row).sort().join(",") === "bytes,git_blob,mode,path,role,sha256,text" &&
            pin && typeof row.text === "string" && row.mode === 420 &&
            identityEqual(I.identity(row.text, row.mode), row) && identityEqual(row, pin) &&
            manifestRow.path === path && manifestRow.role === row.role && identityEqual(row,manifestRow),
            "complete original source bytes, role, order and manifest identity: " + path);
    sourceBytes += row.bytes;
    selected.delete(path);
  }
  require(selected.size === 0 && sourceBytes === 742311 &&
          spec.source_files === 59 && spec.source_file_bytes === sourceBytes,
          "all and only frozen59 complete source texts");
  require(I.canonical(selection.caller_profile) === I.canonical(spec.caller_profile) &&
          I.canonical(selection.source_execution_bounds) === I.canonical(spec.source_execution_bounds) &&
          spec.caller_profile.name === "bounded-hex-caller-v1" &&
          spec.caller_profile.domain.count_max === 2048 && spec.caller_profile.domain.arena_max_bytes === 8192 &&
          spec.caller_profile.domain.each_logical_prefix_max_bytes === 4096 &&
          I.canonical(spec.source_execution_bounds) === I.canonical({instructions:65536,blocks:8192,
             instructions_per_block:16,typed_parameters:16,physical_parameters:16,active_frames:1}),
          "new caller bounds are explicit and all original execution/compiler limits remain fixed");
  const originalBundleBytes = I.utf8(texts["source-bundle.json"]);
  require(spec.external_bundle.parts.length === 1 &&
          identityEqual(I.identity(texts["source-bundle.json"]), spec.external_bundle.logical_identity),
          "complete original external source bundle identity");
  let nextOffset = 0;
  const externalParts = spec.external_bundle.parts.map(part => {
    require(part.offset === nextOffset && part.identity.mode === 384 &&
            part.identity.bytes > 0 && part.identity.bytes <= 900000 &&
            typeof part.name === "string" && !part.name.includes("/") &&
            part.name !== "." && part.name !== "..", "ordered bounded private original part");
    const bytes = originalBundleBytes.slice(part.offset, part.offset + part.identity.bytes);
    const text = I.utf8Decode(bytes);
    const actual = {bytes:bytes.length,sha256:I.sha256(bytes),git_blob:I.gitBlob(bytes),mode:384};
    require(identityEqual(actual, part.identity) && I.utf8(text).length === bytes.length,
            "full original part identity and lossless UTF8 boundary");
    nextOffset += bytes.length;
    return {name:part.name,path:bindings.workspace+"/"+part.name,identity:actual,text};
  });
  require(nextOffset === originalBundleBytes.length &&
          externalParts.map(part => part.text).join("") === texts["source-bundle.json"],
          "ordered original slices reconstruct complete input without normalization");
  const files = Object.fromEntries(selection.files.map(row => [row.path,
    Object.fromEntries(["bytes", "sha256", "git_blob", "mode"].map(key => [key, row[key]]))]));
  const inputsRaw = I.canonical({schema:"heptakernel.linux-hex-v1-source-inputs.v1",
                                root:selection.root, files});
  require(identityEqual(I.identity(inputsRaw), spec.input_manifest_identity),
          "predicted original input manifest exact identity, not actual PREP evidence");
  const inlineNames = ["prepare.py", "selection.json", "source-audit.py"];
  const inline = {...texts, "selection.json": selectionRaw};
  const payload = {schema:"heptakernel.linux-hex-v1-preparation-bootstrap-input.v1",
    base:bindings.base,
    files:inlineNames.map(name => ({name, ...I.identity(inline[name]), content:inline[name]})),
    external_bundle:{parts:externalParts.map(part => ({name:part.name,identity:part.identity})),
                     logical_identity:spec.external_bundle.logical_identity}};
  const stdinRaw = I.canonical(payload);
  require(I.utf8(stdinRaw).length <= spec.phases.PREP.stdin_limit_bytes &&
          !payload.files.some(row => row.name === "source-bundle.json"),
          "original1MiB stdin boundary; no copied bundle inside stdin");
  require(I.canonical(spec.phases) === I.canonical({"PREP":{"cpu_quota":"OMITTED","executable":"/usr/bin/python3","flags":["-I","-S","-B"],"host":"desktop","memory_max_bytes":1073741824,"nice":10,"stdin_limit_bytes":1048576,"timeout_seconds":300},"SOURCE":{"cpu_quota":"OMITTED","executable":"/usr/bin/python3","flags":["-I","-S","-B"],"host":"desktop","memory_max_bytes":1073741824,"nice":10,"stdin":"OMITTED","timeout_seconds":1200}}),
          "complete qualified parent resource and omitted-field topology");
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
          external_parts:externalParts,
          computed:{selection:I.identity(selectionRaw),inputs:I.identity(inputsRaw),
                    stdin:I.identity(stdinRaw),PREP:I.identity(prepRaw),SOURCE:I.identity(sourceRaw)},
          executed:false};
})
