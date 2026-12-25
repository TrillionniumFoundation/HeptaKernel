(function assembleBitmapBitremapSource(spec, texts, bindings, integrity) {
  "use strict";
  const I = integrity;
  function require(ok, message) { if (!ok) throw new Error(message); }
  function identityEqual(a, b) {
    return ["bytes", "sha256", "git_blob", "mode"].every(key => a[key] === b[key]);
  }
  require(spec.schema === "heptakernel.bitmap-bitremap-source-r1.assembly-spec.v1",
          "exact reviewed assembly spec");
  require(Object.keys(bindings).sort().join(",") === "base,prep_key,source_key,workspace",
          "four explicit private bindings");
  for (const [name, wanted] of Object.entries(spec.binding_sha256)) {
    require(typeof bindings[name] === "string" &&
            I.sha256(I.utf8(bindings[name])) === wanted, "exact private binding: " + name);
  }
  require(bindings.base === bindings.workspace + "/linux-bitmap-bitremap-v1-source-r1",
          "one frozen new base under the reviewed workspace");
  require(Object.keys(texts).sort().join(",") === Object.keys(spec.objects).sort().join(","),
          "all five complete immutable text inputs");
  for (const [name, pin] of Object.entries(spec.objects)) {
    require(typeof texts[name] === "string" && identityEqual(I.identity(texts[name], pin.mode), pin),
            "complete original immutable text: " + name);
  }
  const selection = JSON.parse(texts["selection-template.json"]);
  require(selection.schema === "heptakernel.bitmap-bitremap-source-selection-template.v1" &&
          JSON.stringify(selection.runtime_binding) ===
          JSON.stringify({base:"PRIVATE_EXACT_BASE",future_source_key:"PRIVATE_EXACT_SOURCE_KEY",
                          root:"PRIVATE_EXACT_SOURCE_ROOT"}), "exact public selection template");
  delete selection.runtime_binding;
  selection.schema = "heptakernel.bitmap-bitremap-source-selection.v1";
  selection.base = bindings.base;
  selection.root = bindings.base + "/HeptaKernel";
  selection.future_source_key = bindings.source_key;
  const selectionRaw = I.canonical(selection);
  require(identityEqual(I.identity(selectionRaw), spec.selection_identity),
          "private selection exact original computed identity");
  const bundle = JSON.parse(texts["source-bundle.json"]);
  require(bundle.schema === "heptakernel.linux-bitmap-bitremap-v1.full-source-bundle.v1" &&
          bundle.state === "UNEXECUTED_SOURCE_CANDIDATE" &&
          bundle.review_base === "cbed49a2176eca88a87257f3f378644accf32334" &&
          Object.keys(bundle).sort().join(",") === "files,review_base,schema,state" &&
          Array.isArray(bundle.files) && bundle.files.length === 65,
          "exact65 complete original seven-field array bundle");
  const selected = new Map(selection.files.map(row => [row.path, row]));
  require(selected.size === 65, "65 distinct complete source paths");
  let previous = "", sourceBytes = 0;
  for (const row of bundle.files) {
    const path = row.path, pin = selected.get(path);
    require(pin && Object.keys(row).sort().join(",") === "bytes,git_blob,mode,path,role,sha256,text" &&
            typeof path === "string" && path > previous && pin.origin === "immutable_git_bundle" &&
            typeof row.role === "string" && typeof row.text === "string" &&
            identityEqual(I.identity(row.text, row.mode), row) && identityEqual(row, pin),
            "complete original sorted source byte content: " + path);
    sourceBytes += row.bytes;
    previous = path;
    selected.delete(path);
  }
  require(selected.size === 0 && sourceBytes === 1788118, "all and only frozen65 complete source texts");
  const originalBundleBytes = I.utf8(texts["source-bundle.json"]);
  require(spec.external_bundle.parts.length === 3 &&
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
  const inputsRaw = I.canonical({schema:"heptakernel.linux-bitmap-bitremap-v1-source-inputs.v1",
                                root:selection.root, files});
  require(identityEqual(I.identity(inputsRaw), spec.input_manifest_identity),
          "predicted original input manifest exact identity, not actual PREP evidence");
  const inlineNames = ["prepare.py", "selection.json", "source-audit.py"];
  const inline = {...texts, "selection.json": selectionRaw};
  const payload = {schema:"heptakernel.linux-bitmap-bitremap-v1-preparation-bootstrap-input.v1",
    base:bindings.base,
    files:inlineNames.map(name => ({name, ...I.identity(inline[name]), content:inline[name]})),
    external_bundle:{parts:externalParts.map(part => ({name:part.name,identity:part.identity})),
                     logical_identity:spec.external_bundle.logical_identity}};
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
          external_parts:externalParts,
          computed:{selection:I.identity(selectionRaw),inputs:I.identity(inputsRaw),
                    stdin:I.identity(stdinRaw),PREP:I.identity(prepRaw),SOURCE:I.identity(sourceRaw)},
          executed:false};
})
