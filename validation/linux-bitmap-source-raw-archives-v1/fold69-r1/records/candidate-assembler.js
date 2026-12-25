function assembleFoldSourceRawGzip(spec, driver_text, private_pin_text, private_base, private_workspace, I) {
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  const same = (text, expected) => {
    const actual = I.identity(text);
    return ["bytes", "sha256", "git_blob"].every(k => actual[k] === expected[k]);
  };
  need(same(driver_text, spec.driver_identity), "complete driver identity");
  need(same(private_pin_text, spec.private_pin_text_identity), "complete private pin text identity");
  need(typeof private_base === "string" && I.sha256(I.utf8(private_base)) === spec.private_base_sha256, "exact private base");
  need(typeof private_workspace === "string" && I.identity(private_workspace).sha256 === spec.private_workspace_sha256, "exact private workspace");
  const pins = JSON.parse(private_pin_text);
  need(Array.isArray(pins) && pins.length === 6, "six fixed inputs");
  pins.forEach((pin, index) => {
    const expected = spec.frozen_inputs[index];
    need(Object.keys(pin).sort().join(",") === "bytes,mode,name,rows,sha256,version", "exact pin schema");
    need(["name", "bytes", "sha256", "mode", "rows"].every(k => pin[k] === expected[k]), "frozen input identity");
    need(typeof pin.version === "string" && I.sha256(I.utf8(pin.version)) === expected.version_sha256, "fixed original version");
  });
  need(I.utf8(private_pin_text).length <= 65536, "bounded metadata stdin");
  const request = {
    args: ["-I", "-S", "-B", "-c", driver_text, private_base],
    cpu_quota_percent: 100,
    cwd: private_workspace,
    env: {LC_ALL: "C.UTF-8", TZ: "UTC"},
    executable: "/usr/bin/python3",
    host: "desktop",
    idempotency_key: spec.idempotency_key,
    memory_max_bytes: 1073741824,
    nice: 10,
    stdin: private_pin_text,
    timeout_seconds: 900
  };
  need(Object.entries(spec.resources).every(([k, v]) => request[k] === v), "unchanged resource bounds");
  const request_text = I.canonical(request);
  need(same(request_text, spec.computed_exact_request_identity), "complete frozen request identity");
  return {request, request_text, computed_request_identity: I.identity(request_text), process_starts: 0};
}
