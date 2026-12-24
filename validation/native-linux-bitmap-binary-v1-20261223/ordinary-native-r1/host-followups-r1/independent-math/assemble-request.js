function assemble(spec, driver_text, private_pin_text, private_base, I) {
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  const same = (text, expected) => {
    const actual = I.identity(text);
    return ["bytes", "sha256", "git_blob"].every(k => actual[k] === expected[k]);
  };
  need(same(driver_text, spec.driver_identity), "complete driver identity");
  need(same(private_pin_text, spec.private_pin_text_identity), "complete private pin text identity");
  need(typeof private_base === "string" && I.sha256(I.utf8(private_base)) === spec.private_base_sha256, "exact private base");
  const config = JSON.parse(private_pin_text);
  need(config && typeof config === "object" && !Array.isArray(config) &&
       Object.keys(config).sort().join(",") === "host_report,streams", "exact verifier configuration");
  need(Array.isArray(config.streams) && config.streams.length === 2, "two exact original streams");
  const pins = [config.host_report, ...config.streams];
  pins.forEach((pin, index) => {
    const expected = spec.frozen_inputs[index];
    need(pin && typeof pin === "object" && !Array.isArray(pin), "exact input object");
    const fields = index === 0 ? ["name", "bytes", "sha256", "mode"] : ["name", "bytes", "sha256", "mode", "rows"];
    const keys = index === 0 ? "bytes,mode,name,sha256,version" : "bytes,mode,name,rows,sha256,version";
    need(Object.keys(pin).sort().join(",") === keys, "exact original input schema");
    need(fields.every(k => pin[k] === expected[k]), "frozen original input identity");
    need(typeof pin.version === "string" && I.sha256(I.utf8(pin.version)) === expected.version_sha256,
         "fixed original input version");
  });
  need(I.utf8(private_pin_text).length <= 65536, "bounded metadata stdin");
  const request = {
    args: ["-I", "-S", "-B", "-c", driver_text, private_base],
    cpu_quota_percent: 100,
    cwd: private_base,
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
