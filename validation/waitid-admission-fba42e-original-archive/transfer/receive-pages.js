return async function receive_waitid_archive_batch(first, count) {
  const repo = "TrillionniumFoundation/HeptaKernel";
  const key = "waitid_archive:";
  const manifest = load(key + "transfer_manifest");
  if (!manifest || !Number.isInteger(first) || !Number.isInteger(count) ||
      count < 1 || count > 3 || first < 0 || first + count > manifest.page_count)
    throw Error("bounded manifest batch required");
  const state = load(key + "page_state") || {
    schema: "heptakernel.completed-waitid-archive-page-recovery.v1",
    status: "PARTIAL", next_page: 0, raw_bytes: 0, batches: [], failures: []
  };
  if (state.next_page !== first) throw Error("next-page mismatch");
  const expected = manifest.pages.slice(first, first + count);
  let pending = load(key + "pending_batch");
  if (pending && (pending.first !== first || pending.count !== count))
    throw Error("different pending batch");
  if (!pending) {
    const request = {host: "desktop", paths: expected.map(x => x.file.path),
      max_file_bytes: 65536, max_response_bytes: 262144};
    store(key + "pending_read_request", {first, count, request});
    try {
      const response = await tools.mcp__codex_apps__h_read_multiple_files(request);
      const raw = response.content.filter(x => x.type === "text").map(x => x.text).join("\n");
      pending = {first, count, request, raw, isError: !!response.isError};
    } catch (error) {
      pending = {first, count, request, raw: String(error),
        isError: true, transport_exception: true};
    }
    store(key + "pending_batch", pending);
    store(key + "pending_read_request", null);
  }
  if (!pending.raw_blob) {
    const result = await tools.mcp__codex_apps__github_create_blob({
      repository_full_name: repo, encoding: "utf-8", content: pending.raw});
    if (result.isError || !result.structuredContent?.sha)
      throw Error("original response remains pending Git preservation");
    pending.raw_blob = result.structuredContent.sha;
    store(key + "pending_batch", pending);
  }
  if (!pending.git_readback_verified) {
    const readback = await tools.mcp__codex_apps__github_fetch_blob({
      repository_full_name: repo, blob_sha: pending.raw_blob});
    if (readback.isError || readback.structuredContent?.content !== pending.raw)
      throw Error("original response Git readback incomplete");
    pending.git_readback_verified = true;
    store(key + "pending_batch", pending);
  }
  if (pending.isError) {
    state.failures.push({first, count, request: pending.request,
      original_response_blob: pending.raw_blob});
    store(key + "page_state", state);
    store(key + "pending_batch", null);
    return {status: "READ_FAILED", first, count, original_response_blob: pending.raw_blob,
      next_page: first};
  }
  const parsed = JSON.parse(pending.raw);
  if (!Array.isArray(parsed.files) || parsed.files.length !== count)
    throw Error("response file count");
  const {sha256, ascii, decode64} = Function(load(key + "hash_helper"))();
  const local = [], identities = [];
  for (let i = 0; i < count; i++) {
    const p = expected[i], f = parsed.files[i];
    if (f.path !== p.file.path || f.size !== p.file.bytes ||
        f.sha256 !== p.file.sha256 || f.eof !== true ||
        f.text.length !== p.file.bytes || sha256(ascii(f.text)) !== p.file.sha256)
      throw Error("base64 file binding mismatch");
    const decoded = decode64(f.text);
    if (decoded.length !== p.raw_bytes || sha256(decoded) !== p.raw_sha256)
      throw Error("decoded page mismatch");
    store(key + "page:" + String(p.index).padStart(5, "0"), {
      index: p.index, base64: f.text, original_response_blob: pending.raw_blob,
      raw_bytes: decoded.length, raw_sha256: p.raw_sha256,
      file_sha256: f.sha256, file_version: f.version
    });
    const program = [
      "import base64,hashlib,json,sys",
      "from pathlib import Path",
      "v=json.loads(sys.argv[1]);root=Path('/tmp/heptakernel-284970-waitid-archive-download/pages')",
      "assert root.is_dir() and not root.is_symlink()",
      "path=root/('originals.tar.xz.%05d.b64'%v['index'])",
      "raw=v['text'].encode('ascii'); decoded=base64.b64decode(raw,validate=True)",
      "assert len(raw)==v['file']['bytes'] and hashlib.sha256(raw).hexdigest()==v['file']['sha256']",
      "assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\\0'+raw).hexdigest()==v['file']['git_blob_sha1']",
      "assert len(decoded)==v['raw_bytes'] and hashlib.sha256(decoded).hexdigest()==v['raw_sha256']",
      "if path.exists():",
      " assert not path.is_symlink() and path.stat().st_nlink==1 and path.read_bytes()==raw",
      "else:",
      " with path.open('xb') as stream:stream.write(raw)",
      "assert path.read_bytes()==raw",
      "print(json.dumps({'status':'PASS','index':v['index'],'raw_bytes':len(decoded),'sha256':v['raw_sha256']}))"
    ].join("\n");
    const payload = {index: p.index, text: f.text, file: p.file,
      raw_bytes: p.raw_bytes, raw_sha256: p.raw_sha256};
    const quote = s => "'" + s.replace(/'/g, "'\\''") + "'";
    let staged;
    try {
      staged = await tools.exec_command({
        cmd: "python3 -I -S -B -c " + quote(program) + " " + quote(JSON.stringify(payload)),
        workdir: "/tmp", max_output_tokens: 1000});
    } catch (error) {
      staged = {exit_code: null, exception: String(error)};
    }
    local.push({index: p.index, execution: staged});
    identities.push({index: p.index, raw_bytes: p.raw_bytes, raw_sha256: p.raw_sha256,
      file_sha256: f.sha256, file_version: f.version,
      local_readback_pass: staged.exit_code === 0});
  }
  state.batches.push({first, count, original_response_blob: pending.raw_blob,
    original_response_Git_readback_verified: pending.git_readback_verified,
    page_identities: identities, local_executions: local});
  state.next_page += count;
  state.raw_bytes += expected.reduce((n, x) => n + x.raw_bytes, 0);
  if (state.next_page === manifest.page_count) state.status = "ALL_PAGES_RECEIVED";
  store(key + "page_state", state);
  store(key + "pending_batch", null);
  return {status: state.status, first, count, next_page: state.next_page,
    raw_bytes_received: state.raw_bytes, total_pages: manifest.page_count,
    original_response_blob: pending.raw_blob,
    all_new_local_readbacks_pass: local.every(x => x.execution.exit_code === 0)};
};