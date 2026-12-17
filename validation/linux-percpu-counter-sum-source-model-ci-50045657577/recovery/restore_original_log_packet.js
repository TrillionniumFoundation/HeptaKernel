function recoverOriginalSumPacket(log, byteTools, decodeUtf8) {
  const filePrefix = "HEPTAKERNEL_PERCPU_COUNTER_SUM_MODEL_FILE_V1 ";
  const partPrefix = "HEPTAKERNEL_PERCPU_COUNTER_SUM_MODEL_PART_V1 ";
  const expected = ["evidence.tar.gz", "archive-manifest.json", "run/report.json", "run/model/report.json"];
  const headers = new Map(), parts = new Map();
  let fileMarkers = 0, partMarkers = 0;
  const need = (condition, message) => { if (!condition) throw new Error(message); };
  for (const line of log.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const match = /^\d{4}-\d{2}-\d{2}T[0-9:.]+Z (.*)$/.exec(line);
    if (!match) continue;
    const payload = match[1];
    if (payload.startsWith(filePrefix)) {
      const row = JSON.parse(payload.slice(filePrefix.length));
      need(expected.includes(row.name) && !headers.has(row.name), "unique fixed file header");
      need(row.encoding === "base64" && row.part_chars === 4096 &&
           Number.isSafeInteger(row.bytes) && row.bytes > 0 &&
           Number.isSafeInteger(row.parts) && row.parts > 0 &&
           /^[0-9a-f]{40}$/.test(row.git_blob) && /^[0-9a-f]{64}$/.test(row.sha256),
           "fixed complete export metadata");
      headers.set(row.name, row); parts.set(row.name, []); fileMarkers++;
    } else if (payload.startsWith(partPrefix)) {
      const row = JSON.parse(payload.slice(partPrefix.length));
      need(headers.has(row.name), "part follows declared file");
      const header = headers.get(row.name), seen = parts.get(row.name);
      need(row.parts === header.parts && row.index === seen.length &&
           row.index < header.parts && typeof row.base64 === "string" &&
           row.base64.length > 0 && row.base64.length <= 4096 &&
           (row.index === header.parts - 1 || row.base64.length === 4096),
           "complete ordered fixed-size export parts");
      seen.push(row.base64); partMarkers++;
    }
  }
  need(headers.size === expected.length, "all four original log exports");
  const files = new Map();
  let totalBase64Characters = 0;
  for (const name of expected) {
    const header = headers.get(name), chunks = parts.get(name);
    need(chunks.length === header.parts, "all original export chunks");
    const encoded = chunks.join(""), raw = byteTools.decode64Data(encoded);
    const id = byteTools.identityData(raw);
    need(byteTools.encode64Data(raw) === encoded &&
         id.bytes === header.bytes && id.sha256 === header.sha256 &&
         id.git_blob === header.git_blob, "full original export bytes and hashes");
    totalBase64Characters += encoded.length;
    files.set(name, {raw, encoded, identity: id});
  }
  need(totalBase64Characters <= 24 * 1024 * 1024, "original encoded log cap");
  const archive = files.get("evidence.tar.gz");
  const manifestRaw = decodeUtf8(files.get("archive-manifest.json").raw);
  const manifest = JSON.parse(manifestRaw);
  need(manifest.schema === "heptakernel.linux-percpu-counter-sum-model-ci-archive.v1" &&
       Object.keys(manifest.archive).sort().join(",") === "bytes,git_blob,sha256" &&
       ["bytes", "sha256", "git_blob"].every(key => manifest.archive[key] === archive.identity[key]) &&
       manifest.all_regular_members_whole_byte_readback === true,
       "original manifest identity and scope");
  const inflated = byteTools.gunzipData(archive.raw);
  const members = byteTools.tarData(inflated.data);
  need(members.size === 66 && Object.keys(manifest.members).length === 66,
       "all sixty-six original regular members");
  let payloadBytes = 0;
  const inventory = {};
  for (const [name, row] of members) {
    const id = byteTools.identityData(row.bytes), wanted = manifest.members[name];
    need(name.split("/").every(part => part && part !== "." && part !== "..") &&
         row.mode === 384 && wanted && wanted.mode === row.mode &&
         id.bytes === wanted.bytes && id.sha256 === wanted.sha256 &&
         id.git_blob === wanted.git_blob, "full original member identity/mode: " + name);
    inventory[name] = {...id, mode: row.mode}; payloadBytes += id.bytes;
  }
  for (const [exportName, memberName] of [["run/report.json", "report.json"],
                                        ["run/model/report.json", "model/report.json"]]) {
    const a = files.get(exportName).raw, b = members.get(memberName).bytes;
    need(a.length === b.length && a.every((value, index) => value === b[index]),
         "logged raw report equals original member bytes");
  }
  return {files, manifestRaw, manifest, members, inventory,
          observation: {fileMarkers, partMarkers, totalBase64Characters,
                        archive: archive.identity, gzipCRC32: inflated.crc32,
                        gzipISIZE: inflated.size, gzipDeflateBlocks: inflated.blocks,
                        tarRegularMembers: members.size, totalMemberPayloadBytes: payloadBytes,
                        allWholeIdentitiesModesAndReportBytesEqual: true,
                        originalReportsReserialized: false,
                        originalSourceModelExecuted: false, archiveCodeExecuted: false}};
}
