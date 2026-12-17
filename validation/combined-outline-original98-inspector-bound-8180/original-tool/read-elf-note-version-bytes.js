/* Inert ELF64 NOTE and printable version-string metadata reader.
 * The caller supplies original bytes and the existing full-byte identity helper.
 * No imports, modules, loader, native entry, instruction execution or HIA parser.
 */
function elfNoteVersionByteMetadata(raw, hashBytes) {
  const need = (v, m) => { if (!v) throw Error("ELF metadata bytes: " + m); };
  need(raw instanceof Uint8Array && raw.length >= 64, "complete ELF bytes");
  const d = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const u16 = p => d.getUint16(p, true);
  const u32 = p => d.getUint32(p, true);
  const u64 = p => { const n = d.getBigUint64(p, true); need(n <= BigInt(Number.MAX_SAFE_INTEGER), "safe file range"); return Number(n); };
  const inside = (p, n) => need(Number.isSafeInteger(p) && Number.isSafeInteger(n) && p >= 0 && n >= 0 && p <= raw.length && n <= raw.length - p, "bounded bytes");
  const ascii = (p, n) => { inside(p, n); let s = ""; for (let i = p; i < p + n && raw[i] !== 0; i++) { need(raw[i] < 128, "ASCII string"); s += String.fromCharCode(raw[i]); } return s; };
  const hex = a => Array.from(a, x => x.toString(16).padStart(2, "0")).join("");
  need(raw[0] === 127 && raw[1] === 69 && raw[2] === 76 && raw[3] === 70 && raw[4] === 2 && raw[5] === 1 && u16(18) === 62, "ELF64 little-endian x86-64");
  const at = u64(40), stride = u16(58), count = u16(60), namesIndex = u16(62);
  need(stride === 64 && count > 0 && namesIndex < count, "section header fields"); inside(at, stride * count);
  const sections = [];
  for (let i = 0; i < count; i++) { const p = at + i * stride; const row = {nameOffset:u32(p), type:u32(p+4), offset:u64(p+24), size:u64(p+32)}; if (row.type !== 8) inside(row.offset, row.size); sections.push(row); }
  const names = sections[namesIndex]; need(names.type === 3, "section string table");
  for (const row of sections) { need(row.nameOffset < names.size, "section name offset"); row.name = ascii(names.offset + row.nameOffset, names.size - row.nameOffset); }
  const notes = [];
  for (const row of sections.filter(s => s.type === 7)) {
    const end = row.offset + row.size; let p = row.offset;
    while (p < end) {
      need(p + 12 <= end, "note header");
      const namesz = u32(p), descsz = u32(p+4), type = u32(p+8), np = p + 12;
      const dp = np + Math.ceil(namesz / 4) * 4, next = dp + Math.ceil(descsz / 4) * 4;
      need(next <= end && next > p, "whole padded note"); inside(np, namesz); inside(dp, descsz);
      const desc = raw.slice(dp, dp + descsz), name = ascii(np, namesz);
      const record = {section:row.name, note_offset:p, name, type, name_bytes:namesz, descriptor:hashBytes(desc), descriptor_hex:hex(desc)};
      if (name === "GNU" && type === 3) record.GNU_build_id = hex(desc);
      if (row.name === ".note.package") record.package_descriptor_ASCII = ascii(dp, descsz);
      notes.push(record); p = next;
    }
    need(p === end, "complete note section");
  }
  const strings = [];
  for (let p = 0; p < raw.length;) {
    const start = p; while (p < raw.length && raw[p] >= 32 && raw[p] <= 126) p++;
    if (p - start >= 4) { const text = ascii(start, p - start); if (/GNU (objdump|Binutils)|binutils|2\.44|Debian/i.test(text)) strings.push({file_offset:start, bytes:p-start, text}); }
    if (p === start || p < raw.length) p++;
  }
  return {original:hashBytes(raw), notes, matched_printable_version_strings:strings,
    matching_rule:"GNU (objdump|Binutils)|binutils|2\\.44|Debian (ASCII, case-insensitive)",
    tool_executed:false, library_loaded:false, current_system_identity:null};
}
return elfNoteVersionByteMetadata;
