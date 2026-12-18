function checkJhashCore(source, reference, relation, originals, identity, utf8) {
  function need(ok, label) { if (!ok) throw new Error(label); }
  function oneReplace(text, before, after) {
    need(text.split(before).length === 2, "non-unique complete replacement");
    return text.replace(before, after);
  }
  const srcId = identity(utf8(source));
  need(srcId.git_blob === relation.source.git_blob, "complete source identity");
  let rebuilt = relation.reference_complete_reconstruction.prefix;
  const fragments = [];
  for (const row of relation.reference_complete_reconstruction.fragments) {
    const original = originals[row.upstream.git_blob];
    need(typeof original === "string", "missing complete upstream");
    need(identity(utf8(original)).git_blob === row.upstream.git_blob, "upstream identity");
    need(original.slice(row.source_offset, row.source_offset + row.complete_text.length) === row.complete_text, "whole upstream fragment");
    need(identity(utf8(row.complete_text)).git_blob === row.git_blob, "fragment identity");
    rebuilt += row.complete_text;
    fragments.push({name: row.name, bytes: row.bytes, unchanged: true});
  }
  rebuilt += relation.reference_complete_reconstruction.suffix;
  need(rebuilt === reference, "complete reference reconstruction");
  for (const row of relation.original_typedefs)
    need(originals[row.source.git_blob].includes(row.text) && reference.includes(row.text), "whole type declaration");
  let forward = relation.byte_reader.old;
  for (const c of relation.byte_reader.contexts) forward = oneReplace(forward, c.old, c.new);
  need(forward === relation.byte_reader.new, "whole reader forward");
  let reverse = relation.byte_reader.new;
  for (const c of relation.byte_reader.contexts.slice().reverse()) reverse = oneReplace(reverse, c.new, c.old);
  need(reverse === relation.byte_reader.old, "whole reader reverse");
  need(source.endsWith(relation.byte_reader.new), "complete reader in candidate");
  need(originals[relation.byte_reader.base.git_blob].endsWith(relation.byte_reader.old), "complete reader in original");
  const shape = {
    functions: (source.match(/^fn /gm) || []).length,
    blocks: (source.match(/^block /gm) || []).length,
    typed_operations: (source.match(/^  [A-Za-z0-9_]+:[A-Za-z0-9_]+ = /gm) || []).length,
    private_calls: (source.match(/ = call\(/g) || []).length,
    imports: (source.match(/^imports?\(/gm) || []).length
  };
  need(shape.functions === 4 && shape.blocks === 18 && shape.typed_operations === 135 && shape.private_calls === 20 && shape.imports === 0, "source shape");
  need(!source.includes("end\n\nfn "), "scanner separator");
  const shifts = [4,6,8,11,14,16,19,24,25], values = [0n,0xffffffffn,0x80000001n,0xa5a55a5an];
  for (let i=0; i<32; i++) values.push(1n << BigInt(i));
  let rotations = 0;
  for (const x of values) for (const k of shifts) {
    const widened = x << BigInt(k);
    const implemented = (widened & 0xffffffffn) | (x >> BigInt(32-k));
    const mathematical = ((x * (2n ** BigInt(k))) % (2n ** 32n)) + (x / (2n ** BigInt(32-k)));
    need(widened < (2n ** 64n) && implemented === mathematical, "rotation data");
    rotations++;
  }
  const boundaryLengths = [0,1,2,3,4,5,6,7,0x3fffffff,0x40000000,0x7fffffff,0x80000000,0xffffffff];
  const boundaries = boundaryLengths.map(n => {
    const required = 4n * BigInt(n);
    const groups = n === 0 ? 0n : (BigInt(n)-1n)/3n;
    const tail = n === 0 ? 0n : BigInt(n)-3n*groups;
    need(required <= 17179869180n && (n === 0 || (tail >= 1n && tail <= 3n)), "length/tail data");
    return {length: n, required_bytes: String(required), initialization_length_term: Number(required & 0xffffffffn), groups: String(groups), tail: Number(tail), greatest_accessed_byte: n === 0 ? null : String(required-1n)};
  });
  const metadata = new Uint8Array(352);
  const put = (at,x) => { x=BigInt(x); for(let i=0;i<8;i++){metadata[at+i]=Number(x&255n);x>>=8n;} };
  metadata.set(utf8("HIALVW01"));put(8,1);put(16,1);put(24,320);
  const name="native_linux_jhash2_checked";
  put(32,2);put(40,name.length);put(48,3);put(56,1);put(64,10);
  [6,3,3].forEach((x,i)=>put(72+8*i,x));metadata.set(utf8(name),200);
  put(328,2);put(336,0);put(344,1);
  const metadataId=identity(metadata);
  need(metadataId.git_blob===relation.expected_metadata.git_blob, "whole metadata");
  return {schema:"heptakernel.linux-jhash2-core-source-data-check.v1",status:"AUTHORED_SOURCE_DATA_PASS",source:srcId,reference:identity(utf8(reference)),complete_original_fragments:fragments,complete_reader_contexts:2,complete_forward_reverse:true,source_shape:shape,rotation_values:values.length,rotation_literals:shifts,rotation_data_checks:rotations,length_boundary_checks:boundaries,expected_metadata:metadataId,all_math_tests_are_data_only:true,HIA_compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0,candidate_code_executed:false};
}
