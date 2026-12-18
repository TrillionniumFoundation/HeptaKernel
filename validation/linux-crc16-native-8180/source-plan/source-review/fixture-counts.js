function reviewCRC16FixtureCounts(cSource) {
  function need(ok, message) { if (!ok) throw Error(message); }
  function array(name) {
    const re = new RegExp("const size_t " + name + "\\[\\] = \\{([^}]+)\\};");
    const found = re.exec(cSource);
    need(found, "fixture array " + name);
    return found[1].split(",").map(x => Number(x.trim()));
  }
  need(cSource.includes("for (size_t i = 0; i <= 64; ++i) lengths[i] = i;"), "small lengths");
  need(cSource.includes("for (unsigned pattern = 0; pattern < 4; ++pattern)"), "four patterns");
  need((cSource.match(/s < 11/g) || []).length === 4, "eleven seed loops");
  need(cSource.includes("for (uint32_t seed = 0; seed <= UINT16_MAX; ++seed)"), "full u16 seeds");
  need(cSource.includes("for (unsigned octet = 0; octet < 256; ++octet)"), "all bytes");
  need((cSource.match(/for \(unsigned pos = 0; pos < 3; \+\+pos\)/g) || []).length === 2, "three placements");
  const lengths = Array.from({length:65}, (_,i)=>i).concat(array("larger"));
  const stream = array("stream_lengths");
  need(lengths.length === 74 && stream.length === 12, "length sets");
  const splitRows = stream.map(n=>({length:n,splits:n<=32?n+1:5}));
  const ordinaryVectors = {length_pattern_seed:lengths.length*4*11,
    single_byte_seed:256*11, all_initial_states:65536, known:2};
  const vectorCases = Object.values(ordinaryVectors).reduce((a,b)=>a+b,0);
  const ordinaryCalls = 3*vectorCases;
  const streamVectors = stream.length*11;
  const streamSplits = splitRows.reduce((a,r)=>a+r.splits,0)*11*3;
  const streamingCalls = 2*streamSplits;
  const ordinaryBytes = 3*(lengths.reduce((a,n)=>a+n,0)*4*11+256*11+65536+2*9);
  const streamingBytes = splitRows.reduce((a,r)=>a+r.length*r.splits,0)*11*3;
  const ffiZero = 11*2;
  return {schema:"heptakernel.crc16-independent-fixture-counts.v1",
    scope:"Source-data counts and reviewed control-flow formulas; no C, HIA or native execution.",
    ordinary_lengths:lengths,stream_length_splits:splitRows,ordinary_vectors:ordinaryVectors,
    ordinary_input_bytes:ordinaryBytes,streaming_input_bytes:streamingBytes,
    counts:{vector_cases:vectorCases,ordinary_calls:ordinaryCalls,streaming_calls:streamingCalls,
      streaming_splits:streamSplits,ffi_zero_calls:ffiZero,attempts:ordinaryCalls+streamingCalls+ffiZero,
      reference_calls:vectorCases+streamVectors,polynomial_calls:vectorCases+streamVectors+streamSplits,
      input_bytes:ordinaryBytes+streamingBytes,whole_buffer_factor:ordinaryCalls+streamingCalls},
    page4096_capacity8192_compared_bytes:(ordinaryCalls+streamingCalls)*8192,
    actual_HIA_compilations:0,actual_GCC_builds:0,actual_native_runs:0};
}
