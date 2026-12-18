function reviewCRC16Data(upstream,identityData,utf8Data) {
  const tableText = upstream.slice(upstream.indexOf("static const u16 crc16_table"),upstream.indexOf("\n\n/**\n * crc16 -"));
  const table = [...tableText.matchAll(/0x[0-9a-fA-F]+/g)].map(m=>parseInt(m[0],16));
  if (table.length !== 256) throw Error("complete 256-entry table");
  function reverse(x,n) { let y=0; for(let i=0;i<n;++i){y=(y<<1)|(x&1);x>>>=1;}return y; }
  function bitwise(seed,byte) { let c=(seed&65535)^byte;for(let i=0;i<8;++i)c=(c>>>1)^((c&1)?0xa001:0);return c; }
  function polynomial(seed,byte) { let r=(reverse(seed&65535,16)<<8)^(reverse(byte,8)<<16); for(let b=23;b>=16;--b)if(r&(1<<b))r^=0x18005<<(b-16);return reverse(r,16); }
  function original(seed,byte){const c=seed&65535;return(c>>>8)^table[(c&255)^byte];}
  let tableChecks=0,basisChecks=0,allInitialStateChecks=0,singleByteChecks=0;
  for(let b=0;b<256;++b){if(table[b]!==bitwise(0,b)||table[b]!==polynomial(0,b))throw Error("table");++tableChecks;}
  const basis=[[0,0]];for(let b=0;b<16;++b)basis.push([1<<b,0]);for(let b=0;b<8;++b)basis.push([0,1<<b]);
  for(const [s,b]of basis){if(bitwise(s,b)!==polynomial(s,b)||original(s,b)!==polynomial(s,b))throw Error("basis");++basisChecks;}
  for(let s=0;s<65536;++s){if(bitwise(s,0xa5)!==polynomial(s,0xa5)||original(s,0xa5)!==polynomial(s,0xa5))throw Error("initial state");++allInitialStateChecks;}
  const seeds=[0,65535,1,32768,4660,21845,43690,65536,2147483648,4294901760,4294967295];
  for(const s of seeds)for(let b=0;b<256;++b){if(bitwise(s,b)!==polynomial(s,b)||original(s,b)!==polynomial(s,b))throw Error("single byte");++singleByteChecks;}
  const known=[];for(const s of[0,65535]){let c=s;for(const b of[49,50,51,52,53,54,55,56,57])c=polynomial(c,b);known.push(c);}
  if(known[0]!==0xbb3d||known[1]!==0x4b37)throw Error("known vector");
  return{schema:"heptakernel.crc16-source-arithmetic-review.v1",status:"SOURCE_DATA_PASS",upstream:identityData(utf8Data(upstream)),table_checks:tableChecks,GF2_basis_checks:basisChecks,all_initial_state_checks:allInitialStateChecks,single_byte_checks:singleByteChecks,known_raw_answers:known,source_contract:"The public u32 seed narrows to16 bits before any load; valid u16 inputs exactly cover original Linux crc16. Wider carrier bits are explicitly ignored.",scope:"Pure source arithmetic over the complete original table. No candidate HIA, compiler, original C or native ELF executed.",actual_HIA_compilations:0,actual_native_runs:0};
}
