"use strict";
// Pure arithmetic/source-data review; no HIA parsing execution or target calls.
function need(ok, message) { if (!ok) throw new Error(message); }
function lowMask(width) { return width === 32 ? 0xffffffff : 2 ** width - 1; }
function position(value, width) {
  let out = 0;
  for (let i = 0; i < width; ++i)
    if ((value >>> i) & 1) out += 2 ** (width - 1 - i);
  return out >>> 0;
}
function grouped(value, width) {
  const masks = {8:[85,51,15],16:[21845,13107,3855,255],
    32:[1431655765,858993459,252645135,16711935,65535]};
  let x = (value & lowMask(width)) >>> 0;
  for (let j = 0; j < masks[width].length; ++j) {
    const s = 2 ** j, mask = masks[width][j];
    const lower = (x & mask) >>> 0, shifted = lower * 2 ** s;
    need(shifted <= 0xffffffff, "checked left data bound");
    x = (((x >>> s) & mask) | shifted) >>> 0;
  }
  return x;
}
function linux32(value) {
  let x = value >>> 0;
  x = ((x >>> 16) | (x << 16)) >>> 0;
  x = (((x & 0xff00ff00) >>> 8) | ((x & 0x00ff00ff) << 8)) >>> 0;
  x = (((x & 0xf0f0f0f0) >>> 4) | ((x & 0x0f0f0f0f) << 4)) >>> 0;
  x = (((x & 0xcccccccc) >>> 2) | ((x & 0x33333333) << 2)) >>> 0;
  return (((x & 0xaaaaaaaa) >>> 1) | ((x & 0x55555555) << 1)) >>> 0;
}
function review(tableText) {
  const body = tableText.slice(tableText.indexOf("const u8 byte_rev_table[256] = {"),
    tableText.indexOf("};", tableText.indexOf("const u8 byte_rev_table[256] = {")));
  const table = [...body.matchAll(/0x[0-9a-f]{2}/g)].map(m => Number(m[0]));
  need(table.length === 256, "complete original 256-byte table");
  for (let x = 0; x < 256; ++x) need(table[x] === position(x,8), "original table");
  const perWidth={8:0,16:0,32:0};
  let bits=0, refs=0, total=0;
  function check(width,value) {
    value >>>= 0;
    const expected=position(value,width), out=grouped(value,width);
    need(out===expected, "grouped/position");
    need(grouped(out,width)===((value&lowMask(width))>>>0), "involution");
    if(width===8) need(table[value&255]===expected,"original table8");
    if(width===16) need(((table[value&255]<<8)|table[(value>>>8)&255])===expected,"original generic16");
    if(width===32) need(linux32(value)===expected,"unsigned original32 formula");
    ++perWidth[width]; ++total; bits+=width; refs+=width===32?1:3;
  }
  for(let x=0;x<256;++x) check(8,x);
  for(let x=0;x<65536;++x) check(16,x);
  for(const high of [0x100,0x10000,0x1000000,0x80000000,0xffff0000,0xffffff00,0xa5a5a500])
    for(let low=0;low<256;++low) check(8,(high|low)>>>0);
  for(const high of [0x10000,0x80000000,0xffff0000,0xa5a50000])
    for(let low=0;low<65536;++low) check(16,(high|low)>>>0);
  for(const x of [0,1,0xffffffff,0x80000000,0x7fffffff,0xaaaaaaaa,0x55555555,
      0x01020304,0x01234567,0x89abcdef,0xff00ff00,0x00ff00ff,0xf0f0f0f0,
      0x0f0f0f0f,0x0000ffff,0xffff0000]) check(32,x);
  for(let bit=0;bit<32;++bit) {
    const one=2**bit; check(32,one); check(32,(~one)>>>0); check(32,(one-1)>>>0);
  }
  let random=0x6d2b79f5;
  for(let i=0;i<65536;++i) {
    random^=random<<13; random^=random>>>17; random^=random<<5; random>>>=0;
    check(32,random);
  }
  let basis=0;
  for(const width of [8,16,32]) {
    need(grouped(0,width)===0,"zero basis"); ++basis;
    for(let bit=0;bit<32;++bit) {
      need(grouped(2**bit,width)===position(2**bit,width),"u32 basis"); ++basis;
    }
  }
  const constantInputs={8:[0,1,0x80,0xff,0xa5,0x3c],
    16:[0,1,0x8000,0xffff,0x1234,0xa55a],
    32:[0,1,0x80000000,0xffffffff,0x01234567,0x89abcdef]};
  for(const width of [8,16,32]) for(const x of constantInputs[width]) {
    need(grouped(x,width)===position(x,width),"literal reference plan"); bits+=width; ++refs;
  }
  need(total===395376&&perWidth[8]===2048&&perWidth[16]===327680&&perWidth[32]===65648,"primary counts");
  need(bits===7360336&&refs===1054850&&basis===99,"expanded counts");
  const negativeControls=[
    {name:"identity_not_reversal",width:8,input:1,wrong:1,expected:position(1,8)},
    {name:"byteswap_not_bitrev",width:32,input:1,wrong:0x01000000,expected:position(1,32)},
    {name:"narrowing_after_wrong32_reverse",width:8,input:0x100,wrong:linux32(0x100),expected:position(0x100,8)},
    {name:"unmasked_return_carrier",width:16,input:1,wrong:0x100008000,expected:position(1,16)}
  ];
  for(const row of negativeControls)need(row.wrong!==row.expected,"negative control distinguishes");
  return {
    schema:"heptakernel.linux-bitrev-authored-arithmetic-review.v1",
    status:"PASS_AUTHORED_ARITHMETIC_ONLY",per_width:perWidth,primary_cases:total,
    planned_native_calls:2*total,planned_involution_calls:total,planned_oracle_calls:total+18,
    planned_oracle_bit_positions:bits,planned_linux_reference_calls:refs,
    u32_linear_basis_cases:basis,original_table_entries:table.length,negative_controls:negativeControls,
    scope:"Authored integer equations and exact original table data; no compiler, C fixture, HIA body or native image executed.",
    candidate_compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0
  };
}
