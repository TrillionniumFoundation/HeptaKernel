function reviewEtherCRCSourceArithmetic() {
  function need(v,m){if(!v)throw Error(m);}
  const MASK=(1n<<32n)-1n;
  function reverse(x,width){let out=0n;for(let i=0;i<width;i++){out=(out<<1n)|(x&1n);x>>=1n;}return out;}
  const table=Array(256).fill(0n);let crc=1n;
  for(let i=128;i;i>>=1){crc=(crc>>1n)^((crc&1n)?0xedb88320n:0n);for(let j=0;j<256;j+=2*i)table[i+j]=crc^table[j];}
  function bytePoly(seed,byte){
    let rem=(reverse(seed,32)<<8n)^(reverse(BigInt(byte),8)<<32n);
    const divisor=(1n<<32n)|0x04c11db7n;
    for(let k=39;k>=32;k--)if(rem&(1n<<BigInt(k)))rem^=divisor<<BigInt(k-32);
    return reverse(rem,32);
  }
  function update(seed,byte){return(seed>>8n)^table[Number((seed&255n)^BigInt(byte))];}
  for(let i=0;i<256;i++)need(table[i]===bytePoly(0n,i),"all table bytes");
  const basis=[[0n,0]];
  for(let i=0;i<32;i++)basis.push([1n<<BigInt(i),0]);
  for(let i=0;i<8;i++)basis.push([0n,1<<i]);
  for(const [seed,byte]of basis)need(update(seed,byte)===bytePoly(seed,byte),"linear one-byte basis");
  function maskedBitrev32(v){
    for(const [shift,mask]of [[16,0xffffn],[8,0x00ff00ffn],[4,0x0f0f0f0fn],[2,0x33333333n],[1,0x55555555n]]){
      v=((v>>BigInt(shift))&mask)|((v&mask)<<BigInt(shift));need(v<=MASK,"shift width");
    }return v;
  }
  for(let i=-1;i<32;i++){const v=i<0?0n:1n<<BigInt(i);need(maskedBitrev32(v)===reverse(v,32),"bit-position permutation");}
  function evaluate(bytes){let s=MASK,t=MASK;for(const byte of bytes){s=update(s,byte);t=bytePoly(t,byte);}need(s===t,"polynomial sequence");return[Number(reverse(s,32)),Number(s)];}
  for(let i=0;i<65536;i++)evaluate([i&255,i>>8]);
  const macs=[[0,0,0,0,0,0],[255,255,255,255,255,255],[1,0,0x5e,0,0,1],[0x33,0x33,0,0,0,1],[2,0,0,0,0,1],[1,0x80,0xc2,0,0,0]];
  const mac_results=macs.map(bytes=>({bytes,ether_crc_and_le:evaluate(bytes).map(x=>x.toString(16).padStart(8,"0"))}));
  const known=evaluate(Array.from("123456789",c=>c.charCodeAt(0)));need(known[0]===0x9b63d02c&&known[1]===0x340bc6d9,"known literal");
  need(evaluate([]).every(x=>x===0xffffffff),"empty");
  const lengths=Array.from({length:65},(_,i)=>i).concat([127,128,129,255,256,257,4095,4096,4097]);
  const count=lengths.length*4+256+65536+6+1,bytes=4*lengths.reduce((a,b)=>a+b,0)+256+2*65536+6*6+9;
  return{schema:"heptakernel.ether-crc-source-arithmetic.v1",status:"SOURCE_ARITHMETIC_PASS",table_entries:256,one_byte_linear_basis:basis.length,bit_position_basis:33,all_two_byte_inputs:65536,mac_results,known_123456789:known.map(x=>x.toString(16).padStart(8,"0")),planned_fixture:{vector_cases:count,ordinary_calls:count*6,ffi_zero_calls:4,attempts:count*6+4,linux_reference_calls:count*2,polynomial_calls:count,input_bytes:bytes*6,whole_buffer_factor:count*6},HIA_compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0,scope:"Pure mathematical source-data review. It executes neither HIA source nor C reference nor compiled machine code."};
}
