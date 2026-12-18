// Independent saved-data oracle for Linux jhash2 at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
// Derived directly from complete Linux jhash.h 7c1c1821c694f377ea40adaf6464cf4221ac4d4c.
// No HIA, C fixture, or author's oracle is evaluated here.
function independentJhash2Words(words, seed) {
  const B=4294967296n;
  function need(v,m){if(!v)throw Error(m);}
  function u(x){x%=B;return x<0n?x+B:x;}
  function rotate(x,r) {
    // Exact arithmetic split; no JavaScript signed shifts or rotation operator.
    const lowMod=2n**BigInt(32-r);
    return (x%lowMod)*(2n**BigInt(r))+x/lowMod;
  }
  need(Array.isArray(words)&&words.length<=4294967295,"word count");
  const input=words.map(x=>BigInt(x)),s=BigInt(seed);
  need(s>=0n&&s<B&&input.every(x=>x>=0n&&x<B),"u32 domain");
  const mix=[
    ["sub",0,2],["xorrot",0,2,4],["add",2,1],
    ["sub",1,0],["xorrot",1,0,6],["add",0,2],
    ["sub",2,1],["xorrot",2,1,8],["add",1,0],
    ["sub",0,2],["xorrot",0,2,16],["add",2,1],
    ["sub",1,0],["xorrot",1,0,19],["add",0,2],
    ["sub",2,1],["xorrot",2,1,4],["add",1,0]
  ];
  const finish=[
    ["xor",2,1],["subrot",2,1,14],
    ["xor",0,2],["subrot",0,2,11],
    ["xor",1,0],["subrot",1,0,25],
    ["xor",2,1],["subrot",2,1,16],
    ["xor",0,2],["subrot",0,2,4],
    ["xor",1,0],["subrot",1,0,14],
    ["xor",2,1],["subrot",2,1,24]
  ];
  const initial=u(3735928559n+4n*BigInt(input.length)+s),a=[initial,initial,initial];
  function step(program) {
    for(const [op,dst,src,rotation] of program) {
      const right=rotation===undefined?a[src]:rotate(a[src],rotation);
      if(op==="add")a[dst]=u(a[dst]+right);
      else if(op==="sub"||op==="subrot")a[dst]=u(a[dst]-right);
      else if(op==="xor"||op==="xorrot")a[dst]=a[dst]^right;
      else throw Error("instruction");
      need(a.every(x=>x>=0n&&x<B),"lane range");
    }
  }
  if(input.length===0)return{hash:Number(a[2]),mix_blocks:0,tail_words:0,final_calls:0};
  // Use a counted prefix, derived independently from n=3q+r, not the C while guard.
  const blocks=Math.floor((input.length-1)/3),tail=input.length-3*blocks;
  for(let group=0;group<blocks;group++) {
    for(let lane=0;lane<3;lane++)a[lane]=u(a[lane]+input[group*3+lane]);
    step(mix);
  }
  for(let lane=0;lane<tail;lane++)a[lane]=u(a[lane]+input[blocks*3+lane]);
  step(finish);
  return{hash:Number(a[2]),mix_blocks:blocks,tail_words:tail,final_calls:1};
}
function independentJhash2LittleEndianBytes(bytes, wordCount, seed) {
  if(!Number.isInteger(wordCount)||wordCount<0||wordCount>4294967295)throw Error("u32 words");
  if(!Array.isArray(bytes)||bytes.some(x=>!Number.isInteger(x)||x<0||x>255))throw Error("bytes");
  const required=4n*BigInt(wordCount);
  if(BigInt(bytes.length)<required)return{admitted:false,required_bytes:required.toString()};
  const words=[];
  for(let i=0;i<wordCount;i++) {
    const k=4*i;
    words.push(bytes[k]+bytes[k+1]*256+bytes[k+2]*65536+bytes[k+3]*16777216);
  }
  return{admitted:true,required_bytes:required.toString(),...independentJhash2Words(words,seed)};
}
