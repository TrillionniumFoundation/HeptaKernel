function bytes(s){
 const out=[];
 for(const c of s){const x=c.codePointAt(0);
  if(x<128)out.push(x);else if(x<2048)out.push(192|(x>>6),128|(x&63));else if(x<65536)out.push(224|(x>>12),128|((x>>6)&63),128|(x&63));else out.push(240|(x>>18),128|((x>>12)&63),128|((x>>6)&63),128|(x&63));
 }return out;
}
function pad(a){
 const n=a.length, out=a.slice();out.push(128);while(out.length%64!==56)out.push(0);
 const bits=BigInt(n)*8n;for(let i=7;i>=0;i--)out.push(Number((bits>>BigInt(8*i))&255n));return out;
}
const rol=(n,b)=>(n<<b)|(n>>>(32-b));
const ror=(n,b)=>(n>>>b)|(n<<(32-b));
function sha1(a){
 const data=pad(a),h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
 for(let offset=0;offset<data.length;offset+=64){
  const w=[];for(let j=0;j<16;j++){const i=offset+j*4;w[j]=(data[i]<<24)|(data[i+1]<<16)|(data[i+2]<<8)|data[i+3];}
  for(let j=16;j<80;j++)w[j]=rol(w[j-3]^w[j-8]^w[j-14]^w[j-16],1);
  let[a,b,c,d,e]=h;
  for(let j=0;j<80;j++){let f,k;
   if(j<20){f=(b&c)|(~b&d);k=0x5a827999;}else if(j<40){f=b^c^d;k=0x6ed9eba1;}else if(j<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}else{f=b^c^d;k=0xca62c1d6;}
   const t=(rol(a,5)+f+e+k+w[j])|0;e=d;d=c;c=rol(b,30);b=a;a=t;
  }
  const v=[a,b,c,d,e];for(let j=0;j<5;j++)h[j]=(h[j]+v[j])|0;
 }return h.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");
}
function sha256(a){
 const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 const H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19], data=pad(a);
 for(let off=0;off<data.length;off+=64){
  const w=[];for(let j=0;j<16;j++){const i=off+4*j;w[j]=(data[i]<<24)|(data[i+1]<<16)|(data[i+2]<<8)|data[i+3];}
  for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(ror(x,7)^ror(x,18)^(x>>>3))+w[j-7]+(ror(y,17)^ror(y,19)^(y>>>10)))|0;}
  let[a,b,c,d,e,f,g,h]=H;
  for(let j=0;j<64;j++){
   const t1=(h+(ror(e,6)^ror(e,11)^ror(e,25))+((e&f)^(~e&g))+K[j]+w[j])|0;
   const t2=((ror(a,2)^ror(a,13)^ror(a,22))+((a&b)^(a&c)^(b&c)))|0;
   h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
  }
  const v=[a,b,c,d,e,f,g,h];for(let j=0;j<8;j++)H[j]=(H[j]+v[j])|0;
 }return H.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");
}
function identity(s){const b=bytes(s);return {bytes:b.length,sha256:sha256(b),git_blob:sha1([...bytes("blob "+b.length+"\0"),...b])};}
function must(ok,message){if(!ok)throw Error(message);}
function replaceOnce(raw,from,to){must(raw.split(from).length===2,"nonunique full context");return raw.replace(from,to);}
