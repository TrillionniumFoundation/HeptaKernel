function sha256(input){
 const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
 const H=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
 if(!(input instanceof Uint8Array)||input.length>=0x20000000)throw Error('bounded bytes required');
 const b=new Uint8Array(Math.ceil((input.length+9)/64)*64);b.set(input);b[input.length]=128;
 const v=new DataView(b.buffer);v.setUint32(b.length-4,input.length*8,false);
 const W=new Uint32Array(64),R=(x,n)=>(x>>>n)|(x<<(32-n));
 for(let off=0;off<b.length;off+=64){
  for(let i=0;i<16;i++)W[i]=v.getUint32(off+4*i,false);
  for(let i=16;i<64;i++){const x=W[i-15],y=W[i-2];W[i]=(W[i-16]+(R(x,7)^R(x,18)^(x>>>3))+W[i-7]+(R(y,17)^R(y,19)^(y>>>10)))>>>0;}
  let [a,c,d,e,f,g,h,j]=H;
  for(let i=0;i<64;i++){const t=(j+(R(f,6)^R(f,11)^R(f,25))+((f&g)^(~f&h))+K[i]+W[i])>>>0,u=((R(a,2)^R(a,13)^R(a,22))+((a&c)^(a&d)^(c&d)))>>>0;j=h;h=g;g=f;f=(e+t)>>>0;e=d;d=c;c=a;a=(t+u)>>>0;}
  const a2=[a,c,d,e,f,g,h,j];for(let i=0;i<8;i++)H[i]=(H[i]+a2[i])>>>0;
 }
 return [...H].map(x=>x.toString(16).padStart(8,'0')).join('');
}
function ascii(s){const b=new Uint8Array(s.length);for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);if(c>127)throw Error('non-ASCII');b[i]=c;}return b;}
function decode64(s){
 if(s.length%4)throw Error('base64 length');if(!s.length)return new Uint8Array(0);
 const chars='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',T=new Int16Array(128);T.fill(-1);for(let i=0;i<64;i++)T[chars.charCodeAt(i)]=i;
 const p=s.endsWith('==')?2:s.endsWith('=')?1:0,out=new Uint8Array(s.length/4*3-p);let n=0;
 for(let i=0;i<s.length;i+=4){const a=[];for(let j=0;j<4;j++){const c=s.charCodeAt(i+j);if(c===61){if(i+j<s.length-p)throw Error('padding');a.push(0);}else{if(c>=128||T[c]<0||i+j>=s.length-p)throw Error('character');a.push(T[c]);}}
  if(i===s.length-4&&((p===2&&(a[1]&15))||(p===1&&(a[2]&3))))throw Error('noncanonical bits');
  const x=(a[0]<<18)|(a[1]<<12)|(a[2]<<6)|a[3];if(n<out.length)out[n++]=(x>>>16)&255;if(n<out.length)out[n++]=(x>>>8)&255;if(n<out.length)out[n++]=x&255;
 }return out;
}
return {sha256,ascii,decode64};
