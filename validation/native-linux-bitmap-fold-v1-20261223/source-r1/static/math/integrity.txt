(() => {
"use strict";
function utf8Packed(value) {
  if (typeof value !== "string") throw new TypeError("UTF-8 input must be text");
  let n=0;
  for(let i=0;i<value.length;i++){
    const c=value.charCodeAt(i);
    if(c<0x80)n++;else if(c<0x800)n+=2;
    else if(c>=0xd800&&c<=0xdbff&&i+1<value.length&&value.charCodeAt(i+1)>=0xdc00&&value.charCodeAt(i+1)<=0xdfff){n+=4;i++;}
    else n+=3;
  }
  const out=new Uint8Array(n);let p=0;
  for(let i=0;i<value.length;i++){
    let cp=value.charCodeAt(i);
    if(cp>=0xd800&&cp<=0xdbff){const low=i+1<value.length?value.charCodeAt(i+1):0;if(low>=0xdc00&&low<=0xdfff){cp=0x10000+((cp-0xd800)<<10)+low-0xdc00;i++;}else cp=0xfffd;}
    else if(cp>=0xdc00&&cp<=0xdfff)cp=0xfffd;
    if(cp<0x80)out[p++]=cp;
    else if(cp<0x800){out[p++]=0xc0|(cp>>>6);out[p++]=0x80|(cp&63);}
    else if(cp<0x10000){out[p++]=0xe0|(cp>>>12);out[p++]=0x80|((cp>>>6)&63);out[p++]=0x80|(cp&63);}
    else{out[p++]=0xf0|(cp>>>18);out[p++]=0x80|((cp>>>12)&63);out[p++]=0x80|((cp>>>6)&63);out[p++]=0x80|(cp&63);}
  }
  if(p!==n)throw new Error("UTF-8 sizing mismatch");return out;
}
function utf8(value){return Array.from(utf8Packed(value));}
function rawBytes(value){
  if(typeof value==="string")return utf8Packed(value);
  const data=Array.isArray(value)||value instanceof Uint8Array?value:Array.from(value);
  for(let i=0;i<data.length;i++)if(!Number.isInteger(data[i])||data[i]<0||data[i]>255)throw new TypeError("Invalid byte");
  return data;
}
function bytes(value){return Array.from(rawBytes(value));}
function padded(value){
  const input=rawBytes(value),length=input.length,total=Math.ceil((length+9)/64)*64;
  const data=new Uint8Array(total);data.set(input);data[length]=0x80;
  const high=Math.floor(length/0x20000000),low=(length*8)>>>0;
  for(let shift=24,p=total-8;shift>=0;shift-=8,p++)data[p]=(high>>>shift)&255;
  for(let shift=24,p=total-4;shift>=0;shift-=8,p++)data[p]=(low>>>shift)&255;
  return data;
}
const hexWord = n => (n >>> 0).toString(16).padStart(8, "0");
const rotr = (n, k) => (n >>> k) | (n << (32 - k));
const rotl = (n, k) => (n << k) | (n >>> (32 - k));
function sha256(value) {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19], data = padded(value);
  for (let p = 0; p < data.length; p += 64) {
    const w = new Array(64);
    for (let j = 0; j < 16; j++) w[j] = ((data[p+4*j]<<24)|(data[p+4*j+1]<<16)|(data[p+4*j+2]<<8)|data[p+4*j+3]) >>> 0;
    for (let j = 16; j < 64; j++) {
      const s0 = rotr(w[j-15],7)^rotr(w[j-15],18)^(w[j-15]>>>3);
      const s1 = rotr(w[j-2],17)^rotr(w[j-2],19)^(w[j-2]>>>10);
      w[j] = (w[j-16]+s0+w[j-7]+s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let j = 0; j < 64; j++) {
      const t1 = (hh+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^(~e&g))+K[j]+w[j])>>>0;
      const t2 = ((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;
      hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    const v=[a,b,c,d,e,f,g,hh];for(let j=0;j<8;j++)h[j]=(h[j]+v[j])>>>0;
  }
  return h.map(hexWord).join("");
}
function sha1(value) {
  const data=padded(value),h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
  for(let p=0;p<data.length;p+=64){
    const w=new Array(80);for(let j=0;j<16;j++)w[j]=((data[p+4*j]<<24)|(data[p+4*j+1]<<16)|(data[p+4*j+2]<<8)|data[p+4*j+3])>>>0;
    for(let j=16;j<80;j++)w[j]=rotl(w[j-3]^w[j-8]^w[j-14]^w[j-16],1)>>>0;
    let[a,b,c,d,e]=h;
    for(let j=0;j<80;j++){
      const f=j<20?((b&c)|(~b&d)):j<40?(b^c^d):j<60?((b&c)|(b&d)|(c&d)):(b^c^d);
      const k=j<20?0x5a827999:j<40?0x6ed9eba1:j<60?0x8f1bbcdc:0xca62c1d6;
      const t=(rotl(a,5)+f+e+k+w[j])>>>0;e=d;d=c;c=rotl(b,30)>>>0;b=a;a=t;
    }
    const v=[a,b,c,d,e];for(let j=0;j<5;j++)h[j]=(h[j]+v[j])>>>0;
  }
  return h.map(hexWord).join("");
}
function gitBlob(value){const data=rawBytes(value),header=utf8Packed("blob "+data.length+"\0"),joined=new Uint8Array(header.length+data.length);joined.set(header);joined.set(data,header.length);return sha1(joined);}
function identity(text,mode=420){const data=rawBytes(text);return {bytes:data.length,sha256:sha256(data),git_blob:gitBlob(data),mode};}
const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function base64Encode(value){
  const a=rawBytes(value),chunks=[];let part="";
  for(let i=0;i<a.length;i+=3){const n=(a[i]<<16)|((a[i+1]||0)<<8)|(a[i+2]||0);part+=alphabet[(n>>>18)&63]+alphabet[(n>>>12)&63]+(i+1<a.length?alphabet[(n>>>6)&63]:"=")+(i+2<a.length?alphabet[n&63]:"=");if(part.length>=16384){chunks.push(part);part="";}}
  if(part)chunks.push(part);return chunks.join("");
}
function base64Decode(text){
  if(typeof text!=="string"||text.length%4)throw new TypeError("Invalid canonical base64");
  const pad=text.endsWith("==")?2:text.endsWith("=")?1:0;
  const out=new Array(text.length/4*3-pad);let p=0;
  for(let i=0;i<text.length;i+=4){
    const last=i+4===text.length,a=alphabet.indexOf(text[i]),b=alphabet.indexOf(text[i+1]);
    const cp=text[i+2]==="=",dp=text[i+3]==="=",c=cp?0:alphabet.indexOf(text[i+2]),d=dp?0:alphabet.indexOf(text[i+3]);
    if(a<0||b<0||c<0||d<0||((cp||dp)&&!last)||(cp&&!dp)||(cp&&(b&15))||(!cp&&dp&&(c&3)))throw new TypeError("Invalid canonical base64");
    const n=(a<<18)|(b<<12)|(c<<6)|d;out[p++]=(n>>>16)&255;if(!cp)out[p++]=(n>>>8)&255;if(!dp)out[p++]=n&255;
  }
  if(p!==out.length)throw new TypeError("Invalid canonical base64");return out;
}
function utf8Decode(value){
  const a=rawBytes(value),parts=[];let chars=[];
  function emit(cp){if(cp<=0xffff)chars.push(cp);else{cp-=0x10000;chars.push(0xd800+(cp>>>10),0xdc00+(cp&1023));}if(chars.length>=8192){parts.push(String.fromCharCode(...chars));chars=[];}}
  for(let i=0;i<a.length;){
    const first=a[i++];let cp,n,min;
    if(first<0x80){emit(first);continue;}
    if(first>=0xc2&&first<=0xdf){cp=first&31;n=1;min=0x80;}
    else if(first>=0xe0&&first<=0xef){cp=first&15;n=2;min=0x800;}
    else if(first>=0xf0&&first<=0xf4){cp=first&7;n=3;min=0x10000;}
    else throw new TypeError("Noncanonical UTF-8");
    if(i+n>a.length)throw new TypeError("Truncated UTF-8");
    for(let j=0;j<n;j++){const b=a[i++];if(b<0x80||b>0xbf)throw new TypeError("Invalid UTF-8 continuation");cp=(cp<<6)|(b&63);}
    if(cp<min||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))throw new TypeError("Noncanonical UTF-8");emit(cp);
  }
  if(chars.length)parts.push(String.fromCharCode(...chars));return parts.join("");
}
function sorted(value){
  if(Array.isArray(value))return value.map(sorted);
  if(value&&typeof value==="object")return Object.fromEntries(Object.keys(value).sort().map(k=>[k,sorted(value[k])]));
  if(typeof value==="number"&&!Number.isFinite(value))throw new TypeError("Nonfinite JSON number");
  return value;
}
function canonical(value){return JSON.stringify(sorted(value),null,2).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"))+"\n";}
function U(response){return response.structuredContent||JSON.parse(response.content.filter(item=>item.type==="text").map(item=>item.text).join(""));}
return {utf8,utf8Decode,bytes,sha256,sha1,gitBlob,identity,base64Encode,base64Decode,canonical,U};
})()
