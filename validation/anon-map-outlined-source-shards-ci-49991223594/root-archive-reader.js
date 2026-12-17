/* Read-only byte utilities for a fixed gzip/tar/ELF archive inspection.
 * No filesystem, networking, process, HIA, object, or project-code execution. */
function requireData(ok, message) { if (!ok) throw new Error(message); }
function utf8Data(s) {
  const out=[];
  for(const ch of s) {
    let c=ch.codePointAt(0);
    if(c>=0xd800&&c<=0xdfff)c=0xfffd;
    if(c<128)out.push(c);
    else if(c<2048)out.push(0xc0|(c>>6),0x80|(c&63));
    else if(c<65536)out.push(0xe0|(c>>12),0x80|((c>>6)&63),0x80|(c&63));
    else out.push(0xf0|(c>>18),0x80|((c>>12)&63),0x80|((c>>6)&63),0x80|(c&63));
  }
  return new Uint8Array(out);
}
function hex32Data(x) { return (x>>>0).toString(16).padStart(8,"0"); }
function rotrData(x,n) { return (x>>>n)|(x<<(32-n)); }
function shaData(data, which) {
  requireData(data.length<0x20000000,"bounded byte digest input");
  const n=data.length, pad=new Uint8Array(((n+9+63)>>6)<<6);
  pad.set(data);pad[n]=128;
  const bits=n*8;
  pad[pad.length-4]=(bits>>>24)&255;pad[pad.length-3]=(bits>>>16)&255;
  pad[pad.length-2]=(bits>>>8)&255;pad[pad.length-1]=bits&255;
  let H=which===1?[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]:
    [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const w=new Int32Array(which===1?80:64);
  for(let off=0;off<pad.length;off+=64) {
    for(let i=0;i<16;i++){const p=off+4*i;w[i]=(pad[p]<<24)|(pad[p+1]<<16)|(pad[p+2]<<8)|pad[p+3];}
    if(which===1) {
      for(let i=16;i<80;i++){const x=w[i-3]^w[i-8]^w[i-14]^w[i-16];w[i]=(x<<1)|(x>>>31);}
      let [a,b,c,d,e]=H;
      for(let i=0;i<80;i++){
        const f=i<20?((b&c)|(~b&d)):i<40?(b^c^d):i<60?((b&c)|(b&d)|(c&d)):(b^c^d);
        const k=i<20?0x5a827999:i<40?0x6ed9eba1:i<60?0x8f1bbcdc:0xca62c1d6;
        const t=(((a<<5)|(a>>>27))+f+e+k+w[i])|0;
        e=d;d=c;c=(b<<30)|(b>>>2);b=a;a=t;
      }
      H=H.map((x,i)=>(x+[a,b,c,d,e][i])|0);
    } else {
      for(let i=16;i<64;i++){
        const x=w[i-15],y=w[i-2];
        w[i]=(w[i-16]+(rotrData(x,7)^rotrData(x,18)^(x>>>3))+w[i-7]+(rotrData(y,17)^rotrData(y,19)^(y>>>10)))|0;
      }
      let [a,b,c,d,e,f,g,h]=H;
      for(let i=0;i<64;i++){
        const t1=(h+(rotrData(e,6)^rotrData(e,11)^rotrData(e,25))+((e&f)^(~e&g))+K[i]+w[i])|0;
        const t2=((rotrData(a,2)^rotrData(a,13)^rotrData(a,22))+((a&b)^(a&c)^(b&c)))|0;
        h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
      }
      H=H.map((x,i)=>(x+[a,b,c,d,e,f,g,h][i])|0);
    }
  }
  return H.map(hex32Data).join("");
}
function identityData(data) {
  const prefix=utf8Data("blob "+data.length+"\0"), full=new Uint8Array(prefix.length+data.length);
  full.set(prefix);full.set(data,prefix.length);
  return {bytes:data.length,sha256:shaData(data,256),git_blob:shaData(full,1)};
}
function encode64Data(data) {
  const abc="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",out=[];
  for(let i=0;i<data.length;i+=3){
    const a=data[i],b=i+1<data.length?data[i+1]:0,c=i+2<data.length?data[i+2]:0;
    out.push(abc[a>>2]+abc[((a&3)<<4)|(b>>4)]+(i+1<data.length?abc[((b&15)<<2)|(c>>6)]:"=")+(i+2<data.length?abc[c&63]:"="));
  }
  return out.join("");
}
function decode64Data(s) {
  requireData(s.length%4===0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s),"canonical base64 shape");
  const abc="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",table=new Int16Array(128);table.fill(-1);
  for(let i=0;i<64;i++)table[abc.charCodeAt(i)]=i;
  const padding=s.endsWith("==")?2:s.endsWith("=")?1:0,out=new Uint8Array(s.length/4*3-padding);let p=0;
  for(let i=0;i<s.length;i+=4){
    const a=table[s.charCodeAt(i)],b=table[s.charCodeAt(i+1)],c=s[i+2]==="="?0:table[s.charCodeAt(i+2)],d=s[i+3]==="="?0:table[s.charCodeAt(i+3)];
    out[p++]=(a<<2)|(b>>4);if(p<out.length)out[p++]=(b<<4)|(c>>2);if(p<out.length)out[p++]=(c<<6)|d;
  }
  requireData(encode64Data(out)===s,"base64 unused bits");return out;
}
function u32Data(a,p) {
  requireData(p>=0&&p+4<=a.length,"u32 extent");
  return (a[p]|(a[p+1]<<8)|(a[p+2]<<16)|(a[p+3]<<24))>>>0;
}
function crc32Data(a) {
  const t=new Uint32Array(256);
  for(let i=0;i<256;i++){let c=i;for(let j=0;j<8;j++)c=c&1?0xedb88320^(c>>>1):c>>>1;t[i]=c>>>0;}
  let c=0xffffffff;for(const b of a)c=t[(c^b)&255]^(c>>>8);return (c^0xffffffff)>>>0;
}
function gunzipData(gz) {
  requireData(gz.length>=18&&gz[0]===31&&gz[1]===139&&gz[2]===8&&gz[3]===0,"fixed simple gzip header");
  const end=gz.length-8,size=u32Data(gz,end+4);
  requireData(size<=128*1024*1024,"bounded retained archive");
  const out=new Uint8Array(size);let pos=0,bit=80;
  function bits(n){
    requireData(n>=0&&n<=16&&bit+n<=end*8,"bounded DEFLATE bits");let value=0;
    for(let i=0;i<n;i++,bit++)value|=((gz[bit>>3]>>(bit&7))&1)<<i;return value;
  }
  function tree(lengths){
    const count=new Int32Array(16),next=new Int32Array(16),maps=Array.from({length:16},()=>new Map());
    for(const n of lengths){requireData(n>=0&&n<=15,"code length");if(n)count[n]++;}
    let code=0;
    for(let n=1;n<=15;n++){code=(code+count[n-1])<<1;requireData(code+count[n]<=(1<<n),"oversubscribed Huffman tree");next[n]=code;}
    lengths.forEach((n,symbol)=>{if(n){let c=next[n]++,r=0;for(let j=0;j<n;j++){r=(r<<1)|(c&1);c>>>=1;}requireData(!maps[n].has(r),"duplicate code");maps[n].set(r,symbol);}});
    return maps;
  }
  function symbol(t){
    let value=0;for(let n=1;n<=15;n++){value|=bits(1)<<(n-1);if(t[n].has(value))return t[n].get(value);}
    throw new Error("unknown Huffman code");
  }
  const lengthBase=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
  const lengthExtra=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
  const distanceBase=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
  const distanceExtra=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
  let last=0,blocks=0;
  while(!last){
    requireData(++blocks<100000,"bounded block count");last=bits(1);const kind=bits(2);
    if(kind===0){
      bit=(bit+7)&~7;const n=bits(16),inv=bits(16);requireData((n^inv)===65535&&pos+n<=size,"stored block extent");
      for(let i=0;i<n;i++)out[pos++]=bits(8);continue;
    }
    requireData(kind===1||kind===2,"valid DEFLATE block");
    let lit,dist;
    if(kind===1){
      lit=tree(Array.from({length:288},(_,i)=>i<144?8:i<256?9:i<280?7:8));
      dist=tree(Array(32).fill(5));
    }else{
      const nl=bits(5)+257,nd=bits(5)+1,nc=bits(4)+4;
      requireData(nl<=286&&nd<=32,"dynamic code counts");
      const order=[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15],cl=Array(19).fill(0);
      for(let i=0;i<nc;i++)cl[order[i]]=bits(3);
      const ct=tree(cl),all=[];
      while(all.length<nl+nd){
        const s=symbol(ct);
        if(s<=15)all.push(s);
        else{
          requireData(s<=18&&(s!==16||all.length>0),"repeat previous code");
          const n=s===16?3+bits(2):s===17?3+bits(3):11+bits(7),v=s===16?all[all.length-1]:0;
          requireData(all.length+n<=nl+nd,"code repeat extent");
          for(let j=0;j<n;j++)all.push(v);
        }
      }
      requireData(all[256]>0,"end-of-block code");
      lit=tree(all.slice(0,nl));dist=tree(all.slice(nl));
    }
    for(;;){
      const s=symbol(lit);
      if(s<256){requireData(pos<size,"literal extent");out[pos++]=s;continue;}
      if(s===256)break;
      requireData(s>=257&&s<=285,"length code");const li=s-257,n=lengthBase[li]+bits(lengthExtra[li]),dc=symbol(dist);
      requireData(dc<30,"distance code");const d=distanceBase[dc]+bits(distanceExtra[dc]);
      requireData(d>0&&d<=pos&&pos+n<=size,"backreference extent");
      for(let j=0;j<n;j++){out[pos]=out[pos-d];pos++;}
    }
  }
  requireData(pos===size&&((bit+7)>>3)===end,"complete gzip member extent");
  requireData(crc32Data(out)===u32Data(gz,end),"full gzip CRC32");
  return {data:out,blocks,crc32:u32Data(gz,end),size};
}
function asciiData(a,p,n) {
  requireData(p>=0&&n>=0&&p+n<=a.length,"ASCII extent");
  let s="";for(let i=p;i<p+n&&a[i]!==0;i++){requireData(a[i]<128,"ASCII byte");s+=String.fromCharCode(a[i]);}return s;
}
function tarData(a) {
  const rows=new Map();let at=0,end=false;
  while(at+512<=a.length){
    const header=a.subarray(at,at+512);
    if(header.every(b=>b===0)){end=true;break;}
    let sum=0;for(let i=0;i<512;i++)sum+=i>=148&&i<156?32:header[i];
    const oct=(p,n)=>{const s=asciiData(header,p,n).trim();requireData(/^[0-7]+$/.test(s),"tar octal");return parseInt(s,8);};
    requireData(sum===oct(148,8),"tar header checksum");
    const prefix=asciiData(header,345,155),name=(prefix?prefix+"/":"")+asciiData(header,0,100),size=oct(124,12);
    requireData(asciiData(header,257,6)==="ustar"&&(header[156]===48||header[156]===0),"regular USTAR member");
    requireData(name&&!name.startsWith("/")&&!name.split("/").includes("..")&&!rows.has(name),"unique bounded tar path");
    requireData(at+512+size<=a.length,"tar member extent");
    rows.set(name,{name,size,mode:oct(100,8),bytes:a.slice(at+512,at+512+size)});
    at+=512+Math.ceil(size/512)*512;
  }
  requireData(end&&a.subarray(at).every(b=>b===0),"complete tar trailing zero blocks");
  return rows;
}
function elfDependenciesData(a) {
  const d=new DataView(a.buffer,a.byteOffset,a.byteLength);
  requireData(a.length>=64&&asciiData(a,1,3)==="ELF"&&a[0]===127&&a[4]===2&&a[5]===1,"ELF64 little endian");
  const u16=p=>d.getUint16(p,true),u32=p=>d.getUint32(p,true);
  const u64=p=>{const v=d.getBigUint64(p,true);requireData(v<=BigInt(Number.MAX_SAFE_INTEGER),"bounded ELF offset/value");return Number(v);};
  const phoff=u64(32),phsize=u16(54),phnum=u16(56),shoff=u64(40),shsize=u16(58),shnum=u16(60),namesIndex=u16(62);
  requireData(phsize===56&&shsize===64&&phoff+phsize*phnum<=a.length&&shoff+shsize*shnum<=a.length,"ELF table bounds");
  const programs=[];let interpreter=null;
  for(let i=0;i<phnum;i++){
    const p=phoff+phsize*i,row={type:u32(p),flags:u32(p+4),offset:u64(p+8),vaddr:u64(p+16),filesz:u64(p+32),memsz:u64(p+40)};
    requireData(row.offset+row.filesz<=a.length,"segment file bounds");programs.push(row);
    if(row.type===3){requireData(interpreter===null,"one interpreter");interpreter=asciiData(a,row.offset,row.filesz);}
  }
  const sections=[];
  for(let i=0;i<shnum;i++){
    const p=shoff+shsize*i,row={name_offset:u32(p),type:u32(p+4),address:u64(p+16),offset:u64(p+24),size:u64(p+32),link:u32(p+40),info:u32(p+44),entsize:u64(p+56)};
    requireData(row.type===8||row.offset+row.size<=a.length,"section file bounds");sections.push(row);
  }
  requireData(namesIndex<shnum,"section names");const names=sections[namesIndex];
  for(const s of sections)s.name=asciiData(a,names.offset+s.name_offset,names.size-s.name_offset);
  const dynamic=sections.find(s=>s.type===6);requireData(dynamic&&dynamic.link<sections.length&&dynamic.size%16===0,"dynamic table");
  const strings=sections[dynamic.link],needed=[],paths=[],tags=[];
  for(let p=dynamic.offset;p<dynamic.offset+dynamic.size;p+=16){
    const tag=u64(p),value=u64(p+8);tags.push([tag,value]);
    if(tag===1||tag===15||tag===29){
      requireData(value<strings.size,"dynamic string offset");const s=asciiData(a,strings.offset+value,strings.size-value);
      if(tag===1)needed.push(s);else paths.push({tag,value:s});
    }
  }
  const requirements=[],version=sections.find(s=>s.type===0x6ffffffe);
  if(version){
    requireData(version.link<sections.length,"version strings");const ns=sections[version.link];let p=version.offset,seen=0;
    while(p<version.offset+version.size){
      requireData(++seen<=version.info&&p+16<=version.offset+version.size,"version record extent");
      const count=u16(p+2),file=u32(p+4),aux=u32(p+8),next=u32(p+12),name=asciiData(a,ns.offset+file,ns.size-file),versions=[];
      let q=p+aux;
      for(let j=0;j<count;j++){
        requireData(q>=version.offset&&q+16<=version.offset+version.size,"version aux extent");
        const n=u32(q+8),nxt=u32(q+12);versions.push(asciiData(a,ns.offset+n,ns.size-n));
        if(j+1<count){requireData(nxt>0,"version aux successor");q+=nxt;}
      }
      requirements.push({library:name,versions});
      if(!next)break;p+=next;
    }
    requireData(seen===version.info,"all version requirement records");
  }
  return {type:u16(16),machine:u16(18),entry:u64(24),interpreter,needed,rpath_runpath:paths,version_requirements:requirements,
          section_names:sections.map(s=>s.name),program_header_count:programs.length,dynamic_tag_count:tags.length,executed:false};
}
