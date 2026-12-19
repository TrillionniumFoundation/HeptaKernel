// SPDX-License-Identifier: GPL-2.0-only
// Fixed saved-data reader only. No filesystem, import, network, process,
// compiler, target, archive-member execution, or ref-writing capability.
// Pure SHA/base64 primitives are copied from the util_factory field of
// immutable control-helper bundle 3298730f2e5fb844cbc9b0d877f0c02387c53bcc.
// The gzip/DEFLATE/USTAR reader below is new; no old archiver is called.
function readFixedF12PreproofArchive(manifestText, partTexts) {
  const H = (()=>{const utf8Data=s=>Uint8Array.from(encodeURIComponent(s).replace(/%([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))),c=>c.charCodeAt(0));
const rotl=(x,n)=>(x<<n)|(x>>>(32-n)),rotr=(x,n)=>(x>>>n)|(x<<(32-n));
function padded(b){const p=new Uint8Array(Math.ceil((b.length+9)/64)*64);p.set(b);p[b.length]=128;const d=new DataView(p.buffer);d.setUint32(p.length-8,Math.floor(b.length/0x20000000),false);d.setUint32(p.length-4,(b.length*8)>>>0,false);return p;}
const hex=a=>Array.from(a,x=>(x>>>0).toString(16).padStart(8,"0")).join("");
function sha1(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]),w=new Uint32Array(80);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<80;i++)w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let[a,c,e,f,g]=h;for(let i=0;i<80;i++){let z,k;if(i<20){z=(c&e)|(~c&f);k=0x5a827999;}else if(i<40){z=c^e^f;k=0x6ed9eba1;}else if(i<60){z=(c&e)|(c&f)|(e&f);k=0x8f1bbcdc;}else{z=c^e^f;k=0xca62c1d6;}const t=(rotl(a,5)+z+g+k+w[i])>>>0;g=f;f=e;e=rotl(c,30);c=a;a=t;}const v=[a,c,e,f,g];for(let i=0;i<5;i++)h[i]=(h[i]+v[i])>>>0;}return hex(h);}
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]),w=new Uint32Array(64);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<64;i++){let a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(rotr(a,7)^rotr(a,18)^(a>>>3))+w[i-7]+(rotr(b,17)^rotr(b,19)^(b>>>10)))>>>0;}let[a,b,c,e,f,g,i,j]=h;for(let n=0;n<64;n++){const t=(j+(rotr(f,6)^rotr(f,11)^rotr(f,25))+((f&g)^(~f&i))+K[n]+w[n])>>>0,u=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;j=i;i=g;g=f;f=(e+t)>>>0;e=c;c=b;b=a;a=(t+u)>>>0;}const z=[a,b,c,e,f,g,i,j];for(let n=0;n<8;n++)h[n]=(h[n]+z[n])>>>0;}return hex(h);}
function identityData(b){b=Uint8Array.from(b);const prefix=utf8Data("blob "+b.length+"\0"),whole=new Uint8Array(prefix.length+b.length);whole.set(prefix);whole.set(b,prefix.length);return{bytes:b.length,sha256:sha256(b),git_blob:sha1(whole)};}
const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function encode64Data(b){let out="";for(let i=0;i<b.length;i+=3){const v=(b[i]<<16)|((b[i+1]||0)<<8)|(b[i+2]||0);out+=alphabet[(v>>>18)&63]+alphabet[(v>>>12)&63]+(i+1<b.length?alphabet[(v>>>6)&63]:"=")+(i+2<b.length?alphabet[v&63]:"=");}return out;}
function decode64Data(s){s=s.replace(/\s/g,"");if(s.length%4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("Invalid base64");const out=[];for(let i=0;i<s.length;i+=4){const v=(alphabet.indexOf(s[i])<<18)|(alphabet.indexOf(s[i+1])<<12)|((s[i+2]==="="?0:alphabet.indexOf(s[i+2]))<<6)|(s[i+3]==="="?0:alphabet.indexOf(s[i+3]));out.push((v>>>16)&255);if(s[i+2]!=="=")out.push((v>>>8)&255);if(s[i+3]!=="=")out.push(v&255);}const b=Uint8Array.from(out);if(encode64Data(b)!==s)throw Error("Noncanonical base64");return b;}
return{identityData,utf8Data,encode64Data,decode64Data};})();
  const START = Date.now(), MAX_MILLISECONDS = 45000;
  const EXACT = {
    manifest_git_blob: "704e104477fa74be5697cbfb3891610ede5c9736",
    manifest_bytes: 14990, gzip_bytes: 538011, tar_bytes: 10629120,
    gzip_sha256: "95730840622a9e67f986c9f4d94818bd62a5507c60e878ba3f2374a74cd2deae",
    gzip_git_blob: "58bf0180423b6733d14768452a2a23bce91e6b38",
    tar_sha256: "23d8ee01c19252bb70e53476042b5a6ba9d4daf80bc093a7bb11ca0a158a86bb",
    tar_git_blob: "d358dc77c2d0fb5384d5c96f5449de6cfd1211ca",
    target_name: "data-01/f12-pre-atomic-proof-result.json",
    target_bytes: 3831708,
    target_sha256: "42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe",
    target_git_blob: "5aa552d0407f5ffc3aa12d108b6d393dceac3c9f",
    members: 38, parts: 11, total_member_bytes: 10596687
  };
  function need(ok, reason) { if (!ok) throw Error(reason); }
  function budget() { need(Date.now() - START <= MAX_MILLISECONDS, "saved-data time budget"); }
  function ident(bytes) { budget(); return H.identityData(bytes); }
  function triple(value) { return {bytes:value.bytes, sha256:value.sha256, git_blob:value.git_blob}; }
  function sameIdentity(a,b,label) {
    need(a.bytes===b.bytes && a.sha256===b.sha256 && a.git_blob===b.git_blob, label);
  }
  function ascii(bytes) {
    let out="";
    for(let start=0;start<bytes.length;start+=8192) {
      budget();const part=bytes.subarray(start,Math.min(start+8192,bytes.length));
      for(const byte of part) need(byte<128,"fixed ASCII text");
      out+=String.fromCharCode(...part);
    }
    return out;
  }
  function zero(bytes,start,end,label) {
    need(start>=0&&end>=start&&end<=bytes.length,label+" bounds");
    for(let i=start;i<end;i++) { if((i&65535)===0)budget();need(bytes[i]===0,label); }
  }
  function canonicalBase64(text) {
    need(typeof text==="string" && text.length<=65537 && text.endsWith("\n")
         && text.indexOf("\n")===text.length-1,"one bounded canonical base64 line");
    const s=text.slice(0,-1), alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    need(s.length>0 && s.length%4===0,"base64 quartet length");
    const padding=s.endsWith("==")?2:s.endsWith("=")?1:0;
    const out=new Uint8Array(s.length/4*3-padding);
    let cursor=0;
    for(let i=0;i<s.length;i+=4) {
      const last=i+4===s.length;
      const a=alphabet.indexOf(s[i]), b=alphabet.indexOf(s[i+1]);
      const c=s[i+2]==="="?0:alphabet.indexOf(s[i+2]);
      const d=s[i+3]==="="?0:alphabet.indexOf(s[i+3]);
      need(a>=0&&b>=0&&c>=0&&d>=0,"base64 alphabet");
      need(!s.slice(i,i+4).includes("=")||last,"padding only at line end");
      need(s[i+2]!=="="||s[i+3]==="=","canonical double padding");
      if(last&&padding===2)need((b&15)===0,"canonical unused four bits");
      if(last&&padding===1)need((c&3)===0,"canonical unused two bits");
      const value=(a<<18)|(b<<12)|(c<<6)|d;
      out[cursor++]=(value>>>16)&255;
      if(cursor<out.length)out[cursor++]=(value>>>8)&255;
      if(cursor<out.length)out[cursor++]=value&255;
    }
    need(cursor===out.length,"base64 complete output");return out;
  }
  function huffman(lengths,kind,allowEmpty=false) {
    need(lengths.length<=320,"Huffman symbol bound");
    const count=new Int32Array(16);let symbols=0,max=0;
    for(const length of lengths) {
      need(Number.isInteger(length)&&length>=0&&length<=15,"Huffman length");
      if(length) {count[length]++;symbols++;max=Math.max(max,length);}
    }
    if(symbols===0) {need(allowEmpty,"nonempty Huffman alphabet");return {nodes:[],max:0};}
    let left=1;
    for(let n=1;n<=15;n++) {left=left*2-count[n];need(left>=0,"oversubscribed Huffman code");}
    need(left===0 || (kind!=="code-length"&&symbols===1&&max===1),"complete Huffman tree or one-bit single symbol");
    const next=new Int32Array(16);let code=0;
    for(let n=1;n<=15;n++) {code=(code+count[n-1])*2;next[n]=code;}
    const nodes=[[-1,-1,-1]];
    for(let symbol=0;symbol<lengths.length;symbol++) {
      const length=lengths[symbol];if(!length)continue;
      const bits=next[length]++;let node=0;
      // DEFLATE packs a Huffman code's most significant bit first.
      for(let n=length-1;n>=0;n--) {
        need(nodes[node][2]===-1,"no Huffman leaf prefix");
        const bit=(bits>>>n)&1;
        if(nodes[node][bit]===-1) {nodes[node][bit]=nodes.length;nodes.push([-1,-1,-1]);}
        node=nodes[node][bit];
      }
      need(nodes[node][0]===-1&&nodes[node][1]===-1&&nodes[node][2]===-1,"unique Huffman leaf");
      nodes[node][2]=symbol;
    }
    need(nodes.length<=640,"bounded Huffman nodes");return {nodes,max};
  }

  function inflateSingleGzip(gzip) {
    need(gzip.length===EXACT.gzip_bytes,"one exact gzip input size");
    need(gzip[0]===31&&gzip[1]===139&&gzip[2]===8&&gzip[3]===0,
         "one gzip DEFLATE member without optional header fields");
    zero(gzip,4,8,"fixed zero gzip mtime");
    need(gzip[8]===2,"fixed maximum-compression hint");
    const trailer=gzip.length-8, endBit=trailer*8;
    const dv=new DataView(gzip.buffer,gzip.byteOffset,gzip.byteLength);
    need(dv.getUint32(trailer+4,true)===EXACT.tar_bytes,"gzip ISIZE before allocation");
    const output=new Uint8Array(EXACT.tar_bytes);
    let position=0,bit=80,blocks=0,symbols=0,copies=0;
    function bits(count) {
      need(Number.isInteger(count)&&count>=0&&count<=16&&bit+count<=endBit,"bounded DEFLATE bit read");
      let value=0;
      for(let i=0;i<count;i++,bit++)value|=((gzip[bit>>>3]>>>(bit&7))&1)<<i;
      return value;
    }
    function decode(tree) {
      need(tree.nodes.length>0,"distance tree required for a match");
      let node=0;
      for(let depth=0;depth<=tree.max;depth++) {
        const leaf=tree.nodes[node][2];if(leaf>=0)return leaf;
        need(depth<tree.max,"Huffman bounded depth");
        node=tree.nodes[node][bits(1)];need(node>=0,"present Huffman edge");
      }
      throw Error("Huffman termination");
    }
    const fixedLengths=Array.from({length:288},(_,i)=>i<144?8:i<256?9:i<280?7:8);
    const fixedLiteral=huffman(fixedLengths,"literal"),fixedDistance=huffman(Array(32).fill(5),"distance");
    const codeOrder=[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
    const lengthBase=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    const lengthExtra=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    const distanceBase=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    const distanceExtra=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
    let last=0;
    do {
      budget();need(++blocks<=4096,"DEFLATE block budget");
      last=bits(1);const type=bits(2);
      need(type!==3,"reserved DEFLATE block type");
      if(type===0) {
        bit=Math.ceil(bit/8)*8;
        const length=bits(16),inverse=bits(16);
        need((length^inverse)===65535,"stored-block complement");
        need(bit+length*8<=endBit&&position+length<=output.length,"stored-block bounds");
        output.set(gzip.subarray(bit/8,bit/8+length),position);
        position+=length;bit+=length*8;continue;
      }
      let literal=fixedLiteral,distance=fixedDistance;
      if(type===2) {
        const literalCount=bits(5)+257,distanceCount=bits(5)+1,codeCount=bits(4)+4;
        need(literalCount<=286&&distanceCount<=32&&codeCount<=19,"dynamic alphabet dimensions");
        const codeLengths=Array(19).fill(0);
        for(let i=0;i<codeCount;i++)codeLengths[codeOrder[i]]=bits(3);
        const codeTree=huffman(codeLengths,"code-length"),lengths=[];
        while(lengths.length<literalCount+distanceCount) {
          const value=decode(codeTree);
          if(value<=15)lengths.push(value);
          else {
            need(value<=18,"code-length symbol");
            let amount,repeat=0;
            if(value===16) {
              need(lengths.length>0,"repeat has a preceding code length");
              amount=bits(2)+3;repeat=lengths[lengths.length-1];
            } else amount=value===17?bits(3)+3:bits(7)+11;
            need(lengths.length+amount<=literalCount+distanceCount,"code-length repeat bound");
            for(let i=0;i<amount;i++)lengths.push(repeat);
          }
        }
        const ll=lengths.slice(0,literalCount),dd=lengths.slice(literalCount);
        need(ll[256]>0,"end-of-block code present");
        literal=huffman(ll,"literal");distance=huffman(dd,"distance",true);
      }
      while(true) {
        if((symbols&65535)===0)budget();
        need(++symbols<=EXACT.tar_bytes*2+4096,"DEFLATE symbol budget");
        const value=decode(literal);
        if(value<256) {need(position<output.length,"literal output bound");output[position++]=value;}
        else if(value===256)break;
        else {
          need(value>=257&&value<=285,"valid length symbol");
          const index=value-257,length=lengthBase[index]+bits(lengthExtra[index]);
          const ds=decode(distance);need(ds>=0&&ds<30,"valid distance symbol");
          const offset=distanceBase[ds]+bits(distanceExtra[ds]);
          need(offset>=1&&offset<=32768&&offset<=position&&position+length<=output.length,"bounded existing sliding-window match");
          // Bytewise copy is required for overlapping LZ77 repetitions.
          for(let i=0;i<length;i++){output[position]=output[position-offset];position++;}
          copies++;
        }
      }
    } while(!last);
    need(position===EXACT.tar_bytes,"complete exact decompressed length");
    need(Math.ceil(bit/8)===trailer,"no concatenated member or trailing DEFLATE bytes");
    const crcTable=new Uint32Array(256);
    for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=(c&1)?0xedb88320^(c>>>1):c>>>1;crcTable[n]=c>>>0;}
    let crc=0xffffffff;
    for(let i=0;i<output.length;i++) {if((i&65535)===0)budget();crc=crcTable[(crc^output[i])&255]^(crc>>>8);}
    crc=(crc^0xffffffff)>>>0;
    need(crc===dv.getUint32(trailer,true),"whole gzip CRC32");
    return {bytes:output,details:{blocks,decoded_symbols:symbols,LZ77_copies:copies,
      final_bit_offset:bit,trailer_byte_offset:trailer,CRC32:crc.toString(16).padStart(8,"0"),
      single_member:true,ISIZE:output.length}};
  }

  function readAllUSTAR(tar,manifest) {
    need(tar.length===EXACT.tar_bytes && tar.length%10240===0,"fixed complete USTAR record length");
    let at=0,total=0,target=null;const seen=new Set(),rows=[];
    function nameField(header,start,length) {
      const field=header.subarray(start,start+length),end=field.indexOf(0);
      need(end>=0,"terminated fixed USTAR name");
      zero(field,end,field.length,"zero name padding");return ascii(field.subarray(0,end));
    }
    function octal(header,start,length) {
      const text=ascii(header.subarray(start,start+length)).replace(/\0/g," ").trim();
      need(text===""||/^[0-7]+$/.test(text),"ordinary ASCII octal field");
      const value=text===""?0:parseInt(text,8);
      need(Number.isSafeInteger(value)&&value>=0,"bounded octal value");return value;
    }
    for(let index=0;index<EXACT.members;index++) {
      budget();need(at+512<=tar.length,"complete next USTAR header");
      const header=tar.subarray(at,at+512),spec=manifest.members[index];
      let sum=0;
      for(let i=0;i<512;i++)sum+=(i>=148&&i<156)?32:header[i];
      need(sum===octal(header,148,8),"whole unsigned USTAR header checksum");
      const name=nameField(header,0,100);
      need(name===spec.archive_member&&!seen.has(name),"exact ordered unique member");
      need(name.length>0&&!name.startsWith("/")&&!name.includes("\\")
           &&name.split("/").every(p=>p!==""&&p!=="."&&p!==".."),"relative normalized member name");
      seen.add(name);
      need(header[156]===48,"regular member only; no links, directories, extensions or devices");
      zero(header,157,257,"no link target");
      need(ascii(header.subarray(257,263))==="ustar\0"
           &&ascii(header.subarray(263,265))==="00","exact USTAR magic and version");
      zero(header,265,329,"no user/group names");
      need(octal(header,329,8)===0&&octal(header,337,8)===0,"no device numbers");
      zero(header,345,512,"no prefix or reserved header data");
      const size=octal(header,124,12);
      need(size===spec.bytes&&size<=4*1024*1024
           &&octal(header,100,8)===384&&spec.archive_mode==="0600"
           &&octal(header,108,8)===0&&octal(header,116,8)===0&&octal(header,136,12)===0,
           "fixed member size, mode, ownership and time");
      const start=at+512,end=start+size,next=start+Math.ceil(size/512)*512;
      need(next<=tar.length,"complete member and padding bounds");
      const body=tar.subarray(start,end),id=ident(body);
      sameIdentity(id,triple(spec),"whole member identity: "+name);
      zero(tar,end,next,"zero member payload padding");
      rows.push({archive_member:name,header_offset:at,data_offset:start,...id,archive_mode:"0600"});
      total+=size;at=next;
      if(name===EXACT.target_name){need(target===null,"one selected target");target=body;}
    }
    need(total===EXACT.total_member_bytes&&manifest.uncompressed_member_bytes===total,"all member bytes");
    need(tar.length-at>=1024,"two complete end-of-archive blocks");
    zero(tar,at,tar.length,"two EOF blocks and complete zero record padding");
    need(target!==null,"selected result member present");
    return {target,rows,total,EOF_start:at,EOF_and_record_padding_bytes:tar.length-at};
  }

  need(typeof manifestText==="string"&&manifestText.length<=20000,"bounded original manifest text");
  const manifestIdentity=ident(H.utf8Data(manifestText));
  need(manifestIdentity.bytes===EXACT.manifest_bytes
       &&manifestIdentity.git_blob===EXACT.manifest_git_blob,"fixed entire manifest Git identity");
  const manifest=JSON.parse(manifestText);
  need(manifest.schema==="heptakernel.ready-f12-pre-atomic-data-custody.v1"
       &&manifest.status==="FULL_SAVED_DATA_ARCHIVE_AND_ALL_MEMBER_READBACK_PASS"
       &&manifest.files===EXACT.members&&manifest.members.length===EXACT.members
       &&manifest.parts.length===EXACT.parts,"fixed manifest structure");
  sameIdentity(triple(manifest.gzip),{bytes:EXACT.gzip_bytes,sha256:EXACT.gzip_sha256,git_blob:EXACT.gzip_git_blob},"fixed gzip pin");
  sameIdentity(triple(manifest.raw_tar),{bytes:EXACT.tar_bytes,sha256:EXACT.tar_sha256,git_blob:EXACT.tar_git_blob},"fixed tar pin");
  need(Array.isArray(partTexts)&&partTexts.length===EXACT.parts,"exact original base64 part count");
  const compressed=new Uint8Array(EXACT.gzip_bytes),partIdentities=[];let cursor=0;
  for(let i=0;i<EXACT.parts;i++) {
    budget();const spec=manifest.parts[i],text=partTexts[i];
    need(typeof text==="string"&&text.length<=65537
         &&spec.path==="original-data.tar.gz.part-"+String(i+1).padStart(4,"0")+".b64","ordered fixed parts");
    const id=ident(H.utf8Data(text));sameIdentity(id,triple(spec),"whole original base64 part");
    if(i+1<EXACT.parts)need(!text.includes("="),"no interior base64 padding");
    const part=canonicalBase64(text);
    need(cursor+part.length<=compressed.length,"bounded joined gzip size");
    compressed.set(part,cursor);cursor+=part.length;
    partIdentities.push({path:spec.path,...id,decoded_bytes:part.length});
  }
  need(cursor===compressed.length,"all compressed bytes present");
  const gzipIdentity=ident(compressed);sameIdentity(gzipIdentity,triple(manifest.gzip),"whole joined gzip identity before decode");
  const decoded=inflateSingleGzip(compressed),tarIdentity=ident(decoded.bytes);
  sameIdentity(tarIdentity,triple(manifest.raw_tar),"whole decoded tar identity");
  const archive=readAllUSTAR(decoded.bytes,manifest),targetIdentity=ident(archive.target);
  sameIdentity(targetIdentity,{bytes:EXACT.target_bytes,sha256:EXACT.target_sha256,git_blob:EXACT.target_git_blob},"whole selected original proof JSON identity");
  const targetText=ascii(archive.target);
  budget();
  return {
    report:{
      schema:"heptakernel.fixed-f12-preproof-archive-read.v1",
      status:"COMPLETE_GZIP_USTAR_AND_ALL_MEMBER_IDENTITIES_PASS",
      original_manifest:manifestIdentity,original_parts:partIdentities,
      gzip:gzipIdentity,DEFLATE:decoded.details,raw_tar:tarIdentity,
      members:archive.rows,complete_member_count:archive.rows.length,
      total_member_bytes:archive.total,EOF_start:archive.EOF_start,
      EOF_and_record_padding_bytes:archive.EOF_and_record_padding_bytes,
      selected_member:EXACT.target_name,selected_identity:targetIdentity,
      selected_text_encoding:"ASCII",complete_member_code_executions:0,
      scope:{new_saved_data_read_only:true,files_written:0,archive_filesystem_extractions:0,
        old_project_methods:0,proof_or_decoder_calls:0,compiler_calls:0,
        target_loads_or_calls:0,guest_calls:0,ref_writes:0}
    },
    target_text:targetText
  };
}
