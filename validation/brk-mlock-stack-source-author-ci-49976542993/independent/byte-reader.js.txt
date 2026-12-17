function utf8(s){const a=[];for(const ch of s){const c=ch.codePointAt(0);if(c<128)a.push(c);else if(c<2048)a.push(192|(c>>6),128|(c&63));else if(c<65536)a.push(224|(c>>12),128|((c>>6)&63),128|(c&63));else a.push(240|(c>>18),128|((c>>12)&63),128|((c>>6)&63),128|(c&63));}return a;}
function sha256Bytes(s){const a=Array.from(s),n=a.length; a.push(128);while(a.length%64!==56)a.push(0);const bits=BigInt(n)*8n;for(let i=7;i>=0;--i)a.push(Number((bits>>BigInt(i*8))&255n));const K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];const H=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225];const R=(x,n)=>(x>>>n)|(x<<(32-n));for(let p=0;p<a.length;p+=64){const w=[];for(let i=0;i<16;i++)w[i]=((a[p+4*i]<<24)|(a[p+4*i+1]<<16)|(a[p+4*i+2]<<8)|a[p+4*i+3])>>>0;for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(R(x,7)^R(x,18)^(x>>>3))+w[i-7]+(R(y,17)^R(y,19)^(y>>>10)))>>>0;}let [a0,b,c,d,e,f,g,h]=H;for(let i=0;i<64;i++){const t1=(h+(R(e,6)^R(e,11)^R(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;const t2=((R(a0,2)^R(a0,13)^R(a0,22))+((a0&b)^(a0&c)^(b&c)))>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a0;a0=(t1+t2)>>>0;}[a0,b,c,d,e,f,g,h].forEach((x,i)=>H[i]=(H[i]+x)>>>0);}return H.map(x=>x.toString(16).padStart(8,"0")).join("");}


function requireOk(c,m){if(!c)throw Error(m);}
function base64decode(s){
 requireOk(typeof s==="string"&&s.length%4===0&&/^[A-Za-z0-9+/]*={0,2}$/.test(s),"base64 syntax");
 const abc="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", out=[];
 for(let i=0;i<s.length;i+=4){const cs=s.slice(i,i+4);const vals=[...cs].map(c=>c==="="?0:abc.indexOf(c));const v=(vals[0]<<18)|(vals[1]<<12)|(vals[2]<<6)|vals[3];out.push((v>>>16)&255);if(cs[2]!=="=")out.push((v>>>8)&255);if(cs[3]!=="=")out.push(v&255);if(cs.includes("="))requireOk(i+4===s.length,"base64 early padding");if(cs[2]==="=")requireOk(cs[3]==="="&&(vals[1]&15)===0,"base64 tail2");else if(cs[3]==="=")requireOk((vals[2]&3)===0,"base64 tail1");}
 return out;
}
function sha1Bytes(src){
 const a=Array.from(src),n=a.length;a.push(128);while(a.length%64!==56)a.push(0);
 const len=BigInt(n)*8n;for(let i=7;i>=0;i--)a.push(Number((len>>BigInt(8*i))&255n));
 let H=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];const rol=(x,n)=>(x<<n)|(x>>>(32-n));
 for(let p=0;p<a.length;p+=64){const w=[];for(let i=0;i<16;i++)w[i]=((a[p+4*i]<<24)|(a[p+4*i+1]<<16)|(a[p+4*i+2]<<8)|a[p+4*i+3])>>>0;
 for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1)>>>0;
 let [aa,b,c,d,e]=H;for(let i=0;i<80;i++){let f,k;if(i<20){f=(b&c)|(~b&d);k=0x5a827999;}else if(i<40){f=b^c^d;k=0x6ed9eba1;}else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}else {f=b^c^d;k=0xca62c1d6;}
 const t=(rol(aa,5)+f+e+k+w[i])>>>0;e=d;d=c;c=rol(b,30)>>>0;b=aa;aa=t;}
 H=[aa,b,c,d,e].map((x,i)=>(H[i]+x)>>>0);}
 return H.map(x=>x.toString(16).padStart(8,"0")).join("");
}
function identityBytes(b){return {bytes:b.length,sha256:sha256Bytes(b),git_blob:sha1Bytes([...utf8("blob "+b.length+"\0"),...b])};}
function le32(a,i){return (a[i]|a[i+1]<<8|a[i+2]<<16|a[i+3]<<24)>>>0;}
function crc32(a){let c=0xffffffff;for(const v of a){c^=v;for(let k=0;k<8;k++)c=(c>>>1)^((c&1)?0xedb88320:0);}return (c^0xffffffff)>>>0;}
function inflateRaw(a,limit){
 let bit=0,out=[];
 const bits=n=>{requireOk(bit+n<=a.length*8,"deflate truncation");let v=0;for(let j=0;j<n;j++,bit++)v|=((a[bit>>>3]>>>(bit&7))&1)<<j;return v;};
 const tree=lengths=>{const cnt=Array(16).fill(0),next=Array(16).fill(0),maps=Array.from({length:16},()=>new Map());for(const l of lengths){requireOk(l>=0&&l<=15,"code length");cnt[l]++;}let code=0;for(let n=1;n<=15;n++){code=(code+(cnt[n-1]||0))<<1;if(n===1)code=0;next[n]=code;requireOk(code+cnt[n]<=2**n,"oversubscribed Huffman");}
 for(let sym=0;sym<lengths.length;sym++){const n=lengths[sym];if(!n)continue;let c=next[n]++,rev=0;for(let j=0;j<n;j++){rev=(rev<<1)|(c&1);c>>>=1;}maps[n].set(rev,sym);}return maps;};
 const decode=t=>{let v=0;for(let n=1;n<=15;n++){v|=bits(1)<<(n-1);if(t[n].has(v))return t[n].get(v);}throw Error("unknown Huffman code");};
 const LB=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258],LE=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
 const DB=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577],DE=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
 let last=0,blocks=0;
 while(!last){requireOk(++blocks<100000,"block bound");last=bits(1);const type=bits(2);if(type===0){while(bit&7)bits(1);const n=bits(16),inv=bits(16);requireOk((n^inv)===65535,"stored inverse");for(let i=0;i<n;i++)out.push(bits(8));}
 else{requireOk(type!==3,"reserved block");let lt,dt;if(type===1){lt=tree(Array.from({length:288},(_,i)=>i<144?8:i<256?9:i<280?7:8));dt=tree(Array(32).fill(5));}
 else{const hl=bits(5)+257,hd=bits(5)+1,hc=bits(4)+4;const ord=[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15],cl=Array(19).fill(0);for(let i=0;i<hc;i++)cl[ord[i]]=bits(3);const ct=tree(cl),lens=[];
 while(lens.length<hl+hd){const x=decode(ct);if(x<16)lens.push(x);else{let v,n;if(x===16){requireOk(lens.length>0,"repeat without prior");v=lens[lens.length-1];n=bits(2)+3;}else if(x===17){v=0;n=bits(3)+3;}else if(x===18){v=0;n=bits(7)+11;}else throw Error("bad repeat");requireOk(lens.length+n<=hl+hd,"length overflow");while(n--)lens.push(v);}}
 requireOk(lens[256]!==0,"missing end");lt=tree(lens.slice(0,hl));dt=tree(lens.slice(hl));}
 while(true){const s=decode(lt);if(s<256)out.push(s);else if(s===256)break;else{requireOk(s<=285,"bad length symbol");const ix=s-257,n=LB[ix]+bits(LE[ix]),di=decode(dt);requireOk(di<30,"bad distance symbol");const dist=DB[di]+bits(DE[di]);requireOk(dist>0&&dist<=out.length,"bad distance");requireOk(out.length+n<=limit,"inflate limit");for(let k=0;k<n;k++)out.push(out[out.length-dist]);}requireOk(out.length<=limit,"inflate limit");}}
 requireOk(out.length<=limit,"inflate limit");}
 requireOk(Math.ceil(bit/8)===a.length,"deflate trailing bytes");
 while(bit<a.length*8)requireOk(bits(1)===0,"deflate nonzero final padding");
 return {bytes:out,blocks};
}
function gunzip(a,limit=10000000){
 requireOk(a.length>=18&&a[0]===31&&a[1]===139&&a[2]===8&&a[3]===0,"fixed gzip header");
 const r=inflateRaw(a.slice(10,-8),limit);requireOk(crc32(r.bytes)===le32(a,a.length-8),"gzip CRC");
 requireOk((r.bytes.length>>>0)===le32(a,a.length-4),"gzip ISIZE");return {...r,mtime:le32(a,4),os:a[9]};
}
function utf8decode(a){
 let s="";for(let i=0;i<a.length;){const c=a[i++];let cp,n,min;if(c<128){s+=String.fromCharCode(c);continue;}if(c>=194&&c<=223){cp=c&31;n=1;min=128;}else if(c>=224&&c<=239){cp=c&15;n=2;min=2048;}else if(c>=240&&c<=244){cp=c&7;n=3;min=65536;}else throw Error("invalid UTF8 lead");requireOk(i+n<=a.length,"truncated UTF8");for(let j=0;j<n;j++){const v=a[i++];requireOk((v&192)===128,"invalid UTF8 continuation");cp=(cp<<6)|(v&63);}requireOk(cp>=min&&cp<=1114111&&!(cp>=55296&&cp<=57343),"invalid UTF8 scalar");s+=String.fromCodePoint(cp);}return s;
}
function readTar(a){
 requireOk(a.length%512===0,"tar alignment");const members={},rows=[];let p=0;
 const field=(h,off,n)=>{const end=h.slice(off,off+n).indexOf(0);return String.fromCharCode(...h.slice(off,off+(end<0?n:end)));};
 const oct=(h,off,n)=>{const t=field(h,off,n).trim();requireOk(/^[0-7]+$/.test(t),"tar octal");const v=parseInt(t,8);requireOk(Number.isSafeInteger(v),"tar integer");return v;};
 while(p<a.length){const h=a.slice(p,p+512);if(h.every(x=>x===0)){requireOk(a.slice(p).every(x=>x===0)&&a.length-p>=1024,"tar trailer");break;}
 const name=field(h,0,100),pref=field(h,345,155),path=pref?pref+"/"+name:name,size=oct(h,124,12),mode=oct(h,100,8),sum=oct(h,148,8);
 requireOk(field(h,257,6)==="ustar"&&field(h,263,2)==="00","tar format");let actual=0;for(let j=0;j<512;j++)actual+=j>=148&&j<156?32:h[j];requireOk(sum===actual,"tar checksum");
 requireOk(h[156]===48||h[156]===0,"not regular");requireOk(path&&path[0]!=="/"&&!path.split("/").some(x=>!x||x==="."||x==="..")&&!path.includes("\\")&&!(path in members),"unsafe path");
 requireOk(p+512+size<=a.length,"tar content truncated");const b=a.slice(p+512,p+512+size);const pad=(512-size%512)%512;requireOk(a.slice(p+512+size,p+512+size+pad).every(x=>x===0),"tar padding");
 members[path]=b;rows.push({path,...identityBytes(b),mode,uid:oct(h,108,8),gid:oct(h,116,8),mtime:oct(h,136,12)});
 p+=512+size+pad;}
 requireOk(p<a.length,"missing tar trailer");return {members,rows,tar_bytes:a.length};
}
return {utf8,utf8decode,sha256Bytes,sha1Bytes,identityBytes,base64decode,gunzip,readTar,requireOk};
