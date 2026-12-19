"use strict";
/* New independent saved-data reviewer. No author import/call, filesystem,
   subprocess, decoder execution, instruction execution, or ref mutation.
   Every instruction length and rich ordinary operand record is a fixed saved
   decoder input. This reader checks their whole identities, byte attachment,
   narrow raw control arithmetic, and all published mapping records.
   It does not repeat match discovery, prove ISA semantics, or prove wrappers. */
const TEXT_PINS = {
  "report": {
    "bytes": 4450091,
    "sha256": "6cf7cfb4818c9da0b799cf6d804df6e405b526236f7f3b497e705e2d58c0d683",
    "git_blob": "774ad072cca7f53d0fffa751cd294ab03e479e87"
  },
  "original": {
    "bytes": 8624,
    "sha256": "a424c348c6160e0ff24d33accab7b271a5995a86b1153b984371ef771647c5a0",
    "git_blob": "bdb01e0926e46b4d40fc256829130b453377fd3f"
  },
  "projection": {
    "bytes": 119640,
    "sha256": "e3414a872819ed3fe776555b13c84b1b0f5fba8e253fedba5724740715339ea7",
    "git_blob": "faacb240cce40ffb7aee4d7d727dc958098e69a5"
  },
  "manifest": {
    "bytes": 25569,
    "sha256": "59bcc1ce9fa8b2eb95860c9c2c25d1bd6a2ef170ebcfe8d637efd502b8b5c307",
    "git_blob": "038b36947e39e293febb8335fa3e3467dbbe1a65"
  },
  "recipe": {
    "bytes": 24426,
    "sha256": "a832d371886c11aa1c0efc642d866e153b37dc91b18b6c3c69f77f3280c6a16d",
    "git_blob": "e4966d3af8a7b35bdfb2a422de569f8a8f0aaffb"
  },
  "method": {
    "bytes": 97400,
    "sha256": "65102a99bc3e1c301491ed4aef912236586b1c65adb52c305606a884f34b5a67",
    "git_blob": "2aad5b3b72c2b5f8e05e8b270b1926a9658fa7e1"
  },
  "gate": {
    "bytes": 5173,
    "sha256": "f0049256cf145c4943cb2c916af58347a30fa4bb9ae9466c65a857bfa6a05ab8",
    "git_blob": "d33ba005c4ab09d4405c13d261807d5a59b3ca7c"
  },
  "prep_report": {
    "bytes": 141273,
    "sha256": "24f4e56df8230f941b0f24ae2f15633a5d3d0f874b46e838ff12bc16d2361cf6",
    "git_blob": "223de56821a70a4adea61789efd033ca70594658"
  },
  "stdout": {
    "bytes": 639,
    "sha256": "1c319f372bacf11ca53de80ca42811cbb9e968fcf4609e46cd2f5f1fee2fc4c3",
    "git_blob": "6b9dcaaa06cd608ae19cac615598fca0dc24b269"
  },
  "stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "begin": {
    "bytes": 19765,
    "sha256": "f5a18f052397b73305342d1c95db46c213e0a5d1b2663098b5085b6f6600144b",
    "git_blob": "237fd0d5b22daa09fe7ffe5416e112163cf3cdb8"
  },
  "source_dispatch_compose": {
    "bytes": 76578,
    "sha256": "a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605",
    "git_blob": "7dfb73ff5862e8bb52743274820b8af36625cbf5"
  },
  "source_dispatch_failstop": {
    "bytes": 80612,
    "sha256": "e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9",
    "git_blob": "ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6"
  },
  "source_frame_content": {
    "bytes": 86275,
    "sha256": "0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6",
    "git_blob": "a8d56c45715cb26af2b03441f41029177bcaabbe"
  },
  "source_idle_compensation": {
    "bytes": 8458,
    "sha256": "8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f",
    "git_blob": "8ddaf43736f244d94782661d044a41f78b887597"
  },
  "source_reserved_compensation": {
    "bytes": 13279,
    "sha256": "9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42",
    "git_blob": "574d30f973e47ae6a3259e565b92ab99b2b45c82"
  },
  "source_restore_select": {
    "bytes": 84120,
    "sha256": "2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e",
    "git_blob": "c9e3482dabcacd92167bebcd34f6fc90fe4f256f"
  },
  "source_rollback_compose": {
    "bytes": 39522,
    "sha256": "5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5",
    "git_blob": "e014856779b4f36a557de5aa940eb79acdb76fba"
  },
  "source_stack_bounded_dispatch": {
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "source_terminal_dispatch": {
    "bytes": 79715,
    "sha256": "c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a",
    "git_blob": "6b681b7140dccdf55313889c8a217e722f76010d"
  },
  "inventory": {
    "bytes": 71822,
    "sha256": "770e50b59dd5fe308fc37e524f7a87f2dc1930f05e15da7157cac4bfaaa8b00f",
    "git_blob": "2d42c34b71ddc533a0977841dd1bdee266e5dad2"
  },
  "archive_manifest": {
    "bytes": 46062,
    "sha256": "0d889dbda86471e72a8671a0be29424b4d3888c6ec5d22472e44fe3581eed595",
    "git_blob": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e"
  },
  "f10_decoder": {
    "bytes": 1528942,
    "sha256": "210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",
    "git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
  },
  "f11_decoder": {
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "prefix_decoder": {
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "f12_suffix_decoder": {
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "helper_decoder": {
    "bytes": 788972,
    "sha256": "4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",
    "git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"
  },
  "composition": {
    "bytes": 691689,
    "sha256": "56a808d63a21a46e5b5a827b35d2034849ee36d1d291bea167a3e97565b38ee3",
    "git_blob": "0163d582c8250b043c70cc1c7c9c393d8925147c"
  },
  "composition_original": {
    "bytes": 7002,
    "sha256": "c654067cb566432c2295aa01608df16a1a5cfbac9d3aafbef1418dd9fd57eefd",
    "git_blob": "e8c18dac3eb332e6c0ebded496e69e8561aafe8b"
  },
  "composition_observer": {
    "bytes": 79177,
    "sha256": "5943527bc41af100033eae501be290bede97b4c13afb196ca31c147de4707464",
    "git_blob": "9ec98782eb8ad7fe8a3b523337d7a7238a957e07"
  },
  "composition_stdout": {
    "bytes": 696,
    "sha256": "5e6ae46cdd4ebcde985e8b3bc8ff7a59d936aeba35ec0459c9483d3c359c3ac4",
    "git_blob": "e2ff8d9d1817758e5adef90ed2a2cf7fce8929f8"
  },
  "empty_stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "object_table": {
    "bytes": 21708,
    "sha256": "c00ca016fc1f6b075527bb4e79559b6ba5f0894c10e1076b4f8ca45f8503b6d9",
    "git_blob": "3048d8cf6c03fa19575f60bb1dedd97a39c1383e"
  }
};
const OBJECT_PINS = {
  "object_dispatch_compose": {
    "bytes": 66248,
    "git_blob": "dbb8d075d7c962a9d92c776471139664b527429e",
    "sha256": "9444c830e48e076a622bdcbd810b785971d7a57b2ed89ebf6f38d47cfbd13f98"
  },
  "object_dispatch_failstop": {
    "bytes": 69192,
    "git_blob": "beeeb17d391aac24371acab15c516d00fd8d48aa",
    "sha256": "954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff"
  },
  "object_frame_content": {
    "bytes": 73656,
    "git_blob": "341db744f5176e2455e7fc8ceb3647c8b29b0cc3",
    "sha256": "034b3bcb80f2033629b913987b9433f1a9bdb1d6b691b38bdd8485c58959f803"
  },
  "object_idle_compensation": {
    "bytes": 7808,
    "git_blob": "1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6",
    "sha256": "9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627"
  },
  "object_reserved_compensation": {
    "bytes": 12280,
    "git_blob": "05c67498e3e06cdad1e5ef929b7442f60e614c0b",
    "sha256": "2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5"
  },
  "object_restore_select": {
    "bytes": 72256,
    "git_blob": "c782c962869f30f7ac215d8603dff5128c61bd2d",
    "sha256": "4c91ae4ebe35c2ee13db707411412c22de08460823e2caf24cd7dcb2a663d64b"
  },
  "object_rollback_compose": {
    "bytes": 33224,
    "git_blob": "d7c7e7c75b70e36e57d93a25c3463620d51559b7",
    "sha256": "8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a"
  },
  "object_stack_bounded_dispatch": {
    "bytes": 73120,
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469"
  },
  "object_terminal_dispatch": {
    "bytes": 68512,
    "git_blob": "ac91ad196c94de40d7d221d5d9171cfc056a1ff6",
    "sha256": "87a82c6a05d293be30f5d97e506042da8336a28cf2e9c614cdb75c523756e385"
  }
};
const FN = Object.freeze({
 f10:{start:25073,end:27612,rows:400,frame:1808},
 f11:{start:18083,end:20002,rows:334,frame:1712},
 f12:{start:22013,end:25073,rows:505,frame:2224},
 f38:{start:70373,end:71924,rows:255,frame:1376},
 f39:{start:71924,end:72371,rows:73,frame:800}
});
const CALLS = Object.freeze([
 {at:27047,caller:"f10",callee:"f38",target:70373},
 {at:27404,caller:"f10",callee:"f11",target:18083},
 {at:27530,caller:"f10",callee:"f12",target:22013},
 {at:23659,caller:"f12",callee:"f38",target:70373},
 {at:71764,caller:"f38",callee:"f39",target:71924}
]);
const MODULES = Object.freeze([
 "dispatch_compose","dispatch_failstop","frame_content","idle_compensation",
 "reserved_compensation","restore_select","rollback_compose",
 "stack_bounded_dispatch","terminal_dispatch"
]);
const TOTALS = Object.freeze({RET_sites:111,UD2_sites:146,calls:42,edges:13755,
 instructions:13369,mapped_function_bytes:81186,private_functions:43});
const PENDING="PENDING_SOURCE_ABI_CONTROL_AND_CALLER_BINDING";
const HEADER="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n";
function need(ok,where){if(!ok)throw Error("SavedReviewRefusal: "+where);}
function small(x,lo,hi,where){need(Number.isSafeInteger(x)&&x>=lo&&x<=hi,where);return x;}
function trio(x){need(x&&typeof x==="object","trio object");return {bytes:small(x.bytes,0,33554432,"trio bytes"),sha256:x.sha256,git_blob:x.git_blob};}
function same(a,b,where){need(canonical(a)===canonical(b),where);}
function keys(o,k,where){same(Object.keys(o).sort(),k.slice().sort(),where);}
function asciiQuote(s){return JSON.stringify(s).replace(/[^\x00-\x7f]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));}
function canonical(x){
 if(x===null)return "null";
 if(typeof x==="string")return asciiQuote(x);
 if(typeof x==="boolean")return x?"true":"false";
 if(typeof x==="number"){need(Number.isSafeInteger(x),"canonical finite integer");return String(x);}
 if(Array.isArray(x))return "["+x.map(canonical).join(",")+"]";
 need(x&&typeof x==="object","canonical type");
 if(Object.hasOwn(x,"$exact_integer")){keys(x,["$exact_integer"],"integer token");need(/^-?(?:0|[1-9][0-9]*)$/.test(x.$exact_integer),"integer token grammar");return x.$exact_integer;}
 if(Object.hasOwn(x,"$metadata_decimal")){keys(x,["$metadata_decimal"],"decimal token");need(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/.test(x.$metadata_decimal),"decimal token grammar");return x.$metadata_decimal;}
 return "{"+Object.keys(x).sort().map(k=>asciiQuote(k)+":"+canonical(x[k])).join(",")+"}";
}
function parseExact(text) {
 let i=0; const need=(v,m)=>{if(!v)throw Error("JSON "+m+" at "+i)};
 function ws(){while(i<text.length&&/[ \n\r\t]/.test(text[i]))i++}
 function str(){let st=i++;while(i<text.length){const c=text[i++];if(c==='"')return JSON.parse(text.slice(st,i));if(c==='\\')i++;}throw Error("JSON unterminated string")}
 function val(){ws();const c=text[i];if(c==='"')return str();if(c==='{'){i++;let o=Object.create(null);ws();if(text[i]==='}'){i++;return o}for(;;){ws();need(text[i]==='"',"object key");const k=str();need(!Object.hasOwn(o,k),"duplicate key");need(k!=="$exact_integer"&&k!=="$metadata_decimal","reserved key");ws();need(text[i++]===':',"colon");o[k]=val();ws();if(text[i]==='}'){i++;return o}need(text[i++]===',',"comma")}}
 if(c==='['){i++;const a=[];ws();if(text[i]===']'){i++;return a}for(;;){a.push(val());ws();if(text[i]===']'){i++;return a}need(text[i++]===',',"array comma")}}
 for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.startsWith(word,i)){i+=word.length;return v}
 const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i));need(m,"value");i+=m[0].length;need(m[0].length<=64,"number length");
 if(/[.eE]/.test(m[0]))return {$metadata_decimal:m[0]};
 const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):{$exact_integer:m[0]};
 }
 const r=val();ws();need(i===text.length,"trailing data");return r;
}
function decodeBase64(s) {
  const a="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if(typeof s!=="string"||s.length%4!==0||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("base64 shape");
  const out=[];
  for(let i=0;i<s.length;i+=4){
    const x=a.indexOf(s[i]),y=a.indexOf(s[i+1]),z=s[i+2]==="="?0:a.indexOf(s[i+2]),w=s[i+3]==="="?0:a.indexOf(s[i+3]);
    if(s[i+2]==="="&&(y&15)!==0||s[i+3]==="="&&s[i+2]!=="="&&(z&3)!==0)throw Error("noncanonical base64 padding");
    out.push((x<<2)|(y>>4));
    if(s[i+2]!=="=")out.push(((y&15)<<4)|(z>>2));
    if(s[i+3]!=="=")out.push(((z&3)<<6)|w);
  }
  return out;
}
function hex(bytes){return bytes.map(x=>x.toString(16).padStart(2,"0")).join("");}
function unhex(s){need(typeof s==="string"&&s.length>0&&s.length<=30&&s.length%2===0&&/^[0-9a-f]+$/.test(s),"instruction raw hex");const b=[];for(let i=0;i<s.length;i+=2)b.push(parseInt(s.slice(i,i+2),16));return b;}
function binaryIdentity(b,H){return {bytes:b.length,sha256:H.sha256(b),git_blob:H.sha1(H.utf8("blob "+b.length+"\0").concat(b))};}
function u(b,o,n){small(o,0,b.length,"u offset");small(n,1,8,"u bytes");need(o+n<=b.length,"u bounds");let x=0n;for(let i=n-1;i>=0;i--)x=(x<<8n)|BigInt(b[o+i]);need(x<=9007199254740991n,"ELF bounded field");return Number(x);}
function signed(b,o,n){let x=0;for(let i=n-1;i>=0;i--)x=x*256+b[o+i];return x>=2**(8*n-1)?x-2**(8*n):x;}
function equalBytes(a,b,where){need(a.length===b.length&&a.every((v,i)=>v===b[i]),where);}
function rawFlow(b,at){
 const next=at+b.length;let kind="fallthrough",target=null,fallthrough=next,trap=null,mnemonic=null;
 if(b.length===5&&(b[0]===0xe8||b[0]===0xe9)){kind=b[0]===0xe8?"direct_call":"direct_jump";mnemonic=b[0]===0xe8?"call":"jmp";target=next+signed(b,1,4);if(kind==="direct_jump")fallthrough=null;}
 else if(b.length===6&&b[0]===0x0f&&b[1]===0x84){kind="conditional_branch";mnemonic="je";target=next+signed(b,2,4);}
 else if(b.length===2&&(b[0]===0x72||b[0]===0x74)){kind="conditional_branch";mnemonic=b[0]===0x72?"jb":"je";target=next+signed(b,1,1);}
 else if(b.length===1&&b[0]===0xc3){kind="return";mnemonic="ret";fallthrough=null;}
 else if(b.length===2&&b[0]===0x0f&&b[1]===0x0b){kind="trap";mnemonic="ud2";fallthrough=null;trap="#UD";}
 else need(![0xe8,0xe9,0xeb,0xc2,0xc3,0xca,0xcb].includes(b[0])&&!(b[0]>=0x70&&b[0]<=0x7f)&&!(b[0]===0x0f&&b[1]>=0x80&&b[1]<=0x8f)&&!(b[0]===0x0f&&b[1]===0x0b),"unsupported control bytes");
 return {control:{call_fallthrough_requires_normal_return:kind==="direct_call",fallthrough,kind,target,trap},mnemonic};
}
function flowEdges(fn,at,c){
 const edge=(kind,to)=>({from:at,function:fn,kind,to});
 switch(c.kind){
  case "fallthrough":return [edge("fallthrough",c.fallthrough)];
  case "conditional_branch":return [edge("conditional_branch",c.target),edge("fallthrough",c.fallthrough)];
  case "direct_jump":return [edge("direct_jump",c.target)];
  case "direct_call":return [edge("direct_call",c.target),edge("normal_call_return_continuation",c.fallthrough)];
  case "return":return [edge("return","return_to_caller")];
  case "trap":return [edge("trap","#UD")];
  default:throw Error("closed flow kind");
 }
}


function elfData(b,summary,spec,H){
 need(b.length<=1048576,"ELF cap");
 equalBytes(b.slice(0,16),[127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0],"ELF identification");
 same([u(b,16,2),u(b,18,2),u(b,20,4),u(b,24,8),u(b,32,8),u(b,48,4),u(b,52,2),u(b,54,2),u(b,56,2),u(b,58,2),u(b,60,2),u(b,62,2)],
      [1,62,1,0,0,0,64,0,0,64,7,4],"ELF fixed header");
 const shoff=u(b,40,8);need(shoff+7*64===b.length,"complete section table/file extent");
 const sh=[];
 for(let i=0;i<7;i++){const p=shoff+i*64;sh.push([u(b,p,4),u(b,p+4,4),u(b,p+8,8),u(b,p+16,8),u(b,p+24,8),u(b,p+32,8),u(b,p+40,4),u(b,p+44,4),u(b,p+48,8),u(b,p+56,8)]);}
 const length=small(sh[1][5],1,1000000,"text size"),textEnd=64+length,sym=(textEnd+7)&~7,str=sym+72,shstr=str+4,expectedSh=(shstr+60+7)&~7;
 need(shoff===expectedSh,"ELF layout formula");
 const expected=[
 [0,0,0,0,0,0,0,0,0,0],
 [1,1,6,0,64,length,0,0,16,0],
 [7,2,0,0,sym,72,3,2,8,24],
 [15,3,0,0,str,4,0,0,1,0],
 [23,3,0,0,shstr,60,0,0,1,0],
 [33,1,0,0,shoff,0,0,0,1,0],
 [49,4,0,0,shoff,0,2,1,8,24]];
 same(sh,expected,"all seven ELF section fields");
 equalBytes(b.slice(str,shstr),[0,102,48,0],"sole export string");
 equalBytes(b.slice(shstr,shstr+60),H.utf8("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"),"section names");
 need(b.slice(textEnd,sym).every(v=>v===0)&&b.slice(shstr+60,shoff).every(v=>v===0),"all ELF padding zero");
 equalBytes(b.slice(sym,sym+24),Array(24).fill(0),"null symbol");
 equalBytes(b.slice(sym+24,sym+48),[0,0,0,0,3,0,1,0,...Array(16).fill(0)],"local text section symbol");
 const e=sym+48;
 same([u(b,e,4),b[e+4],b[e+5],u(b,e+6,2)],[1,18,0,1],"global f0 function symbol");
 const exp={bytes:u(b,e+16,8),name:"f0",offset:u(b,e+8,8)};
 same(exp,spec.exports[0],"fixed saved exported f0");
 need(spec.exports.length===1&&exp.offset+exp.bytes===length,"wrapper is text suffix");
 const text=b.slice(64,textEnd),wrapper=text.slice(exp.offset);
 const id=binaryIdentity(b,H),textId=binaryIdentity(text,H),wrapId=binaryIdentity(wrapper,H);
 same(id,summary.whole_object,"ELF whole identity");same(textId,summary.text,"ELF whole text identity");same(textId,spec.text_identity,"manifest text identity");
 same(summary.export,exp,"saved export");
 same(summary.section_offsets,{section_table:shoff,shstrtab:shstr,strtab:str,symtab:sym},"saved section offsets");
 need(summary.section_count===7&&summary.symbol_count===3&&summary.relocation_records===0&&summary.undefined_symbols===0&&summary.text_file_offset===64,"ELF summary counts");
 need(summary.GNU_stack_section_requests_no_executable_stack===true&&summary.actual_process_stack_permissions_observed===false&&summary.all_nontext_bytes_including_zero_padding_reconstructed===true,"ELF qualification boundary");
 same(summary.public_wrapper,{bytes:exp.bytes,identity:wrapId,instructions_decoded_here:false,semantic_refinement:false,status:PENDING,text_end:length,text_start:exp.offset},"complete wrapper metadata");
 return {text,export:exp,identity:id,text_identity:textId,wrapper_identity:wrapId};
}
function sourceDefinitions(raw,H){
 need(raw.startsWith(HEADER),"HIA fixed header");
 const out=Object.create(null);let p=HEADER.length,n=0;
 const rx=/^fn (f[0-9]+)\(([^()\n]*)\) -> \(([^()\n]*)\) effects\(([^()\n]*)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)\n/;
 while(p<raw.length){
  need(++n<=192,"HIA function count bound");
  const m=rx.exec(raw.slice(p));need(m&&!Object.hasOwn(out,m[1]),"HIA complete unique declaration");
  const end=raw.indexOf("\nend\n",p+m[0].length);need(end>=0,"HIA function end");
  const body=raw.slice(p,end+5);need(!body.includes("\nfn "),"no nested HIA declaration");
  const pars=m[2]===""?[]:m[2].split(",");
  need(pars.every(s=>/^[A-Za-z_][A-Za-z_0-9]*:(u32|u64)$/.test(s)),"HIA parameter type grammar");
  const calls=Array.from(body.matchAll(/ = call\([^\n]*\) \{"function":"(f[0-9]+)"\}/g),x=>x[1]);
  need(body.split(" = call(").length-1===calls.length,"all source CALL literals accounted");
  out[m[1]]={body,offset:p,order:n-1,identity:H.identity(body),
   ABI:{parameters:pars.map(x=>x.split(":")[1]),results:m[3]===""?[]:m[3].split(","),effects:m[4]===""?[]:m[4].split(",")},calls};
  p=end+5;
 }
 need(p===raw.length&&Object.hasOwn(out,"f0"),"full HIA partition/export");
 for(const f of Object.values(out))need(f.calls.every(c=>Object.hasOwn(out,c)),"local HIA CALL closure");
 return out;
}
function sourceRelation(defs,refs,canonicalName,roles,record,H){
 const actualName=roles[canonicalName],d=defs[actualName],ref=refs[canonicalName];
 need(d&&ref,"mapped full source definitions");
 const inverse=Object.fromEntries(Object.entries(roles).map(([k,v])=>[v,k]));
 need(Object.keys(inverse).length===Object.keys(roles).length,"injective source-role map");
 const changes=[];let body=d.body;
 if(actualName!==canonicalName){need(body.startsWith("fn "+actualName+"("),"declared-name extent");body="fn "+canonicalName+"("+body.slice(("fn "+actualName+"(").length);changes.push({kind:"declaration",from:actualName,to:canonicalName});}
 body=body.replace(/\{"function":"(f[0-9]+)"\}/g,(all,name)=>{
  const next=inverse[name]||name;if(next!==name)changes.push({kind:"call_target",from:name,to:next});
  return '{"function":"'+next+'"}';
 });
 need(body===ref.body,"complete source body after exactly declared renamings");
 const expected={ABI:d.ABI,actual_source_name:actualName,body_identity:d.identity,
  complete_body_equal_after_only_name_replacements:true,exact_replacements:changes,
  public_wrapper_refinement:"PENDING",reference_body_identity:ref.identity,
  reference_source_name:canonicalName,source_function_is_exported_f0:actualName==="f0",
  source_offset:d.offset,source_order:d.order};
 same(record,expected,"complete source relation record");
 return expected;
}
function statReceipt(r,where){
 need(r&&typeof r==="object",where+" receipt");
 keys(r.stat,["st_ctime_ns","st_dev","st_ino","st_mode","st_mtime_ns","st_nlink","st_size"],where+" stat keys");
 for(const [k,v]of Object.entries(r.stat))need(typeof v==="string"&&/^(?:0|[1-9][0-9]*)$/.test(v),where+" exact stat "+k);
 need(r.stat.st_size===String(r.bytes)&&r.stat.st_nlink==="1","receipt exact size/link");
 need(typeof r.path==="string"&&r.path.startsWith("/"),where+" absolute path");
 return trio(r);
}
function mappedRoleSet(name){
 if(name==="idle_compensation")return {f12:"f0",f38:"f38",f39:"f39"};
 if(name==="reserved_compensation")return {f10:"f0",f11:"f2",f12:"f4",f38:"f38",f39:"f39"};
 return {f10:"f10",f11:"f11",f12:"f12",f38:"f38",f39:"f39"};
}


function referenceRows(data,referenceText,H){
 const rawByFn={
  f10:data.f10_decoder.instructions,
  f11:data.f11_decoder.instructions,
  f12:data.prefix_decoder.instructions.filter(r=>r.text_offset>=22013&&r.text_offset<23664).concat(data.f12_suffix_decoder.instructions),
  f38:data.helper_decoder.instructions.filter(r=>r.text_offset<71924),
  f39:data.helper_decoder.instructions.filter(r=>r.text_offset>=71924)
 };
 const refs=Object.create(null),published=[];
 for(const name of Object.keys(FN)){
  const spec=FN[name],rows=rawByFn[name];need(Array.isArray(rows)&&rows.length===spec.rows,"complete reference row count "+name);
  let at=spec.start;const normalized=[];
  for(const row of rows){
   need(row.text_offset===at&&row.next_offset===at+row.size,"contiguous complete saved row");
   small(row.size,1,15,"x86 instruction length");
   const b=unhex(row.raw_hex);need(b.length===row.size,"raw/length equality");
   equalBytes(referenceText.slice(at,at+b.length),b,"rich saved row bound to complete reference object");
   const flow=rawFlow(b,at);same(row.control,flow.control,"rich saved raw control fields");
   if(flow.mnemonic!==null)need(row.mnemonic===flow.mnemonic,"control mnemonic");
   const identity=H.identity(canonical(row)+"\n");
   published.push({complete_saved_row_canonical_identity:identity,control:flow.control,function:name,mnemonic:row.mnemonic,raw_hex:row.raw_hex,size:row.size,text_offset:at});
   normalized.push({saved:row,bytes:b,control:flow.control});
   at+=row.size;
  }
  need(at===spec.end,"complete reference interval");
  const boundaries=new Set(rows.map(r=>r.text_offset));
  for(const row of normalized){const c=row.control;
   if(c.fallthrough!==null)need(boundaries.has(c.fallthrough),"normal continuation within complete reference function");
   if(c.kind==="conditional_branch"||c.kind==="direct_jump")need(boundaries.has(c.target),"reference internal target boundary");
   if(c.kind==="direct_call"){const cc=CALLS.find(x=>x.at===row.saved.text_offset);need(cc&&cc.caller===name&&cc.target===c.target,"fixed reference CALL graph");}
  }
  refs[name]=normalized;
 }
 same(published,data.report.reference_instruction_rows,"all 1567 whole canonical reference row identities and raw control fields");
 return refs;
}
function inspectModule(m,spec,defs,referenceDefs,referenceText,refs,elf,H){
 const roles=mappedRoleSet(m.module);same(spec.roles,roles,"fixed source role map");keys(m.private_function_relations,Object.keys(roles),"exact private function set");
 const rows=[],edges=[],calls=[],returns=[],traps=[],ranges=[],rangeBindings={};
 let totalBytes=0;
 for(const name of Object.keys(FN).filter(k=>Object.hasOwn(roles,k))){
  const f=FN[name],r=m.private_function_relations[name],start=small(r.mapped_text_range[0],0,elf.export.offset-1,"private start"),end=start+f.end-f.start,delta=start-f.start;
  same(r.mapped_text_range,[start,end],"private interval length");need(end<=elf.export.offset,"private interval strictly before wrapper");
  same(r.reference_text_range,[f.start,f.end],"reference interval");same(r.mapped_file_range,[start+64,end+64],"file/text offset");
  need(r.translation===delta&&r.bytes===end-start&&r.frame_bytes===f.frame&&r.instruction_count===f.rows,"private size/frame/row metadata");
  const sourceBinding=sourceRelation(defs,referenceDefs,name,roles,r.source,H);
  const actual=elf.text.slice(start,end),reference=referenceText.slice(f.start,f.end);
  same(binaryIdentity(actual,H),r.mapped_slice,"complete mapped slice identity");same(binaryIdentity(reference,H),r.reference_slice,"complete reference slice identity");
  const patchCalls=CALLS.filter(c=>c.caller===name),patches=patchCalls.map(c=>[c.at-f.start+1,4]),allowed=new Set(patches.flatMap(([p,n])=>Array.from({length:n},(_,j)=>p+j)));
  same(r.only_permitted_call_operand_ranges,patches,"only five declared relative CALL slots");
  const difference=[];
  for(let i=0;i<actual.length;i++)if(actual[i]!==reference[i]){need(allowed.has(i),"immutable byte changed");difference.push(i);}
  same(r.actual_different_relative_bytes,difference,"every different byte accounted");
  need(r.complete_reconstructed_byte_equality===true&&r.full_frame_prologue_and_probe_bytes_identical===true&&r.conditional_private_interval_only===true,"private conditional flags");
  const discovery=r.complete_byte_match_discovery;
  need(discovery.complete_masked_matches===1&&discovery.discovery_is_not_public_entry_refinement===true,"saved discovery remains private-only");
  small(discovery.anchor_occurrences_examined,1,128,"historical discovery anchor count");
  const [a,z]=discovery.immutable_anchor_relative_range;small(a,0,reference.length-1,"anchor start");small(z,a+1,reference.length,"anchor end");need(z-a>=32,"saved immutable anchor extent");
  for(let i=a;i<z;i++)need(!allowed.has(i),"anchor cannot cross a CALL operand");
  const fnCalls=[],boundaries=new Set(refs[name].map(x=>x.saved.text_offset+delta));


  for(const rr of refs[name]){
   const old=rr.saved,at=old.text_offset+delta,b=elf.text.slice(at,at+old.size),flow=rawFlow(b,at),c=flow.control;
   need(c.kind===rr.control.kind&&c.trap===rr.control.trap,"mapped control kind");
   if(c.kind!=="direct_call")equalBytes(b,rr.bytes,"every non-CALL byte identical");
   if(c.fallthrough!==null){need(c.fallthrough===rr.control.fallthrough+delta&&boundaries.has(c.fallthrough),"normal mapped continuation boundary");}
   if(c.kind==="conditional_branch"||c.kind==="direct_jump"){need(c.target===rr.control.target+delta&&boundaries.has(c.target),"raw branch target translation");}
   if(c.kind==="direct_call"){
    const cc=CALLS.find(x=>x.at===old.text_offset);need(cc&&Object.hasOwn(roles,cc.callee),"declared direct callee in same module");
    const target=m.private_function_relations[cc.callee].mapped_text_range[0];
    need(c.target===target&&b.length===5&&b[0]===0xe8,"exact mapped CALL entry, not an interior");
    const call={actual_return_or_CET_validity_proved:false,callee:cc.callee,caller:name,
     control_word_correspondence_is_only_an_address_mapping:true,mapped_call:at,
     mapped_displacement_bytes:hex(b.slice(1)),mapped_normal_return_address:at+5,mapped_target:target,
     normal_return_required:true,operand_relative_range:[old.text_offset-f.start+1,old.text_offset-f.start+5],
     reference_call:old.text_offset,reference_displacement_bytes:hex(rr.bytes.slice(1)),
     reference_normal_return_address:old.text_offset+5,reference_target:cc.target};
    calls.push(call);fnCalls.push(call);
   }
   rows.push({all_other_encoding_bytes_identical:true,function:name,mnemonic:old.mnemonic,
    only_relative_CALL_operand_can_differ:c.kind==="direct_call",raw_hex:hex(b),
    reference_offset:old.text_offset,size:old.size,text_offset:at});
   edges.push(...flowEdges(name,at,c));
   if(c.kind==="return"){equalBytes(elf.text.slice(at-1,at+1),[0xc9,0xc3],"mapped LEAVE/RET bytes");
    returns.push({CET_or_actual_return_destination_proved:false,function:name,mapped_LEAVE:at-1,mapped_RET:at,normal_control_cell_required:true,reference_RET:old.text_offset});}
   if(c.kind==="trap")traps.push({exception_handler_outside_scope:true,function:name,mapped_UD2:at,reference_UD2:old.text_offset});
  }
  same(fnCalls,r.call_operand_relations,"each function's full CALL relation");
  ranges.push({name,start,end,order:sourceBinding.source_order});
  rangeBindings[name]={source:sourceBinding,mapped_text_range:[start,end],mapped_slice:trio(r.mapped_slice),reference_slice:trio(r.reference_slice),changed_bytes:difference.length,frame_bytes:f.frame};
  totalBytes+=actual.length;
 }
 const ordered=ranges.slice().sort((a,b)=>a.order-b.order);same(ordered.map(x=>x.name),m.source_order_and_private_interval_order,"source/private interval order");
 for(let i=1;i<ordered.length;i++)need(ordered[i-1].end<=ordered[i].start,"complete disjoint increasing intervals");
 same(rows,m.instruction_rows,"all mapped instruction records");same(edges,m.control_edges,"all mapped CFG edge records");
 need(new Set(edges.map(x=>canonical(x))).size===edges.length,"unique complete mapped graph edges");
 same(calls,m.direct_calls,"all direct CALL instances and normal continuations");same(returns,m.return_positions,"all normal RET positions");same(traps,m.exception_boundaries,"all UD2 boundaries");
 const counts={RET_sites:returns.length,UD2_sites:traps.length,calls:calls.length,edges:edges.length,instructions:rows.length,private_functions:ranges.length};
 same(counts,m.counts,"per-module independently counted totals");need(totalBytes===m.mapped_bytes,"mapped byte total");
 need(m.private_intervals_pairwise_disjoint===true&&m.all_private_intervals_before_public_wrapper===true&&m.wrapper_status===PENDING,"private-only bound");
 need(m.entry_reachability_or_wrapper_to_private_body_proved===false&&m.new_machine_semantics_or_frame_alias_proof===false&&m.actual_object_or_privileged_instruction_executions===0,"no runtime or wrapper upgrade");
 return {module:m.module,counts,mapped_bytes:totalBytes,range_bindings:rangeBindings,
  complete_mapped_rows:H.identity(canonical(rows)+"\n"),complete_mapped_edges:H.identity(canonical(edges)+"\n"),
  calls,normal_returns:returns.length,UD2_boundaries:traps.length,wrapper_identity:elf.wrapper_identity,
  wrapper_entry_refinement:"PENDING",private_f0_complete_body_in_selected_roles:Object.values(roles).includes("f0"),
  uniqueness_search_repeated:false,new_instruction_semantics_proved:false};
}


function checkCustody(data,texts,H){
 const r=data.report,o=data.original,m=data.manifest,p=data.prep_report,b=data.begin;
 need(r.schema==="heptakernel.f10-family-fixed-saved-object-byte-relations.v1"&&r.status==="FIXED_PRIVATE_SLICE_BYTE_RELATIONS_PASS","fixed report schema/status");
 need(o.schema==="heptakernel.f10-family-byte-relations-original-execution.v1"&&o.status==="UNIQUE_FIRST_OBSERVATION_COMPLETED_WITH_FULL_SAVED_CUSTODY","original schema/status");
 need(o.original_initial.chunk_id==="7e86d0"&&o.original_initial.session_id===78506&&o.original_initial.output==="","unique initial");
 need(o.original_wait_returns.length===1&&o.original_terminal.chunk_id==="cbd1f2"&&o.original_terminal.exit_code===0&&o.exit_code===0&&o.original_terminal.output==="","unique successful external terminal");
 same(o.original_wait_returns[0],o.original_terminal,"original complete terminal");
 same(o.invocation.exec_options,data.recipe.exec_options,"complete frozen invocation");
 same(o.invocation.exec_options,data.gate.invocation,"original vs immutable first gate invocation");
 same(o.invocation.maximum_calls,data.recipe.maximum_calls,"original call bounds");
 for(const k of ["method","manifest","recipe"]){const field=k==="method"?"source":k;same(trio(o.invocation[field]),TEXT_PINS[k],"original invocation "+k);}
 same(trio(o.invocation.gate),TEXT_PINS.gate,"original gate");
 same(data.gate.method,TEXT_PINS.method,"gate method");same(data.gate.manifest,TEXT_PINS.manifest,"gate manifest");same(data.gate.recipe,TEXT_PINS.recipe,"gate recipe");
 need(o.streams.stdout.full_text===texts.stdout&&o.streams.stderr.full_text===texts.stderr&&texts.stderr==="","complete original streams");
 same(trio(o.streams.stdout),TEXT_PINS.stdout,"stdout identity");same(trio(o.streams.stderr),TEXT_PINS.stderr,"stderr identity");
 same(trio(o.report),TEXT_PINS.report,"original whole report");same(trio(o.begin),TEXT_PINS.begin,"begin identity");
 same(trio(o.saved_projection),TEXT_PINS.projection,"projection identity");
 need(o.failure_absent===true&&r.first_failure===null&&r.all_37_whole_afterreads_equal===true,"failure absence and full postreads");
 same(r.method_identity,TEXT_PINS.method,"report method");same(r.manifest_identity,TEXT_PINS.manifest,"report manifest");
 same(m.source,TEXT_PINS.method,"manifest method");
 const term=parseExact(texts.stdout);same(term.report,TEXT_PINS.report,"terminal whole report identity");
 same(term.totals,TOTALS,"terminal actual totals");
 need(term.status===r.status&&term.modules===9&&term.full_nine_module_passes===1&&term.local_refusal_controls===4&&term.whole_afterreads===37&&term.complete_postreads_equal===true&&term.runtime_qualified===false&&term.public_wrappers==="PENDING"&&term.old_method_decoder_compiler_target_guest_calls===0,"terminal finite scope");
 same(o.totals,TOTALS,"original totals");same(r.totals,TOTALS,"full report totals");
 same(o.calls,r.calls_in_this_observation,"all author call accounting");
 const calls={compilers:0,finite_local_refusal_predicates:4,full_nine_module_passes:1,guest:0,loaders_or_owners:0,new_general_decoder:0,objects_or_targets:0,old_authors_or_reviewers:0,old_decoders:0,old_proofs:0,refs_written:0};
 same(r.calls_in_this_observation,calls,"exact single author/new-data call accounting");
 need(o.all_nine_public_wrappers_pending===true&&r.all_public_wrappers_pending===true&&r.qualified_runtime_or_kernel_gates===0&&r.success_requires_unique_outer_exit_zero_complete_stdio_and_no_failure===true,"no wrapper/runtime upgrade");
 same(o.qualification,{fixed_private_byte_relation:true,complete_semantic_transfer:false,wrapper_ABI_or_entry_closure:false,runtime_or_hardware_qualification:false,whole_system_gates_closed:0},"qualification scope");
 const expectedRoles=m.inputs.map(x=>x.role).concat(["method","manifest"],m.hosts.map(x=>x.role));
 need(m.inputs.length===31&&m.hosts.length===4&&new Set(expectedRoles).size===37,"31+2+4 exact receipt roles");
 keys(r.complete_whole_before,expectedRoles,"all before role keys");keys(r.complete_whole_after,expectedRoles,"all after role keys");
 same(b.complete_whole_before,r.complete_whole_before,"complete begin before receipts");
 need(b.unknown_or_failed_invocation_must_not_be_retried===true&&b.new_author_or_target_invocations===0,"begin boundary");
 need(p.first_failure===null&&p.calls.AST_parse===1&&p.calls.checker===0&&p.all_37_target_afterreads_equal===true,"prior static preparation only");
 const receipts=[];
 for(const role of expectedRoles){
  const before=r.complete_whole_before[role],after=r.complete_whole_after[role];
  const id=statReceipt(before,role);need(after.equal_to_before===true,"whole postread equality flag "+role);same(after.whole,before,"all whole bytes/stat after "+role);
  same(p.target_whole_after[role].whole,before,"original preparation to actual before "+role);need(p.target_whole_after[role].equal_to_before===true,"original preparation equal "+role);
  let pin;
  if(role==="method"||role==="manifest")pin=TEXT_PINS[role];
  else pin=(m.inputs.find(x=>x.role===role)||m.hosts.find(x=>x.role===role)).identity;
  same(id,pin,"fixed role pin "+role);
  if(Object.hasOwn(TEXT_PINS,role))same(id,TEXT_PINS[role],"direct whole text pin "+role);
  if(Object.hasOwn(OBJECT_PINS,role))same(id,OBJECT_PINS[role],"direct whole object pin "+role);
  need(before.stat.st_mode===(role.startsWith("host_")?"33261":"33152"),"original mode "+role);
  receipts.push({role,identity:id,path:before.path,opened_path:before.opened_path,stable_stat:before.stat,original_before_after_and_preparation_equal:true,host_freshly_reopened_by_this_reviewer:false});
 }
 same(o.whole_read_counts,{before:37,after:37,all_equal:true},"original receipt count");
 const refusals=[
 ["one immutable prologue byte changed","IMMUTABLE_BYTE_MISMATCH"],
 ["direct CALL interior target instead of exact entry","CALL_TARGET_NOT_EXACT_CALLEE"],
 ["two private intervals overlap","PRIVATE_INTERVAL_OVERLAP"],
 ["branch target moves one byte into an instruction","BRANCH_TARGET_NOT_BOUNDARY"]];
 const cr=refusals.map(([name,code])=>({expected_refusal:code,name,observed_refusal:code,rejected:true}));
 same(r.finite_local_refusal_controls,cr,"all four original finite refusals");same(o.controls,cr,"original control receipt");
 return receipts;
}
function compositionBinding(data,H){
 const c=data.composition,r=data.report.reference_completed_conditional_composition,o=data.composition_original,v=data.composition_observer;
 same(r.result_identity,TEXT_PINS.composition,"whole reference composition result");same(r.original_identity,TEXT_PINS.composition_original,"whole reference composition original");same(r.observer_identity,TEXT_PINS.composition_observer,"whole reference composition observer");
 need(o.initial.chunk_id==="064bbd"&&o.initial.session_id===61439&&o.original_terminal.chunk_id==="94879c"&&o.original_terminal.exit_code===0,"reference composition unique original");
 need(o.first_failure===null&&o.independent_failure_marker_absent===true&&o.all_51_whole_afterreads_equal===true&&v.first_failure===null&&v.all_51_whole_afterreads_equal===true,"reference composition full custody");
 same(trio(o.result),TEXT_PINS.composition,"reference original result pin");same(trio(v.composition_result),TEXT_PINS.composition,"reference observer result pin");
 same(trio(o.observer_report),TEXT_PINS.composition_observer,"reference original observer pin");
 need(o.complete_stdout.text===data._texts.composition_stdout&&o.complete_stderr.text===""&&o.whole_afterread_count===51,"reference whole stdout/stderr");
 same(trio(o.complete_stdout),TEXT_PINS.composition_stdout,"reference stdout pin");
 const roles=Object.keys(v.complete_input_before);need(roles.length===51,"complete reference 51 receipts");keys(v.complete_input_after,roles,"reference after roles");
 for(const role of roles){statReceipt(v.complete_input_before[role],"reference "+role);need(v.complete_input_after[role].equal_to_before===true,"reference after flag");same(v.complete_input_after[role].whole,v.complete_input_before[role],"reference before/after "+role);}
 same(r.all_13_original_caller_premises,c.retained_original_caller_premises_as_historical_evidence,"all original 13 caller sentences");
 same(r.all_10_active_reference_environmental_premises,c.active_caller_environmental_premises,"all active environmental premise records");
 same(r.all_reference_callee_premises,c.callee_preconditions,"all complete callee premise text");
 same(r.explicit_reference_normal_completion_scope,c.explicit_normal_completion_scope,"normal completion sentences");
 same(r.reference_separate_normal_event_and_physical_requirements,c.separate_normal_event_and_physical_requirements,"physical/event conditions");
 same(r.reference_conditionality,c.conditionality,"all reference conditionality booleans");
 need(r.caller_paths===7&&c.caller_paths===7&&r.unreduced_conjunctions===26&&c.unreduced_conjunctions===26&&c.cases.length===26,"reference 7/26 scope");
 need(r.historical_51_receipts_checked===51&&r.reference_only===true&&r.case_semantics_recomputed_by_this_byte_reader===false&&r.premises_not_automatically_reasserted_for_a_different_object===true&&r.old_composition_or_observer_called===0,"no cross-object automatic semantic adoption");
 same(r.unique_original_terminal,{exit_code:0,initial:"064bbd",session:61439,terminal:"94879c"},"reference terminal projection");
 need(r.all_13_original_caller_premises.length===13&&r.all_10_active_reference_environmental_premises.length===10&&r.all_reference_callee_premises.f11.length===11&&r.all_reference_callee_premises.f12.length===11&&r.all_reference_callee_premises.f38_f39.length===9,"all inherited premise counts");
 for(const x of Object.values(r.reference_conditionality))need(x===false,"no unconditional reference claim");
 return {original_caller_premises:13,active_environmental_premises:10,callee_premises:{f11:11,f12:11,f38_f39:9},
  historical_complete_receipts:51,reference_only:true,full_conditions_identity:H.identity(canonical(r)+"\n"),
  different_object_premises_or_semantics_automatically_proved:false};
}


function compareProjection(data){
 const p=data.projection,r=data.report;
 need(p.schema==="heptakernel.f10-family-byte-actual-saved-projection.v1"&&p.reader_reexecuted_producer===false,"saved projection boundary");
 same(p.source_full_report,TEXT_PINS.report,"projection full report pin");
 for(const k of ["all_37_whole_afterreads_equal","all_public_wrappers_pending","complete_whole_after","complete_whole_before","first_failure","manifest_identity","method_identity","qualified_runtime_or_kernel_gates","scope_and_limits","status","totals"])same(p[k],r[k],"complete projection field "+k);
 same(p.calls,r.calls_in_this_observation,"projection calls");same(p.controls,r.finite_local_refusal_controls,"projection controls");
 need(p.modules.length===9,"projection nine modules");
 for(let i=0;i<9;i++){
  const a=p.modules[i],b=r.modules[i];
  for(const k of ["module","source_identity","object_identity","whole_ELF","counts","mapped_bytes","direct_calls","wrapper_status","entry_reachability_or_wrapper_to_private_body_proved"])same(a[k],b[k],"projection module "+k);
  keys(a.private_function_ranges,Object.keys(b.private_function_relations),"projection private roles");
  for(const [name,q]of Object.entries(a.private_function_ranges)){const f=b.private_function_relations[name];
   keys(q,["source","mapped_text_range","mapped_slice","translation","frame_bytes","complete_reconstructed_byte_equality"],"projection range fields");
   for(const k of Object.keys(q))same(q[k],f[k],"projection complete range "+name+"."+k);
  }
 }
}
function checkHistoricalModule(m,spec,defs,data){
 const table=data.object_table.modules.find(x=>x.name===m.module),inventory=data.inventory.relevant_modules.find(x=>x.name===m.module);
 need(table&&inventory,"historical module present");
 same(trio(table.source),m.source_identity,"historical complete source");same(trio(table.output),m.object_identity,"historical complete object");same(table.paired_outputs,[m.object_identity,m.object_identity],"historical pair identities");
 need(table.whole_pair_equal===true&&table.original_compiler_calls===2&&table.target_executions===0,"historical compiler-only pair");
 same(table.text,m.whole_ELF.text,"historical text identity");same(table.exports,spec.exports,"historical export records");
 same(table.report,spec.original_pair_report,"historical original pair report");
 same(inventory.whole_source,m.source_identity,"inventory whole source");same(inventory.whole_original_object,m.object_identity,"inventory whole object");
 same(inventory.whole_original_text,m.whole_ELF.text,"inventory text");same(inventory.original_export_records,spec.exports,"inventory export");
 need(inventory.public_export_wrapper_refinement_proved_here===false&&inventory.new_complete_caller_qualification===false,"inventory remains source/data only");
 for(let pair=1;pair<=2;pair++){
  const path="pairs/"+m.module+"/output-"+pair,member=data.archive_manifest.files.find(x=>x.path===path);
  need(member,"historical archive member");same(trio(member),m.object_identity,"historical complete pair member "+pair);
 }
 const relevant=inventory.source_function_bindings;
 const roles=mappedRoleSet(m.module),wanted=Object.keys(roles).filter(x=>x!=="f38"&&x!=="f39");
 need(relevant.length===wanted.length,"inventory relevant full source body count");
 for(const k of wanted){const d=defs[roles[k]],rec=relevant.find(x=>x.reference_function===k);
  need(rec&&rec.name===roles[k]&&rec.source_offset===d.offset,"inventory actual source definition");
  same(rec.body,d.identity,"inventory whole source body");same(rec.ABI,d.ABI,"inventory typed source signature");
 }
 same(inventory.canonical_helper_pair.selector_body,defs.f38.identity,"inventory complete selector body");
 same(inventory.canonical_helper_pair.provider_body,defs.f39.identity,"inventory complete provider body");
}
let invoked=false;
function reviewSaved(texts,base64Objects,H){
 need(!invoked,"new reviewer is one-shot");invoked=true;
 need(H&&typeof H.identity==="function"&&typeof H.utf8==="function"&&typeof H.sha256==="function"&&typeof H.sha1==="function","fixed pure identity interface");
 keys(texts,Object.keys(TEXT_PINS),"exact text input roles");keys(base64Objects,Object.keys(OBJECT_PINS),"exact binary input roles");
 const began=Date.now(),deadline=began+120000;
 const tick=()=>need(Date.now()<=deadline,"reviewer cooperative bounded deadline");
 const identities=Object.create(null),objects=Object.create(null);
 let textBytes=0,objectBytes=0;
 for(const [role,pin]of Object.entries(TEXT_PINS)){
  tick();const s=texts[role];need(typeof s==="string"&&s.length===pin.bytes&&/^[\x00-\x7f]*$/.test(s),"whole ASCII input "+role);
  textBytes+=s.length;need(textBytes<=16777216,"total whole text budget");
  const id=H.identity(s);same(id,pin,"complete text identity "+role);identities[role]=id;
 }
 for(const [role,pin]of Object.entries(OBJECT_PINS)){
  tick();need(typeof base64Objects[role]==="string"&&base64Objects[role].length<=140000,"binary base64 cap");
  const b=decodeBase64(base64Objects[role]),id=binaryIdentity(b,H);same(id,pin,"complete newly read object identity "+role);
  objects[role]=b;identities[role]=id;objectBytes+=b.length;
 }
 need(textBytes===12967041&&objectBytes===476296,"exact total inputs");
 const data=Object.create(null);
 for(const role of ["report","original","projection","manifest","recipe","gate","prep_report","begin","inventory","archive_manifest","object_table","f10_decoder","f11_decoder","prefix_decoder","f12_suffix_decoder","helper_decoder","composition","composition_original","composition_observer"])data[role]=parseExact(texts[role]);
 data._texts=texts;
 const receipts=checkCustody(data,texts,H);tick();
 compareProjection(data);
 const referenceComposition=compositionBinding(data,H);
 need(data.manifest.modules.length===9&&data.report.modules.length===9&&data.object_table.modules.length===9&&data.archive_manifest.files.length===138,"complete fixed module/archive shapes");
 need(new Set(data.archive_manifest.files.map(x=>x.path)).size===138,"unique historical member paths");
 same(data.report.modules.map(x=>x.module),MODULES,"report fixed module order");
 same(data.manifest.modules.map(x=>x.name),MODULES,"manifest fixed module order");
 const definitions=Object.create(null),elfs=Object.create(null);
 for(let i=0;i<9;i++){
  tick();const name=MODULES[i],m=data.report.modules[i],spec=data.manifest.modules[i];
  need(spec.name===name&&spec.source_role==="source_"+name&&spec.object_role==="object_"+name,"exact source/object role names");
  same(m.source_identity,TEXT_PINS[spec.source_role],"module source identity");same(m.object_identity,OBJECT_PINS[spec.object_role],"module whole object identity");need(m.source_path===spec.source_path,"module source path");
  definitions[name]=sourceDefinitions(texts[spec.source_role],H);
  elfs[name]=elfData(objects[spec.object_role],m.whole_ELF,spec,H);
  checkHistoricalModule(m,spec,definitions[name],data);
 }
 const reference=elfs.stack_bounded_dispatch,referenceDefs=definitions.stack_bounded_dispatch;
 same(data.report.reference_source_and_object,{object:OBJECT_PINS.object_stack_bounded_dispatch,source:TEXT_PINS.source_stack_bounded_dispatch},"whole reference source/object");
 for(const role of ["f10_decoder","f11_decoder","prefix_decoder","f12_suffix_decoder","helper_decoder"])same(data.report.decoder_report_identities[role],TEXT_PINS[role],"complete original decoder pin "+role);
 const refs=referenceRows(data,reference.text,H);tick();
 const checked=[];
 for(let i=0;i<9;i++){
  tick();checked.push(inspectModule(data.report.modules[i],data.manifest.modules[i],definitions[MODULES[i]],referenceDefs,reference.text,refs,elfs[MODULES[i]],H));
 }
 const totals={RET_sites:0,UD2_sites:0,calls:0,edges:0,instructions:0,mapped_function_bytes:0,private_functions:0};
 for(const x of checked){for(const k of Object.keys(x.counts))totals[k]+=x.counts[k];totals.mapped_function_bytes+=x.mapped_bytes;}
 same(totals,TOTALS,"all independent aggregate byte/row/edge/call/endpoint totals");
 const controls=[];
 try{parseExact('{"x":1,"x":2}');throw Error("control was accepted");}catch(e){need(String(e.message).includes("duplicate key"),"duplicate-key control exact refusal");controls.push({name:"duplicate JSON member",rejected:true});}
 const originalCall=reference.text.slice(27047,27052),interior=originalCall.slice();
 let signedDisplacement=70374-(27047+5);for(let i=0;i<4;i++){interior[i+1]=signedDisplacement&255;signedDisplacement>>=8;}
 let refused=false;try{need(rawFlow(interior,27047).control.target===70373,"CALL exact entry");}catch(e){need(String(e.message)==="SavedReviewRefusal: CALL exact entry","interior CALL refusal reason");refused=true;}
 need(refused,"interior CALL rejected");controls.push({name:"same-length direct CALL one byte inside callee",rejected:true});
 const after=Object.create(null);
 for(const [role,pin]of Object.entries(TEXT_PINS)){tick();const id=H.identity(texts[role]);same(id,pin,"complete buffered text afterread "+role);after[role]=id;}
 for(const [role,pin]of Object.entries(OBJECT_PINS)){tick();const id=binaryIdentity(decodeBase64(base64Objects[role]),H);same(id,pin,"complete buffered object afterread "+role);after[role]=id;}
 same(identities,after,"all independent buffered before/after identities");
 const unfinished=checked.filter(x=>!x.private_f0_complete_body_in_selected_roles).map(x=>x.module);
 need(unfinished.length===7,"seven distinct unproved private f0 bodies");
 return {
  schema:"heptakernel.f10-family-original-actual-independent-review.v1",
  status:"COMPLETE_SAVED_PRIVATE_BYTES_AND_ORIGINAL_CUSTODY_REVIEW_PASS",
  original_terminal:{initial:"7e86d0",session:78506,terminal:"cbd1f2",exit_code:0},
  complete_inputs_before:identities,complete_buffered_inputs_after:after,
  input_texts:33,input_text_bytes:textBytes,input_objects:9,input_object_bytes:objectBytes,
  original_37_receipts:receipts,original_full_streams_and_failure_absence_checked:true,
  exact_stat_fields_preserved_as_decimal_strings:true,unsafe_JSON_integer_tokens_never_rounded:true,
  saved_metadata_decimals_not_used_as_semantic_numbers:true,
  complete_reference_rows:1567,whole_original_decoder_inputs:5,totals,modules:checked,
  original_four_refusal_receipts_checked:true,new_local_refusal_controls:controls,
  complete_reference_conditional_composition:referenceComposition,
  public_wrappers_pending:MODULES.slice(),seven_private_f0_bodies_not_in_selected_fragments:unfinished,
  uniqueness_search_repeated:false,retention_archive_decompressed:false,
  second_compiler_pair_objects_currently_reopened:false,host_programs_currently_reopened:false,
  all_42_new_buffered_afterreads_equal:true,
  calls:{new_saved_reviewer:1,local_data_refusals:2,old_author_checker:0,old_decoder:0,old_proof_or_composition:0,compiler:0,object_or_CPU:0,device:0,guest:0,refs:0},
  conditional_limits:[
   "The nine complete object byte arrays were independently re-read as data. No member, object, compiler, old checker or decoder was executed.",
   "Saved instruction lengths and complete rich metadata are bound to all five fixed original decoder reports. Ordinary bytes and all narrow relative-control fields are checked independently against complete objects.",
   "The original author's unique masked-match discovery is preserved as historical evidence. This reviewer checks selected complete intervals, not a repeated uniqueness search.",
   "A matching HIA private body, exact machine bytes and mapped CALL/RET addresses do not prove public wrapper reachability, actual calls/returns, CET state, mapped stack permissions, aliases, asynchronous exclusion or hardware semantics.",
   "All original reference caller/callee premises remain attached. They are not automatically established for another object, a public wrapper or any of the seven other private f0 bodies.",
   "The original 37 historical filesystem before/after receipts and 51 historical composition receipts are checked as saved evidence. The 42 reviewer afterreads hash immutable supplied buffers, not fresh filesystem metadata.",
   "No runtime gate, target or whole-kernel qualification is upgraded."
  ],
  elapsed_metadata_milliseconds:Date.now()-began
 };
}
return {reviewSaved};
