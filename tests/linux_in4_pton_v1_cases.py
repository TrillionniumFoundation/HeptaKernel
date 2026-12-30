#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent regex-span IPv4 model and fixed boundary cases; no native execution."""
from __future__ import annotations
import re
EXPORT="native_linux_in4_pton_v1"
MASK=(1<<64)-1
BAD=MASK-255
MAX32=(1<<31)-1
MINRAW=(1<<64)-(1<<31)
def encode(value):
 if not -(1<<31)<=value<=(1<<31)-1:raise ValueError("Signed 32-bit value required")
 return value&MASK
def signed(value):
 if type(value) is not int or not 0<=value<=MASK:raise ValueError("Exact u64 required")
 if value<=MAX32:return value
 if value>=MINRAW:return value-(1<<64)
 return None
def model(roots,scalars,declared_lengths=None):
 if set(roots)!={"source","result"} or set(scalars)!={"srclen","delimiter"}:raise ValueError("Wrong ABI")
 source=bytes.fromhex(roots["source"]);old=bytes.fromhex(roots["result"])
 lengths={"source":len(source),"result":len(old)}
 if declared_lengths is not None:
  if set(declared_lengths)!=set(lengths):raise ValueError("Wrong length map")
  if any(type(x) is not int or not 0<=x<=MASK for x in declared_lengths.values()):raise ValueError("Wrong length encoding")
  lengths=dict(declared_lengths)
 raw_count=scalars["srclen"];raw_delimiter=scalars["delimiter"]
 count=signed(raw_count);delimiter=signed(raw_delimiter)
 refused={"return_code":BAD,"roots_after":dict(roots)}
 if lengths["source"]>MAX32 or lengths["result"]!=12 or count is None or delimiter is None:return refused
 if lengths["source"]!=len(source) or lengths["result"]!=len(old):raise ValueError("Admitted roots must be resident")
 if count<0:
  count=source.find(b"\0")
  if count<0:return refused
 visible=source[:min(count,len(source))]
 allowed=bytes(byte for byte in range(48,58) if byte!=delimiter)
 digit_re=re.compile(b"["+allowed+b"]+")
 def at(position):
  if position>=count:return 0
  if position>=len(source):return None
  return source[position]
 def terminal_kind(byte):
  c=byte if byte<128 else byte-256
  if byte==0 or c==delimiter:return "end"
  if byte==58:return "colon"
  if byte==46:return "dot"
  if byte in b"0123456789abcdefABCDEF":return "invalid"
  return "end" if delimiter==-1 else "invalid"
 def publish(code,end,octets=None):
  out=bytearray(old)
  if code:out[:4]=bytes(octets)
  out[4:12]=end.to_bytes(8,"little")
  return {"return_code":code,"roots_after":{"source":roots["source"],"result":bytes(out).hex()}}
 position=0;groups=[]
 for ordinal in range(4):
  if at(position) is None:return refused
  match=digit_re.match(visible,position)
  if match is None:return publish(0,position)
  digits=match.group();significant=digits.lstrip(b"0");zeros=len(digits)-len(significant)
  if len(significant)>3:
   first_bad=3 if int(significant[:3])>255 else 4
   return publish(0,position+zeros+first_bad-1)
  value=int(significant or b"0")
  if value>255:return publish(0,position+zeros+2)
  groups.append(value);boundary=match.end();byte=at(boundary)
  if byte is None:return refused
  kind=terminal_kind(byte)
  if ordinal==3:return publish(1,boundary,groups) if kind in ("end","colon") else publish(0,boundary)
  if kind!="dot":return publish(0,boundary)
  position=boundary+1
 raise ValueError("Unreachable group state")
def case(label,source,count,delimiter=10,result=None,raw=False):
 return {"id":label,"export":EXPORT,"roots":{"source":source.hex(),"result":(bytes([165])*12 if result is None else result).hex()},
         "scalars":{"srclen":count if raw else encode(count),"delimiter":delimiter if raw else encode(delimiter)}}
def expected(row):return model(row["roots"],row["scalars"],row.get("declared_lengths"))
def ordinary_cases():
 rows=[
 case("empty-explicit",b"",0),case("empty-negative",b"",-1),
 case("empty-NUL",b"\0suffix",-1),case("canonical",b"1.2.3.4",7),
 case("canonical-negative",b"1.2.3.4\0tail",-1),
 case("negative-is-any-negative",b"1.2.3.4\0tail",-2),
 case("negative-minimum",b"1.2.3.4\0tail",-(1<<31)),
 case("missing-NUL-negative",b"1.2.3.4",-1),
 case("explicit-one-extra-required",b"1.2.3.4",8),
 case("early-NUL-huge-count",b"1.2.3.4\0tail",MAX32),
 case("early-colon-no-NUL",b"1.2.3.4:99",MAX32),
 case("negative-requires-NUL-before-colon",b"1.2.3.4:99",-1),
 case("three-groups",b"1.2.3",5),case("empty-first",b".2.3.4",6),
 case("empty-middle",b"1..3.4",6),case("empty-last",b"1.2.3.",6),
 case("fourth-dot",b"1.2.3.4.5",9),case("fifth-group-ignored-after-colon",b"1.2.3.4:5",9),
 case("maximum",b"255.255.255.255",15),case("zero-address",b"0.0.0.0",7),
 case("first-overflow",b"256.0.0.1\0",-1),case("second-overflow",b"1.999.3.4",9),
 case("long-leading-zero",b"0"*257+b"1.02.003.4\0",-1),
 case("long-zero-address",b"0"*257+b".0.0.0",263),
 case("very-long-number",b"0"*13+b"123456789.2.3.4",30),
 case("explicit-digit-delimiter",b"1.2.3.4",7,50),
 case("dot-delimiter",b"1.2.3.4",7,46),
 case("hex-letter-is-invalid-unknown",b"1.2.3.4a",8,-1),
 case("nonhex-is-unknown-terminator",b"1.2.3.4g",8,-1),
 case("explicit-hex-letter-delimiter",b"1.2.3.4a",8,97),
 case("negative-high-byte-delimiter",b"1.2.3.4\xfe",8,-2),
 case("positive-high-byte-not-signed-char",b"1.2.3.4\xfe",8,254),
 case("signed-char-minimum",b"1.2.3.4\x80",8,-128),
 case("positive-128",b"1.2.3.4\x80",8,128),
 case("nonbyte-delimiter",b"1.2.3.4g",8,MAX32),
 case("negative-nonbyte-delimiter",b"1.2.3.4g",8,-(1<<31)),
 ]
 source=b"1.2.3.4\0suffix"
 for count in range(len(source)+2):rows.append(case("every-prefix-"+str(count),source,count))
 for delimiter in (-1,10,-2,255):
  for byte in range(256):
   raw=b"1.2.3.4"+bytes([byte])+b"\0tail"
   rows.append(case("byte-"+str(delimiter)+"-"+str(byte),raw,len(raw),delimiter))
 if len({r["id"] for r in rows})!=len(rows):raise ValueError("Duplicate IDs")
 return rows
def invalid_shape_cases():
 rows=[]
 for length in (MAX32+1,(1<<63),MASK):
  row=case("source-length-"+str(length),b"",0)
  row["declared_lengths"]={"source":length,"result":12};rows.append(row)
 for length in (0,1,11,13,MAX32,MASK):
  row=case("result-length-"+str(length),b"1.2.3.4",7)
  row["declared_lengths"]={"source":7,"result":length};rows.append(row)
 for key in ("srclen","delimiter"):
  for value in (1<<31,1<<32,1<<63,MINRAW-1):
   row=case("noncanonical-"+key+"-"+str(value),b"",0);row["scalars"][key]=value;rows.append(row)
 return rows
def controls():
 rows=[case("wrong-limit",b"256.0.0.1\0",-1),case("wrong-colon",b"1.2.3.4:9",9),case("wrong-end",b"1.2.3",5)]
 rows[0].update(variant="octet-limit-256",wrong_return_code=1,wrong_result=(bytes([0,0,0,1])+(9).to_bytes(8,"little")).hex())
 rows[1].update(variant="colon-not-terminator",wrong_return_code=0,wrong_result=(bytes([165])*4+(7).to_bytes(8,"little")).hex())
 rows[2].update(variant="skip-failed-end",wrong_return_code=0,wrong_result=(bytes([165])*12).hex())
 return rows
def literal_checks():
 rows=[
 (case("literal-success",b"1.2.3.4",7),1,bytes([1,2,3,4]),7),
 (case("literal-fail-end",b"1.2.3",5),0,bytes([165])*4,5),
 (case("literal-overflow-end",b"256.0.0.1",9),0,bytes([165])*4,2),
 (case("literal-empty-end",b"",0),0,bytes([165])*4,0),
 (case("literal-refusal",b"1.2.3.4",-1),BAD,bytes([165])*4,None),
 (case("literal-colon",b"1.2.3.4:9",9),1,bytes([1,2,3,4]),7),
 (case("literal-hex",b"1.2.3.4a",8,-1),0,bytes([165])*4,7),
 (case("literal-nonhex",b"1.2.3.4g",8,-1),1,bytes([1,2,3,4]),7),
 ]
 for row,code,head,end in rows:
  got=expected(row);out=bytes.fromhex(got["roots_after"]["result"])
  if got["return_code"]!=code or out[:4]!=head or (end is not None and int.from_bytes(out[4:],"little")!=end):
   raise ValueError("Literal result differs: "+row["id"])
 return len(rows)
