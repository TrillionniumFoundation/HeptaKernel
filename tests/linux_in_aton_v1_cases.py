#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent span/polynomial model of legacy Linux in_aton."""
from __future__ import annotations
import re
EXPORT="native_linux_in_aton_v1"
MASK=(1<<64)-1
MAX_VIEW=(1<<63)-1
BAD=MASK-255
MOD32=1<<32
def model(roots,scalars,declared_lengths=None):
 if set(roots)!={"source"} or scalars!={}:raise ValueError("Wrong ABI")
 source=bytes.fromhex(roots["source"]);length=len(source)
 if declared_lengths is not None:
  if set(declared_lengths)!={"source"}:raise ValueError("Wrong length map")
  length=declared_lengths["source"]
  if type(length) is not int or not 0<=length<=MASK:raise ValueError("Exact u64 extent required")
 result={"return_code":BAD,"roots_after":dict(roots)}
 if length>MAX_VIEW:return result
 if length!=len(source):raise ValueError("Admitted source fixture must be fully resident")
 boundaries=[m.start() for m in re.finditer(b"[\x00.\n]",source)]
 position=0;contributions=[]
 for group in range(4):
  endings=[boundary for boundary in boundaries if boundary>=position]
  if not endings:return result
  end=endings[0];span=source[position:end];n=len(span)
  value=sum(((byte if byte<128 else byte-256)-48)*pow(10,n-1-i,MOD32)
            for i,byte in enumerate(span))%MOD32
  contributions.append((value<<(8*(3-group)))&(MOD32-1))
  position=end if source[end]==0 else end+1
 word=0
 for contribution in contributions:word|=contribution
 result["return_code"]=int.from_bytes(word.to_bytes(4,"big"),"little")
 return result
def case(label,source):
 return {"id":label,"export":EXPORT,"roots":{"source":source.hex()},"scalars":{}}
def expected(row):return model(row["roots"],row["scalars"],row.get("declared_lengths"))
def ordinary_cases():
 values=[
 ("empty-view",b""),("empty-NUL",b"\0"),("NUL-tail",b"\0unread-tail"),
 ("canonical",b"1.2.3.4\0"),("fourth-dot-no-NUL",b"1.2.3.4."),
 ("fourth-newline-no-NUL",b"1.2.3.4\n"),("unterminated-fourth-group",b"1.2.3.4"),
 ("one-group",b"1\0"),("two-groups",b"1.2\0"),("three-groups",b"1.2.3\0"),
 ("trailing-dot-with-NUL",b"1.2.3.\0"),("trailing-dot-missing-byte",b"1.2.3."),
 ("four-dots",b"...."),("four-newlines",b"\n\n\n\n"),("consecutive",b".1..2."),
 ("newline-is-separator",b"1\n2.3.4."),("CR-is-arithmetic",b"1\r2.3.4.5."),
 ("unread-tail",b"1.2.3.4.unread"),("unread-five",b"1.2.3.4.5\0"),
 ("zero",b"0.0.0.0\0"),("maximum-octets",b"255.255.255.255."),
 ("overflowing-group-spills",b"0.256.2.3."),("overlap-OR",b"1.256.3.4."),
 ("first-wrap",b"4294967296.0.0.1."),("last-wrap",b"0.0.0.4294967296."),
 ("max-u32",b"0.0.0.4294967295."),("large-last",b"0.0.0.18446744073709551615."),
 ("leading-zeroes",b"0"*257+b"1.2.3.4."),("long-last",b"1.2.3."+b"9"*257+b"."),
 ("negative-text",b"0.0.0.-1."),("plus-text",b"0.0.0.+1."),
 ("space-text",b"0.0.0. 1."),("hex-text",b"0.0.0.0x10."),
 ("upper-letter",b"0.0.0.A."),("lower-letter",b"0.0.0.z."),
 ("signed-char-min",b"0.0.0.\x80."),("signed-char-minus-one",b"0.0.0.\xff."),
 ("early-NUL-then-dots",b"1\0.2.3.4."),("NUL-in-middle",b"1.2\0.3.4."),
 ]
 rows=[case(label,source) for label,source in values]
 full=b"12.34.56.78\0suffix"
 for prefix in range(len(full)+1):rows.append(case("every-extent-"+str(prefix),full[:prefix]))
 for group in range(4):
  for byte in range(256):
   pieces=[b"1",b"2",b"3",b"4"];pieces[group]=bytes([byte])
   rows.append(case("group-byte-"+str(group)+"-"+str(byte),b".".join(pieces)+b".\0tail"))
 for group in range(4):
  for text in (b"256",b"65536",b"4294967295",b"4294967296",b"99999999999999999999"):
   pieces=[b"0"]*4;pieces[group]=text
   rows.append(case("group-overflow-"+str(group)+"-"+text.decode(),b".".join(pieces)+b"."))
 if len({row["id"] for row in rows})!=len(rows):raise ValueError("Duplicate IDs")
 return rows
def invalid_shape_cases():
 rows=[]
 for length in (1<<63,(1<<63)+1,MASK):
  row=case("invalid-extent-"+str(length),b"")
  row["declared_lengths"]={"source":length};row["expect_no_access"]=True;rows.append(row)
 return rows
def controls():
 rows=[
  case("wrong-newline",b"1\n2.3.4."),
  case("wrong-octet-mask",b"0.256.2.3."),
  case("wrong-char-sign",b"0.0.0.\x80.")
 ]
 rows[0].update(variant="newline-not-separator",wrong_return_code=BAD)
 rows[1].update(variant="truncate-group-to-octet",wrong_return_code=0x03020000)
 rows[2].update(variant="unsigned-plain-char",wrong_return_code=0x50000000)
 return rows
def literal_checks():
 rows=[
 (b"",BAD),(b"\0",0),(b"1.2.3.4\0",0x04030201),
 (b"1.2.3.4.",0x04030201),(b"1.2.3.4",BAD),
 (b"1\0",1),(b"1.2\0",0x0201),(b"....",0),
 (b"1\n2.3.4.",0x04030201),(b"0.256.2.3.",0x03020001),
 (b"0.0.0.\x80.",0x50ffffff),(b"4294967296.0.0.1.",0x01000000),
 (b"0.0.0.-1.",0xe3ffffff)
 ]
 for number,(source,value) in enumerate(rows):
  row=case("literal-"+str(number),source)
  if expected(row)!={"return_code":value,"roots_after":row["roots"]}:raise ValueError("Literal mismatch "+row["id"])
 return len(rows)
