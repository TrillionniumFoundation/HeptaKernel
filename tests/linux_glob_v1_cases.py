#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent glob language graph and finite bounded-access fixtures.

The model expands each star into memoized zero/one-byte alternatives. It
does not use the HIA last-star checkpoint loop. Classes become byte sets.
No HIA, original C, compiler, library or kernel test is imported here.
"""
from __future__ import annotations
import hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
EXPORT="native_linux_glob_match_v1"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
BAD=(-256)&MASK64
ORIGINAL_SHA="e2b90056f2429fd41e7d5ef60171970f6e11091c4948a2f8f4446035c5ba9c04"
VECTORS=ROOT/"tests/fixtures/linux_glob_v1/original-glob-test-vectors.json"
ORIGINAL=ROOT/"tests/linux_reference/glob_v1_locked/lib/tests/glob_kunit.c"
class MissingByte(Exception):pass
def require(condition,message):
 if not condition:raise ValueError(message)
def u64(value):
 require(type(value) is int and 0<=value<=MASK64,"Full exact u64 required")
 return value
def _read(data,index):
 if not 0<=index<len(data):raise MissingByte
 return data[index]
def _class(pattern,opening):
 """Return (next cursor, byte set), or None for a resident malformed class."""
 first=opening+1
 inverted=_read(pattern,first)==33
 first+=int(inverted)
 if _read(pattern,first)==0:return None
 nul=pattern.find(b"\0",first)
 close=pattern.find(b"]",first+1)
 if close<0 or (nul>=0 and nul<close):
  if nul>=0:return None
  raise MissingByte
 content=pattern[first:close];members=set();index=0
 while index<len(content):
  if index+2<len(content) and content[index+1]==45:
   members.update(range(content[index],content[index+2]+1));index+=3
  else:members.add(content[index]);index+=1
 if inverted:members=set(range(1,256))-members
 return close+1,frozenset(members)
def _action(pattern,string,p,s):
 c=_read(string,s)
 d=_read(pattern,p)
 if d==42:
  if _read(pattern,p+1)==0:return ("value",1)
  return ("star",(p+1,s),(p,s+1) if c else None)
 if d==63:return ("next",(p+1,s+1)) if c else ("value",0)
 if d==91:
  if not c:return ("value",0)
  parsed=_class(pattern,p)
  if parsed is not None:
   after,members=parsed
   return ("next",(after,s+1)) if c in members else ("value",0)
  return ("next",(p+1,s+1)) if c==91 else ("value",0)
 if d==92:d=_read(pattern,p+1);p+=1
 if c!=d:return ("value",0)
 return ("value",1) if d==0 else ("next",(p+1,s+1))
def model(pattern,string,pattern_length=None,string_length=None):
 require(type(pattern) is bytes and type(string) is bytes,"Complete readonly byte roots required")
 pl=u64(len(pattern) if pattern_length is None else pattern_length)
 sl=u64(len(string) if string_length is None else string_length)
 if pl>MAX_VIEW or sl>MAX_VIEW:return BAD
 require(pl<=len(pattern) and sl<=len(string),"An accepted owned view must be completely resident")
 pattern=pattern[:pl];string=string[:sl]
 memo={};actions={};pending=[((0,0),0)]
 while pending:
  key,phase=pending.pop()
  if key in memo:continue
  if phase==0:
   try:action=_action(pattern,string,*key)
   except MissingByte:memo[key]=BAD;continue
   actions[key]=action
   if action[0]=="value":memo[key]=action[1];continue
   child=action[1];pending.append((key,1))
   if child not in memo:pending.append((child,0))
   continue
  action=actions[key];first=memo[action[1]]
  if action[0]=="next" or first!=0 or action[2] is None:
   memo[key]=first;continue
  second=action[2]
  if second in memo:memo[key]=memo[second]
  else:pending.extend(((key,2),(second,0)))
 return memo[(0,0)]
def regular_expression_model(pattern,string):
 """Separate whole-string regex oracle for roots containing resident NUL."""
 require(b"\0" in pattern and b"\0" in string,"Regex oracle requires two resident terminators")
 pattern=pattern[:pattern.index(0)];string=string[:string.index(0)]
 expression=[];index=0
 while index<len(pattern):
  char=pattern[index]
  if char==42:expression.append(b"[\x01-\xff]*");index+=1;continue
  if char==63:expression.append(b"[\x01-\xff]");index+=1;continue
  if char==91:
   parsed=_class(pattern+b"\0",index)
   if parsed is not None:
    index,members=parsed
    expression.append(b"(?!)" if not members else b"["+b"".join(b"\\x%02x"%v for v in sorted(members))+b"]")
    continue
  if char==92:
   index+=1
   if index==len(pattern):break
   char=pattern[index]
  expression.append(re.escape(bytes([char])));index+=1
 return int(re.fullmatch(b"".join(expression),string) is not None)
def _case(identifier,family,pattern,string,expected_value=None,reads=None):
 row={"id":identifier,"family":family,"export":EXPORT,
      "roots":{"pattern":pattern.hex(),"string":string.hex()},"scalars":{}}
 if expected_value is not None:row["literal_return"]=expected_value
 if reads is not None:row["literal_read_order"]=[list(value) for value in reads]
 return row
def expected(case):
 require(case["export"]==EXPORT and case["scalars"]=={},"Wrong glob scalar ABI")
 roots=case["roots"];require(set(roots)=={"pattern","string"},"Wrong two readonly roots")
 pattern=bytes.fromhex(roots["pattern"]);string=bytes.fromhex(roots["string"])
 lengths=case.get("declared_lengths",{})
 require(set(lengths)<=set(roots),"Unknown view length")
 result=model(pattern,string,lengths.get("pattern"),lengths.get("string"))
 return {"return_code":result,"roots_after":dict(roots)}
def original_test_vectors():
 raw=ORIGINAL.read_bytes();require(hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA,"Fixed KUnit source changed")
 document=json.loads(VECTORS.read_text())
 require(document["source_sha256"]==ORIGINAL_SHA and document["kernel_tests_executed"] is False,"Vector provenance changed")
 rows=document["vectors"];require(len(rows)==64,"Fixed KUnit vector count differs")
 for row in rows:
  start=row["byte_offset"];span=row["span"].encode("ascii")
  require(raw[start:start+len(span)]==span,"KUnit row no longer binds its original bytes")
  require("\\" not in row["pattern_c_literal"]+row["string_c_literal"],"Unexpected C literal escape requires explicit decoding")
 return rows
def boundary_cases():
 specifications=[
  ("missing-both",b"",b"",BAD,[]),
  ("missing-pattern",b"",b"\0",BAD,[("string",0,0)]),
  ("missing-string",b"\0",b"",BAD,[]),
  ("literal-mismatch-no-terminators",b"a",b"b",0,[("string",0,98),("pattern",0,97)]),
  ("matching-literal-needs-string",b"a\0",b"a",BAD,[("string",0,97),("pattern",0,97)]),
  ("matching-literal-needs-pattern",b"a",b"a\0",BAD,[("string",0,97),("pattern",0,97),("string",1,0)]),
  ("trailing-star-no-string-terminator",b"*\0",b"x",1,[("string",0,120),("pattern",0,42),("pattern",1,0)]),
  ("trailing-star-missing-string",b"*\0",b"",BAD,[]),
  ("star-missing-lookahead",b"*",b"x",BAD,[("string",0,120),("pattern",0,42)]),
  ("question-at-NUL-no-pattern-tail",b"?",b"\0",0,[("string",0,0),("pattern",0,63)]),
  ("bracket-at-NUL-no-class-read",b"[",b"\0",0,[("string",0,0),("pattern",0,91)]),
  ("bracket-needs-first-class-byte",b"[",b"a",BAD,[("string",0,97),("pattern",0,91)]),
  ("escape-needs-byte",b"\\",b"x",BAD,[("string",0,120),("pattern",0,92)]),
  ("escaped-NUL-matches-empty",b"\\\0",b"\0",1,[("string",0,0),("pattern",0,92),("pattern",1,0)]),
  ("escaped-NUL-misses-byte",b"\\\0",b"x",0,[("string",0,120),("pattern",0,92),("pattern",1,0)]),
  ("pattern-NUL-misses-byte",b"\0",b"x",0,[("string",0,120),("pattern",0,0)]),
  ("class-needs-peek",b"[a",b"a",BAD,[("string",0,97),("pattern",0,91),("pattern",1,97),("pattern",1,97)]),
  ("class-resident-NUL-falls-back",b"[a\0",b"b",0,[("string",0,98),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,0),("pattern",2,0)]),
  ("range-needs-end",b"[a-",b"a",BAD,[("string",0,97),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,45)]),
  ("range-NUL-falls-back",b"[a-\0",b"b",0,[("string",0,98),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,45),("pattern",3,0),("pattern",3,0)]),
  ("class-match-needs-string",b"[a]\0",b"a",BAD,[("string",0,97),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,93),("pattern",2,93)]),
  ("class-match-needs-pattern",b"[a]",b"a\0",BAD,[("string",0,97),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,93),("pattern",2,93),("string",1,0)]),
  ("class-mismatch-no-tail",b"[a]",b"b",0,[("string",0,98),("pattern",0,91),("pattern",1,97),("pattern",1,97),("pattern",2,93),("pattern",2,93)]),
  ("star-bracket-at-NUL",b"*[\0",b"\0",0,[("string",0,0),("pattern",0,42),("pattern",1,91),("string",0,0),("pattern",1,91)]),
  ("inversion-NUL-is-malformed",b"[!\0",b"x",0,[("string",0,120),("pattern",0,91),("pattern",1,33),("pattern",2,0)])]
 return [_case("boundary-"+name,"required-read-order",pat,string,result,reads) for name,pat,string,result,reads in specifications]
def literal_cases():
 specifications=[
  ("caret-literal-a",b"[^a]\0",b"a\0",1),
  ("caret-literal-caret",b"[^a]\0",b"^\0",1),
  ("caret-literal-b",b"[^a]\0",b"b\0",0),
  ("descending-range",b"[z-a]\0",b"m\0",0),
  ("descending-range-inverted",b"[!z-a]\0",b"m\0",1),
  ("range-final-dash",b"[a-]\0",b"-\0",1),
  ("leading-close",b"[]]\0",b"]\0",1),
  ("leading-close-inverted",b"[!]]\0",b"x\0",1),
  ("leading-close-inverted-miss",b"[!]]\0",b"]\0",0),
  ("malformed-opening",b"[\0",b"[\0",1),
  ("malformed-inversion",b"[!\0",b"[!\0",1),
  ("malformed-range",b"[a-\0",b"[a-\0",1),
  ("slash-ordinary",b"*\0",b"a/b\0",1),
  ("leading-dot-ordinary",b"*\0",b".hidden\0",1),
  ("newline-ordinary",b"?\0",b"\n\0",1),
  ("escaped-star",b"\\*\0",b"*\0",1),
  ("escaped-question",b"\\?\0",b"?\0",1),
  ("escaped-bracket",b"\\[\0",b"[\0",1),
  ("escaped-slash",b"\\\\\0",b"\\\0",1),
  ("bracket-backslash-ordinary",b"[\\]\0",b"\\\0",1),
  ("trailing-escape-after-literal",b"a\\\0",b"a\0",1),
  ("success-unused-pattern-suffix",b"a\0[",b"a\0\xff",1),
  ("trailing-star-unused-unterminated-string",b"*\0[",b"x\xfe\xfd",1),
  ("later-star-backtrack",b"*a*b\0",b"zaaab\0",1),
  ("star-zero",b"*ab\0",b"ab\0",1),
  ("star-retry",b"*ab\0",b"aab\0",1),
  ("star-retry-miss",b"*ab\0",b"aaa\0",0)]
 return [_case("literal-"+name,"explicit-original-semantics",p,s,value) for name,p,s,value in specifications]
def ordinary_cases():
 rows=[]
 for index,row in enumerate(original_test_vectors()):
  rows.append(_case("linux-"+str(index),"fixed-KUnit-data",row["pattern_c_literal"].encode()+b"\0",row["string_c_literal"].encode()+b"\0",int(row["expected"])))
 rows.extend(literal_cases())
 for value in range(1,256):
  byte=bytes([value])
  rows.append(_case("literal-byte-"+str(value),"unsigned-byte-literal",b"\\"+byte+b"\0",byte+b"\0",1))
  rows.append(_case("question-byte-"+str(value),"all-nonzero-bytes",b"?\0",byte+b"\0",1))
 patterns=[b"",b"a",b"?",b"*",b"a*",b"*a",b"?*",b"*?",b"*a*",b"[ab]",b"[!a]",b"[]a]",b"[a-]",b"[",b"\\",b"**a"]
 strings=[b"",b"a",b"b",b"aa",b"ab",b"ba",b"/.\n"]
 for pi,pattern in enumerate(patterns):
  for si,string in enumerate(strings):
   rows.append(_case("product-"+str(pi)+"-"+str(si),"small-independent-language-grid",pattern+b"\0",string+b"\0"))
 for size in (1,2,7,31,127):
  rows.append(_case("retry-width-"+str(size),"longer-last-star-retry",b"*"+b"a"*size+b"b\0",b"a"*(size+3)+b"b\0",1))
  rows.append(_case("retry-miss-"+str(size),"longer-last-star-miss",b"*"+b"a"*size+b"b\0",b"a"*(size+3)+b"c\0",0))
 return rows
def invalid_shape_cases():
 rows=[]
 for index,(pl,sl) in enumerate(((1<<63,1),(1,1<<63),(MASK64,MASK64))):
  row=_case("shape-"+str(index),"raw-ABI-no-access-shape",b"\0",b"\0",BAD,[])
  row["declared_lengths"]={"pattern":pl,"string":sl};row["expect_no_access"]=True;rows.append(row)
 return rows
def controls():
 specifications=[
  ("question-matches-nul",b"?\0",b"\0\0",0,1),
  ("class-caret-negation",b"[!a]\0",b"b\0",1,0),
  ("star-skip-byte",b"*a\0",b"ba\0",1,0)]
 rows=[]
 for variant,p,s,correct,wrong in specifications:
  row=_case("incorrect-"+variant,"incorrect-source-witness",p,s,correct)
  row.update(variant=variant,wrong_return_code=wrong);rows.append(row)
 return rows
def literal_checks():
 rows=ordinary_cases()+boundary_cases()+invalid_shape_cases();checked=[];regex_checked=0
 for row in rows:
  result=expected(row)["return_code"]
  if "literal_return" in row:
   require(result==row["literal_return"],"Literal oracle differs: "+row["id"])
   checked.append({"id":row["id"],"result":result})
  roots=row["roots"];p=bytes.fromhex(roots["pattern"]);s=bytes.fromhex(roots["string"])
  if "declared_lengths" not in row and b"\0" in p and b"\0" in s:
   require(result==regular_expression_model(p,s),"Memoized graph/regular language difference: "+row["id"]);regex_checked+=1
 for row in controls():
  require(expected(row)["return_code"]==row["literal_return"]!=row["wrong_return_code"],"Incorrect witness is not distinguishing")
 return {"literal_results":checked,"literal_count":len(checked),"independent_regex_checks":regex_checked,
         "fixed_kernel_rows":64,"original_kernel_tests_executed":False}
