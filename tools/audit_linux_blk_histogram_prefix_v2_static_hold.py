#!/usr/bin/env python3
"""Read-only audit of the old and new already-built anonymous supplied-count DSOs.

This script cannot execute either DSO. Strict failures remain HOLD. The new
candidate is stored only under validation, not selected src.
"""
import argparse,hashlib,importlib.util,json,re,subprocess
from pathlib import Path
R=Path(__file__).resolve().parents[1];V=R/"validation/native-linux-blk-histogram-prefix-v2-20261224"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
PINS={
 "old":{"source_sha256":"a04d2a278aa73e3bc6c90840e6f7c4c7bf05f26f84c187d1332168b24dba960f","object_sha256":"29121fbd19659e4b50c1539374f2405707ef26421c17c70ad9e6def2e7c1c6fe","dso_sha256":"07561db4970aa17b97c23cf18dce69fafa70d8cc760d495781c6012208c8cbdf","static_receipt_sha256":"cf1d76fcbc547c84ba1f9ecc3467c4e8b692193dee97572fe180d3e5f5f2bd0e","strict_expected":19912,"raw_expected":5264},
 "fast":{"source_sha256":"5fb346192d01ad4add9ae614e8ed931b2c82ddb5004bb54b4d19d5efd8a57604","object_sha256":"ceeae2031e048437cd87f768dfefbc63eab975af20716c753fb07ece8db1bebb","dso_sha256":"66df539ae4f3413d947a75e3a59dad567420305cac7fe730443128ca32c86c84","static_receipt_sha256":"8afb825a17cabce78f268209103da7ed2fbf7db74334652e24d266b80eba5704","strict_expected":21112,"raw_expected":5664},
 "provider":{"source_sha256":"5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d","object_sha256":"541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b","ref":"e92c01b757c0419a53a4604a61487a661a639cce","blob":"85a3b3626d227464a255cff9bcd17dd820f42f06"}}
def sha(b):return hashlib.sha256(b).hexdigest()
def check(p,h):assert sha(p.read_bytes())==h,(p,h)
def run(*a):return subprocess.check_output(list(map(str,a))).decode()
def main():
 p=argparse.ArgumentParser()
 for k in ("old-source","provider-source","old-receipt","artifact-dir","decoder"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();d=a.artifact_dir
 check(a.decoder,DEC);check(a.old_source,PINS["old"]["source_sha256"]);check(V/"candidate.HOLD.hepta.txt",PINS["fast"]["source_sha256"]);check(a.provider_source,PINS["provider"]["source_sha256"]);check(d/"provider.o",PINS["provider"]["object_sha256"])
 oldreceipt=json.loads(a.old_receipt.read_text());assert oldreceipt["comparison_rows"]==30645 and oldreceipt["transcript_sha256"]=="90f1a0e66a4a5e42a515b62efc487b5afbb8dbba4aec40737c8b3b6ebdc0cb44"
 assert hashlib.sha1(f"blob {a.old_receipt.stat().st_size}\0".encode()+a.old_receipt.read_bytes()).hexdigest()=="31fada4016f843e3c2818239c2450a0a6610f54b"
 spec=importlib.util.spec_from_file_location("strict",a.decoder);an=importlib.util.module_from_spec(spec);spec.loader.exec_module(an);allfn=1+len(re.findall(rb'^fn ',a.provider_source.read_bytes(),re.M));results={}
 for k in ("old","fast"):
  o=d/(k+".o");so=d/(k+".so");pin=PINS[k];check(o,pin["object_sha256"]);check(so,pin["dso_sha256"])
  path=V/(k+"-strict.json");check(path,pin["static_receipt_sha256"]);historical=json.loads(path.read_text())
  an.NAMES={x.split()[-1] for x in run("nm","-D","--defined-only",so).splitlines()}
  actual=an.analyze(so,allfn);assert actual==historical and actual["engineering_hold"]==1 and actual["engineering_pass"]==20
  entry=actual["entries"]["native_linux_blk_histogram_rank_values_v1"];assert entry["native_SP_excursion_bound"]==pin["raw_expected"] and entry["old_engineering_formula_bytes"]==pin["strict_expected"] and not entry["old_16KiB_engineering_bound_pass"]
  rel=run("readelf","-Wr",o);symbols=re.findall(r'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',rel)
  expected=(["native_linux_get_unaligned_le32_v1"]*3+["native_linux_put_unaligned_le32_v1"]*3 if k=="old" else ["native_linux_get_unaligned_le32_v1"]+["native_linux_get_unaligned_le64_v1"]*4+["native_linux_put_unaligned_le32_v1"]*3);assert sorted(symbols)==sorted(expected)
  results[k]={"strict_static_exact_historical":True,"entry":entry,"frame_graph_sha256":actual["frame_graph_sha256"],"actual_relocations":symbols,"executed":False}
 print(json.dumps({"schema":"native-linux-blk-histogram-prefix-v2-static-hold","status":"HOLD_BOTH_EXCEED_UNCHANGED_STRICT_16K_BOUND","scope":"Already-approved synthetic eight supplied unsigned counts and percentile only. No actual reset/control/timer/IO/kernel. Valid percentile preflight retained, source intends four fixed pair reads and binary wide-prefix comparisons with old u32 wrap and no out-of-range reads. Candidate did not pass strict gate; no semantic/cost/actual guard result claimed.","pins":PINS,"results":results,"prior_original_corpus_rows":oldreceipt["comparison_rows"],"prior_original_corpus_transcript_sha256":oldreceipt["transcript_sha256"],"candidate_new_original_corpus_calls":0,"candidate_new_guard_calls":0,"candidate_cost_runs":0,"compiled_artifacts_executed":0,"new_default_selected":False,"existing_strict_bound_bytes":16384,"initial_source_compile_refused_empty_output_sha256":"b7c0b6dfb6d9d2ef3eb756df1b820de3acde50f44a36eac0db88ffbc0f29db33","initial_refusal_correction":"duplicate SSA variable spelling only","actual_linux_replacements":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
