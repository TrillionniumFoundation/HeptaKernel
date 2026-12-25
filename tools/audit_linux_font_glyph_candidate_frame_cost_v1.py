#!/usr/bin/env python3
"""Exact local numeric candidate frame/paired-cost evidence index; no implementation change."""
import argparse,hashlib,json,re
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def load(rel,expected):
 p=R/'validation'/rel;b=p.read_bytes();assert sha(b)==expected;return json.loads(b),sha(b)
def add(rows,label,scope,stack,entry,source_names,receipt):
 e=stack['entries'][entry];raw=e['native_SP_excursion_bound'];bound=e['old_engineering_formula_bytes']
 assert bound==4120+3*raw and e['old_16KiB_engineering_bound_pass']==(bound<=16384)
 files=[]
 for n in source_names:
  p=R/'src'/(n+'.hepta');b=p.read_bytes();files.append({'path':'src/'+n+'.hepta','source_sha256':sha(b),'functions':len(re.findall(rb'(?m)^fn ',b)),'blocks':len(re.findall(rb'(?m)^block ',b))})
 rows.append({'candidate':label,'scope':scope,'entry':entry,'receipt_sha256':receipt,'sources':files,'native_raw_stack_bound':raw,'original_conservative_bound':bound,'strict_pass':bound<=16384,'raw_headroom_or_shortfall':4088-raw,'conservative_headroom_or_shortfall':16384-bound,'maximum_byte_path_depth':e['max_byte_path_depth'],'decoded_text_bytes':stack['decoded_text_bytes'],'decoded_instructions':stack['decoded_instructions'],'frames':stack['frames'],'frame_slots':stack['frame_slots'],'page_probes':stack['page_probes']})
def main():
 p=argparse.ArgumentParser();p.add_argument('--report',required=True,type=Path);a=p.parse_args();rows=[]
 old,h=load('native-linux-font-glyph-values-v1-20261224/receipt.json','37da8ce6e22614310c831cc3b19adad22548a9a802dc33bae3aacaeed0a0d2de')
 add(rows,'original','all modes',old['static_stack'],'native_linux_font_glyph_rotate_supplied_v1',['linux_font_glyph_rotate_supplied_v1'],h)
 affine,h=load('native-linux-font-glyph-rotate-affine-cost-v1-20261225/affine_cost_a.json','03abaaeb887e2dda9a43d032937d1c82af049699e55a54261781e27e324f7500')
 add(rows,'affine','all modes',affine['affine_static_stack'],'native_linux_font_glyph_rotate_affine_supplied_v1',['linux_font_glyph_rotate_affine_supplied_v1'],h)
 byte,h=load('native-linux-font-glyph-rotate180-byte-cost-v1-20261225/cost_a.json','2559f633fb7fa7d914d3870db61d890fff8e750add4cba8f319a9c1ccb11bd5e')
 add(rows,'byte180','mode180 only',byte['static_stack'],'native_linux_font_glyph_rotate180_byte_supplied_v1',['linux_font_glyph_rotate180_byte_supplied_v1'],h)
 tile,h=load('native-linux-font-glyph-rotate90-270-tile-cost-v1-20261225/cost_a.json','b83591e434bae116d843c7c94fe4c7901c859d660718636aa1c175e3037ac94a')
 for p0,n in zip(tile['profiles'],['linux_font_glyph_rotate90_270_tile_supplied_v1','linux_font_glyph_rotate90_270_tile_inline_supplied_v1']):
  add(rows,'tile_'+p0['tag'],'modes90/270 only',p0['static_stack'],'native_'+n,[n],h)
 typed,h=load('native-linux-font-glyph-rotate-optimized-cost-v1-20261225/cost_a.json','5d991f853bd81b8e579b71a13dbd695d0dd93462c065b605761a5635e5c5d9c2')
 add(rows,'typed dispatcher','all modes, whole linked path',typed['linked_profiles'][0]['static_stack'],'native_linux_font_glyph_rotate_optimized_supplied_v1',[x[1] for x in typed['pins']],h)
 unified,h=load('native-linux-font-glyph-rotate-unified-tile-cost-v1-20261225/cost_a.json','1c223b4e8dfe0c89386ea9186896031aea74ff8f218b164a84682a5b45c5d330')
 add(rows,'unified','all modes, one object',unified['cold_profiles'][0]['static_stack'],'native_linux_font_glyph_rotate_unified_tile_supplied_v1',['linux_font_glyph_rotate_unified_tile_supplied_v1'],h)
 by={x['candidate']:x for x in rows};assert by['typed dispatcher']['native_raw_stack_bound']-by['byte180']['native_raw_stack_bound']==1008
 report={'schema':'ordinary-local-glyph-frame-cost-audit-v1','status':'EXACT_PRIOR_FRAME_EVIDENCE_INDEX_STRICT_FULL_FAST_ROUTE_HOLD','original_conservative_formula':'3 * native_SP_excursion_bound + 4120','original_limit_bytes':16384,'maximum_raw_bound_bytes':4088,'rows':rows,'observed_full_typed_raw_extra_over_max_provider':1008,'minimum_full_typed_raw_reduction_for_strict_pass':888,'minimum_unified_raw_reduction_for_strict_pass':2296,'scope':'Index of exact previous anonymous local numerical glyph candidate receipts and source shapes. Not a new runtime or compiler test, no production or kernel adoption. Narrow provider gates do not imply full route gate; the original full and affine candidates pass strict stack but are slower than original C, typed and unified remain HOLD. No compiler or gate thresholds altered.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'minimum_full_typed_raw_reduction_for_strict_pass':888,'minimum_unified_raw_reduction_for_strict_pass':2296}))
if __name__=='__main__':main()
