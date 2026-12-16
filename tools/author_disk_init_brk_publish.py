#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose an inactive heap-publication draft from reviewed HIA source.

AUTHORED is literal HIA, not native machine code. The retained legacy bodies
and read-only logical admission are bound to complete predecessor source
identities. Only the pinned native kernel compiler may emit this candidate.
The earlier offline candidate's compilation does not qualify these bytes.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_brk_publish.hepta'
ABI=ROOT/'compatibility/disk-init-brk-publish-abi.json'
LEGACY=ROOT/'src/disk_init_arena_anon_publish.hepta'
SHADOW=ROOT/'src/disk_init_brk_shadow.hepta'
SHARED=ROOT/'compatibility/disk-init-shared-vm-v2.json'
LEGACY_SHA='8a9ee4bb19cd1e2adb6b5b937e38de016038d77020859d9e51361dd0eb4b0e6a'
SHADOW_SHA='ff45ba534cb4385eca45aac3519596fe1af2c29c29cefe4fd9b9d907cf974115'
SHARED_SHA='da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a'
SOURCE_SHA='b49b0163655f3036fc56918a4242af0a93dedef3b537311af331974d3c88d0d2'
HEADER=b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
LOGICAL=('hs_admit','hs_book','hs_transition','hsb_valid_state','hsb_decision',
 'hsb_target','hsb_page_end','hsb_span','hsb_plan_word','hsb_match_plan')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

AUTHORED=r'''fn f0(request:u64,request_bytes:u64,current:u64,current_bytes:u64,candidate:u64,candidate_bytes:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(request:u64,request_bytes:u64,current:u64,current_bytes:u64,candidate:u64,candidate_bytes:u64)
  route_v1:u64 = const() {"value":1536}
  route_v2:bool = compare.eq(request_bytes,route_v1)
  branch route_v2 heap(request,request_bytes,current,current_bytes,candidate,candidate_bytes) legacy(request,request_bytes,current,current_bytes,candidate,candidate_bytes)
block heap(f0__heap__request:u64,f0__heap__request_bytes:u64,f0__heap__current:u64,f0__heap__current_bytes:u64,f0__heap__candidate:u64,f0__heap__candidate_bytes:u64)
  route_v3:u64 = call(f0__heap__request,f0__heap__request_bytes,f0__heap__current,f0__heap__current_bytes,f0__heap__candidate,f0__heap__candidate_bytes) {"function":"bp_heap"}
  ret(route_v3)
block legacy(f0__legacy__request:u64,f0__legacy__request_bytes:u64,f0__legacy__current:u64,f0__legacy__current_bytes:u64,f0__legacy__candidate:u64,f0__legacy__candidate_bytes:u64)
  route_v4:u64 = call(f0__legacy__request,f0__legacy__request_bytes,f0__legacy__current,f0__legacy__current_bytes,f0__legacy__candidate,f0__legacy__candidate_bytes) {"function":"bp_legacy"}
  ret(route_v4)
end
fn bp_heap(request:u64,request_bytes:u64,current:u64,current_bytes:u64,candidate:u64,candidate_bytes:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(request:u64,request_bytes:u64,current:u64,current_bytes:u64,candidate:u64,candidate_bytes:u64)
  route_v5:u64 = x86.rflags.read()
  route_v6:u64 = const() {"value":512}
  route_v7:u64 = bit.and(route_v5,route_v6)
  route_v8:u64 = const() {"value":0}
  route_v9:bool = compare.eq(route_v7,route_v8)
  branch route_v9 mode(request,request_bytes,current,current_bytes,candidate,candidate_bytes) busy()
block mode(bp_heap__mode__request:u64,bp_heap__mode__request_bytes:u64,bp_heap__mode__current:u64,bp_heap__mode__current_bytes:u64,bp_heap__mode__candidate:u64,bp_heap__mode__candidate_bytes:u64)
  route_v10:bool = call() {"function":"av_mode"}
  branch route_v10 geometry(bp_heap__mode__request,bp_heap__mode__request_bytes,bp_heap__mode__current,bp_heap__mode__current_bytes,bp_heap__mode__candidate,bp_heap__mode__candidate_bytes) invalid()
block geometry(bp_heap__geometry__request:u64,bp_heap__geometry__request_bytes:u64,bp_heap__geometry__current:u64,bp_heap__geometry__current_bytes:u64,bp_heap__geometry__candidate:u64,bp_heap__geometry__candidate_bytes:u64)
  route_v11:u64 = const() {"value":1536}
  route_v12:bool = compare.eq(bp_heap__geometry__request_bytes,route_v11)
  route_v13:u64 = const() {"value":4096}
  route_v14:bool = compare.eq(bp_heap__geometry__current_bytes,route_v13)
  route_v15:u64 = const() {"value":4096}
  route_v16:bool = compare.eq(bp_heap__geometry__candidate_bytes,route_v15)
  route_v17:bool = call(bp_heap__geometry__request,bp_heap__geometry__current,bp_heap__geometry__candidate) {"function":"bp_geometry"}
  route_v18:bool = bool.and(route_v12,route_v14)
  route_v19:bool = bool.and(route_v18,route_v16)
  route_v20:bool = bool.and(route_v19,route_v17)
  branch route_v20 packet(bp_heap__geometry__request,bp_heap__geometry__current,bp_heap__geometry__candidate) invalid()
block packet(bp_heap__packet__request:u64,bp_heap__packet__current:u64,bp_heap__packet__candidate:u64)
  route_v21:bool = call(bp_heap__packet__request,bp_heap__packet__current,bp_heap__packet__candidate) {"function":"bp_header"}
  branch route_v21 hardware(bp_heap__packet__request,bp_heap__packet__current,bp_heap__packet__candidate) invalid()
block hardware(bp_heap__hardware__request:u64,bp_heap__hardware__current:u64,bp_heap__hardware__candidate:u64)
  route_v22:u64 = const() {"value":24}
  route_v23:u64 = call(bp_heap__hardware__request,route_v22) {"function":"av_load64"}
  route_v24:u64 = x86.cr3.read()
  route_v25:bool = compare.eq(route_v23,route_v24)
  branch route_v25 parents(bp_heap__hardware__request,bp_heap__hardware__current,bp_heap__hardware__candidate) stale()
block parents(bp_heap__parents__request:u64,bp_heap__parents__current:u64,bp_heap__parents__candidate:u64)
  route_v26:bool = call(bp_heap__parents__request) {"function":"ap_parents"}
  branch route_v26 identity(bp_heap__parents__request,bp_heap__parents__current,bp_heap__parents__candidate) stale()
block identity(bp_heap__identity__request:u64,bp_heap__identity__current:u64,bp_heap__identity__candidate:u64)
  route_v27:bool = call(bp_heap__identity__request) {"function":"bp_identity"}
  branch route_v27 context(bp_heap__identity__request,bp_heap__identity__current,bp_heap__identity__candidate) stale()
block context(bp_heap__context__request:u64,bp_heap__context__current:u64,bp_heap__context__candidate:u64)
  route_v28:bool = call(bp_heap__context__request,bp_heap__context__current,bp_heap__context__candidate) {"function":"bp_context"}
  branch route_v28 custody(bp_heap__context__request,bp_heap__context__current,bp_heap__context__candidate) bad_state()
block custody(bp_heap__custody__request:u64,bp_heap__custody__current:u64,bp_heap__custody__candidate:u64)
  route_v29:bool = call(bp_heap__custody__request) {"function":"bp_custody"}
  branch route_v29 logical(bp_heap__custody__request,bp_heap__custody__current,bp_heap__custody__candidate) bad_state()
block logical(bp_heap__logical__request:u64,bp_heap__logical__current:u64,bp_heap__logical__candidate:u64)
  route_v30:u64 = const() {"value":128}
  route_v31:u64 = int.add.wrap(bp_heap__logical__request,route_v30)
  route_v32:bool = call(route_v31) {"function":"hs_admit"}
  branch route_v32 anonymous(bp_heap__logical__request,bp_heap__logical__current,bp_heap__logical__candidate) bad_state()
block anonymous(bp_heap__anonymous__request:u64,bp_heap__anonymous__current:u64,bp_heap__anonymous__candidate:u64)
  route_v33:u64 = const() {"value":120}
  route_v34:u64 = call(bp_heap__anonymous__request,route_v33) {"function":"av_load64"}
  route_v35:bool = call(bp_heap__anonymous__current) {"function":"ap_table"}
  route_v36:bool = call(route_v34,bp_heap__anonymous__current) {"function":"bp_anon_binding"}
  route_v37:bool = bool.and(route_v35,route_v36)
  branch route_v37 tables(bp_heap__anonymous__request,bp_heap__anonymous__current,bp_heap__anonymous__candidate) bad_state()
block tables(bp_heap__tables__request:u64,bp_heap__tables__current:u64,bp_heap__tables__candidate:u64)
  route_v38:bool = call(bp_heap__tables__request,bp_heap__tables__candidate) {"function":"bp_tables"}
  branch route_v38 publish(bp_heap__tables__request,bp_heap__tables__candidate) bad_state()
block publish(bp_heap__publish__request:u64,bp_heap__publish__candidate:u64)
  route_v39:u64 = const() {"value":24}
  route_v40:u64 = call(bp_heap__publish__request,route_v39) {"function":"av_load64"}
  route_v41:u64 = const() {"value":248}
  route_v42:u64 = call(bp_heap__publish__request,route_v41) {"function":"av_load64"}
  route_v43:u64 = const() {"value":1073774592}
  route_v44:u64 = int.sub.wrap(route_v42,route_v43)
  route_v45:u64 = const() {"value":12}
  route_v46:u64 = int.shr.checked(route_v44,route_v45)
  route_v47:u64 = const() {"value":264}
  route_v48:u64 = call(bp_heap__publish__request,route_v47) {"function":"av_load64"}
  route_v49:u64 = call(route_v40,bp_heap__publish__candidate,route_v46,route_v48) {"function":"bp_publish"}
  ret(route_v49)
block invalid()
  route_v50:u64 = const() {"value":6}
  ret(route_v50)
block stale()
  route_v51:u64 = const() {"value":9}
  ret(route_v51)
block bad_state()
  route_v52:u64 = const() {"value":10}
  ret(route_v52)
block busy()
  route_v53:u64 = const() {"value":16}
  ret(route_v53)
end
fn bp_geometry(request:u64,current:u64,candidate:u64) -> (bool) effects() entry(start)
block start(request:u64,current:u64,candidate:u64)
  route_v54:u64 = const() {"value":1536}
  route_v55:u64 = const() {"value":7}
  route_v56:bool = call(request,route_v54,route_v55) {"function":"av_numeric"}
  route_v57:u64 = const() {"value":4096}
  route_v58:u64 = const() {"value":4095}
  route_v59:bool = call(current,route_v57,route_v58) {"function":"av_numeric"}
  route_v60:u64 = const() {"value":4096}
  route_v61:u64 = const() {"value":4095}
  route_v62:bool = call(candidate,route_v60,route_v61) {"function":"av_numeric"}
  route_v63:u64 = const() {"value":1536}
  route_v64:u64 = const() {"value":4096}
  route_v65:bool = call(request,route_v63,current,route_v64) {"function":"av_disjoint"}
  route_v66:u64 = const() {"value":1536}
  route_v67:u64 = const() {"value":4096}
  route_v68:bool = call(request,route_v66,candidate,route_v67) {"function":"av_disjoint"}
  route_v69:u64 = const() {"value":4096}
  route_v70:u64 = const() {"value":4096}
  route_v71:bool = call(current,route_v69,candidate,route_v70) {"function":"av_disjoint"}
  route_v72:u64 = const() {"value":4095}
  route_v73:u64 = bit.and(request,route_v72)
  route_v74:u64 = const() {"value":2048}
  route_v75:bool = compare.eq(route_v73,route_v74)
  route_v76:u64 = const() {"value":4096}
  route_v77:u64 = int.add.wrap(current,route_v76)
  route_v78:bool = compare.eq(route_v77,candidate)
  route_v79:u64 = const() {"value":4096}
  route_v80:u64 = int.add.wrap(candidate,route_v79)
  route_v81:bool = compare.eq(route_v80,current)
  route_v82:bool = bool.or(route_v78,route_v81)
  route_v83:bool = bool.and(route_v56,route_v59)
  route_v84:bool = bool.and(route_v83,route_v62)
  route_v85:bool = bool.and(route_v84,route_v65)
  route_v86:bool = bool.and(route_v85,route_v68)
  route_v87:bool = bool.and(route_v86,route_v71)
  route_v88:bool = bool.and(route_v87,route_v75)
  route_v89:bool = bool.and(route_v88,route_v82)
  ret(route_v89)
end
fn bp_header(request:u64,current:u64,candidate:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64,current:u64,candidate:u64)
  route_v90:u64 = const() {"value":24}
  route_v91:u64 = call(request,route_v90) {"function":"av_load64"}
  route_v92:u64 = const() {"value":32}
  route_v93:u64 = call(request,route_v92) {"function":"av_load64"}
  route_v94:u64 = const() {"value":40}
  route_v95:u64 = call(request,route_v94) {"function":"av_load64"}
  route_v96:u64 = const() {"value":48}
  route_v97:u64 = call(request,route_v96) {"function":"av_load64"}
  route_v98:u64 = const() {"value":72}
  route_v99:u64 = call(request,route_v98) {"function":"av_load64"}
  route_v100:u64 = const() {"value":80}
  route_v101:u64 = call(request,route_v100) {"function":"av_load64"}
  route_v102:u64 = const() {"value":120}
  route_v103:u64 = call(request,route_v102) {"function":"av_load64"}
  route_v104:u64 = const() {"value":16}
  route_v105:u64 = call(request,route_v104) {"function":"av_load64"}
  route_v106:u64 = const() {"value":2}
  route_v107:bool = compare.eq(route_v105,route_v106)
  route_v108:u64 = const() {"value":3}
  route_v109:bool = compare.eq(route_v105,route_v108)
  route_v110:bool = bool.or(route_v107,route_v109)
  route_v111:u64 = const() {"value":0}
  route_v112:u64 = call(request,route_v111) {"function":"av_load64"}
  route_v113:u64 = const() {"value":3544386028158733128}
  route_v114:bool = compare.eq(route_v112,route_v113)
  route_v115:u64 = const() {"value":8}
  route_v116:u64 = call(request,route_v115) {"function":"av_load64"}
  route_v117:u64 = const() {"value":1}
  route_v118:bool = compare.eq(route_v116,route_v117)
  route_v119:u64 = const() {"value":1048576}
  route_v120:bool = compare.eq(route_v99,route_v119)
  route_v121:bool = compare.gt(route_v101,route_v99)
  route_v122:u64 = const() {"value":6156288}
  route_v123:bool = compare.le(route_v101,route_v122)
  route_v124:u64 = const() {"value":4095}
  route_v125:u64 = bit.and(route_v101,route_v124)
  route_v126:u64 = const() {"value":0}
  route_v127:bool = compare.eq(route_v125,route_v126)
  route_v128:u64 = const() {"value":24576}
  route_v129:u64 = const() {"value":4095}
  route_v130:bool = call(route_v91,route_v128,route_v129) {"function":"av_numeric"}
  route_v131:u64 = const() {"value":65600}
  route_v132:u64 = const() {"value":4095}
  route_v133:bool = call(route_v103,route_v131,route_v132) {"function":"av_numeric"}
  route_v134:u64 = const() {"value":4096}
  route_v135:u64 = int.add.wrap(route_v91,route_v134)
  route_v136:bool = compare.eq(route_v93,route_v135)
  route_v137:u64 = const() {"value":8192}
  route_v138:u64 = int.add.wrap(route_v91,route_v137)
  route_v139:bool = compare.eq(route_v95,route_v138)
  route_v140:u64 = const() {"value":16384}
  route_v141:u64 = int.add.wrap(route_v91,route_v140)
  route_v142:bool = compare.eq(route_v97,route_v141)
  route_v143:u64 = const() {"value":56}
  route_v144:u64 = call(request,route_v143) {"function":"av_load64"}
  route_v145:bool = compare.eq(route_v144,current)
  route_v146:u64 = const() {"value":64}
  route_v147:u64 = call(request,route_v146) {"function":"av_load64"}
  route_v148:bool = compare.eq(route_v147,candidate)
  route_v149:u64 = const() {"value":88}
  route_v150:u64 = call(request,route_v149) {"function":"av_load64"}
  route_v151:u64 = const() {"value":1073774592}
  route_v152:bool = compare.eq(route_v150,route_v151)
  route_v153:u64 = const() {"value":96}
  route_v154:u64 = call(request,route_v153) {"function":"av_load64"}
  route_v155:u64 = const() {"value":64}
  route_v156:bool = compare.eq(route_v154,route_v155)
  route_v157:u64 = const() {"value":104}
  route_v158:u64 = call(request,route_v157) {"function":"av_load64"}
  route_v159:u64 = const() {"value":12587008}
  route_v160:bool = compare.eq(route_v158,route_v159)
  route_v161:u64 = const() {"value":112}
  route_v162:u64 = call(request,route_v161) {"function":"av_load64"}
  route_v163:u64 = const() {"value":67108864}
  route_v164:bool = compare.eq(route_v162,route_v163)
  route_v165:u64 = const() {"value":2048}
  route_v166:u64 = int.add.wrap(route_v103,route_v165)
  route_v167:bool = compare.eq(request,route_v166)
  route_v168:u64 = const() {"value":24576}
  route_v169:bool = call(route_v99,route_v101,route_v91,route_v168) {"function":"av_extent"}
  route_v170:u64 = const() {"value":65600}
  route_v171:bool = call(route_v99,route_v101,route_v103,route_v170) {"function":"av_extent"}
  route_v172:u64 = const() {"value":4096}
  route_v173:bool = call(route_v99,route_v101,current,route_v172) {"function":"av_extent"}
  route_v174:u64 = const() {"value":4096}
  route_v175:bool = call(route_v99,route_v101,candidate,route_v174) {"function":"av_extent"}
  route_v176:u64 = const() {"value":24576}
  route_v177:u64 = const() {"value":65600}
  route_v178:bool = call(route_v91,route_v176,route_v103,route_v177) {"function":"av_disjoint"}
  route_v179:u64 = const() {"value":32768}
  route_v180:u64 = int.add.wrap(route_v103,route_v179)
  route_v181:u64 = const() {"value":36864}
  route_v182:u64 = int.add.wrap(route_v103,route_v181)
  route_v183:bool = compare.eq(current,route_v180)
  route_v184:bool = compare.eq(candidate,route_v182)
  route_v185:bool = bool.and(route_v183,route_v184)
  route_v186:bool = compare.eq(current,route_v182)
  route_v187:bool = compare.eq(candidate,route_v180)
  route_v188:bool = bool.and(route_v186,route_v187)
  route_v189:bool = bool.or(route_v185,route_v188)
  route_v190:bool = bool.and(route_v114,route_v118)
  route_v191:bool = bool.and(route_v190,route_v110)
  route_v192:bool = bool.and(route_v191,route_v120)
  route_v193:bool = bool.and(route_v192,route_v121)
  route_v194:bool = bool.and(route_v193,route_v123)
  route_v195:bool = bool.and(route_v194,route_v127)
  route_v196:bool = bool.and(route_v195,route_v130)
  route_v197:bool = bool.and(route_v196,route_v133)
  route_v198:bool = bool.and(route_v197,route_v136)
  route_v199:bool = bool.and(route_v198,route_v139)
  route_v200:bool = bool.and(route_v199,route_v142)
  route_v201:bool = bool.and(route_v200,route_v145)
  route_v202:bool = bool.and(route_v201,route_v148)
  route_v203:bool = bool.and(route_v202,route_v152)
  route_v204:bool = bool.and(route_v203,route_v156)
  route_v205:bool = bool.and(route_v204,route_v160)
  route_v206:bool = bool.and(route_v205,route_v164)
  route_v207:bool = bool.and(route_v206,route_v167)
  route_v208:bool = bool.and(route_v207,route_v169)
  route_v209:bool = bool.and(route_v208,route_v171)
  route_v210:bool = bool.and(route_v209,route_v173)
  route_v211:bool = bool.and(route_v210,route_v175)
  route_v212:bool = bool.and(route_v211,route_v178)
  route_v213:bool = bool.and(route_v212,route_v189)
  ret(route_v213)
end
fn bp_identity(request:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64)
  route_v214:u64 = const() {"value":40}
  route_v215:u64 = call(request,route_v214) {"function":"av_load64"}
  route_v216:u64 = const() {"value":0}
  jump loop(route_v215,route_v216)
block loop(bp_identity__loop__pd:u64,bp_identity__loop__index:u64)
  route_v217:u64 = const() {"value":512}
  route_v218:bool = compare.lt(bp_identity__loop__index,route_v217)
  branch route_v218 entry(bp_identity__loop__pd,bp_identity__loop__index) yes()
block entry(bp_identity__entry__pd:u64,bp_identity__entry__index:u64)
  route_v219:u64 = const() {"value":8}
  route_v220:u64 = int.mul.wrap(bp_identity__entry__index,route_v219)
  route_v221:u64 = call(bp_identity__entry__pd,route_v220) {"function":"av_load64"}
  route_v222:u64 = const() {"value":2097152}
  route_v223:u64 = int.mul.wrap(bp_identity__entry__index,route_v222)
  route_v224:u64 = const() {"value":131}
  route_v225:u64 = bit.or(route_v223,route_v224)
  route_v226:u64 = const() {"value":18446744073709551519}
  route_v227:u64 = bit.and(route_v221,route_v226)
  route_v228:bool = compare.eq(route_v227,route_v225)
  route_v229:u64 = const() {"value":1}
  route_v230:u64 = int.add.wrap(bp_identity__entry__index,route_v229)
  branch route_v228 loop(bp_identity__entry__pd,route_v230) no()
block yes()
  route_v231:bool = const() {"value":true}
  ret(route_v231)
block no()
  route_v232:bool = const() {"value":false}
  ret(route_v232)
end
fn bp_context(request:u64,current:u64,candidate:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64,current:u64,candidate:u64)
  route_v233:u64 = const() {"value":120}
  route_v234:u64 = call(request,route_v233) {"function":"av_load64"}
  route_v235:u64 = const() {"value":0}
  route_v236:u64 = call(route_v234,route_v235) {"function":"av_load64"}
  route_v237:u64 = const() {"value":3616443566396951368}
  route_v238:bool = compare.eq(route_v236,route_v237)
  route_v239:u64 = const() {"value":8}
  route_v240:u64 = call(route_v234,route_v239) {"function":"av_load64"}
  route_v241:u64 = const() {"value":2}
  route_v242:bool = compare.eq(route_v240,route_v241)
  route_v243:u64 = const() {"value":16}
  route_v244:u64 = call(route_v234,route_v243) {"function":"av_load64"}
  route_v245:u64 = const() {"value":1048576}
  route_v246:bool = compare.eq(route_v244,route_v245)
  route_v247:u64 = const() {"value":72}
  route_v248:u64 = call(route_v234,route_v247) {"function":"av_load64"}
  route_v249:u64 = const() {"value":40960}
  route_v250:bool = compare.eq(route_v248,route_v249)
  route_v251:u64 = const() {"value":96}
  route_v252:u64 = call(route_v234,route_v251) {"function":"av_load64"}
  route_v253:u64 = const() {"value":1075838976}
  route_v254:bool = compare.eq(route_v252,route_v253)
  route_v255:u64 = const() {"value":104}
  route_v256:u64 = call(route_v234,route_v255) {"function":"av_load64"}
  route_v257:u64 = const() {"value":64}
  route_v258:bool = compare.eq(route_v256,route_v257)
  route_v259:u64 = const() {"value":112}
  route_v260:u64 = call(route_v234,route_v259) {"function":"av_load64"}
  route_v261:u64 = const() {"value":12587008}
  route_v262:bool = compare.eq(route_v260,route_v261)
  route_v263:u64 = const() {"value":120}
  route_v264:u64 = call(route_v234,route_v263) {"function":"av_load64"}
  route_v265:u64 = const() {"value":67108864}
  route_v266:bool = compare.eq(route_v264,route_v265)
  route_v267:u64 = const() {"value":136}
  route_v268:u64 = call(route_v234,route_v267) {"function":"av_load64"}
  route_v269:u64 = const() {"value":12288}
  route_v270:bool = compare.eq(route_v268,route_v269)
  route_v271:u64 = const() {"value":152}
  route_v272:u64 = call(route_v234,route_v271) {"function":"av_load64"}
  route_v273:u64 = const() {"value":12288}
  route_v274:bool = compare.eq(route_v272,route_v273)
  route_v275:u64 = const() {"value":160}
  route_v276:u64 = call(route_v234,route_v275) {"function":"av_load64"}
  route_v277:u64 = const() {"value":4096}
  route_v278:bool = compare.eq(route_v276,route_v277)
  route_v279:u64 = const() {"value":168}
  route_v280:u64 = call(route_v234,route_v279) {"function":"av_load64"}
  route_v281:u64 = const() {"value":544}
  route_v282:bool = compare.eq(route_v280,route_v281)
  route_v283:u64 = const() {"value":176}
  route_v284:u64 = call(route_v234,route_v283) {"function":"av_load64"}
  route_v285:u64 = const() {"value":4096}
  route_v286:bool = compare.eq(route_v284,route_v285)
  route_v287:u64 = const() {"value":184}
  route_v288:u64 = call(route_v234,route_v287) {"function":"av_load64"}
  route_v289:u64 = const() {"value":752}
  route_v290:bool = compare.eq(route_v288,route_v289)
  route_v291:u64 = const() {"value":192}
  route_v292:u64 = call(route_v234,route_v291) {"function":"av_load64"}
  route_v293:u64 = const() {"value":8736}
  route_v294:bool = compare.eq(route_v292,route_v293)
  route_v295:u64 = const() {"value":200}
  route_v296:u64 = call(route_v234,route_v295) {"function":"av_load64"}
  route_v297:u64 = const() {"value":16928}
  route_v298:bool = compare.eq(route_v296,route_v297)
  route_v299:u64 = const() {"value":208}
  route_v300:u64 = call(route_v234,route_v299) {"function":"av_load64"}
  route_v301:u64 = const() {"value":2048}
  route_v302:bool = compare.eq(route_v300,route_v301)
  route_v303:u64 = const() {"value":216}
  route_v304:u64 = call(route_v234,route_v303) {"function":"av_load64"}
  route_v305:u64 = const() {"value":24576}
  route_v306:bool = compare.eq(route_v304,route_v305)
  route_v307:u64 = const() {"value":224}
  route_v308:u64 = call(route_v234,route_v307) {"function":"av_load64"}
  route_v309:u64 = const() {"value":1073774592}
  route_v310:bool = compare.eq(route_v308,route_v309)
  route_v311:u64 = const() {"value":232}
  route_v312:u64 = call(route_v234,route_v311) {"function":"av_load64"}
  route_v313:u64 = const() {"value":1074036736}
  route_v314:bool = compare.eq(route_v312,route_v313)
  route_v315:u64 = const() {"value":240}
  route_v316:u64 = call(route_v234,route_v315) {"function":"av_load64"}
  route_v317:u64 = const() {"value":5184}
  route_v318:bool = compare.eq(route_v316,route_v317)
  route_v319:u64 = const() {"value":248}
  route_v320:u64 = call(route_v234,route_v319) {"function":"av_load64"}
  route_v321:u64 = const() {"value":0}
  route_v322:bool = compare.eq(route_v320,route_v321)
  route_v323:u64 = const() {"value":256}
  route_v324:u64 = call(route_v234,route_v323) {"function":"av_load64"}
  route_v325:u64 = const() {"value":3616443630821460808}
  route_v326:bool = compare.eq(route_v324,route_v325)
  route_v327:u64 = const() {"value":264}
  route_v328:u64 = call(route_v234,route_v327) {"function":"av_load64"}
  route_v329:u64 = const() {"value":2}
  route_v330:bool = compare.eq(route_v328,route_v329)
  route_v331:u64 = const() {"value":376}
  route_v332:u64 = call(route_v234,route_v331) {"function":"av_load64"}
  route_v333:u64 = const() {"value":0}
  route_v334:bool = compare.eq(route_v332,route_v333)
  route_v335:u64 = const() {"value":8192}
  route_v336:u64 = call(route_v234,route_v335) {"function":"av_load64"}
  route_v337:u64 = const() {"value":3544385890754644808}
  route_v338:bool = compare.eq(route_v336,route_v337)
  route_v339:u64 = const() {"value":8200}
  route_v340:u64 = call(route_v234,route_v339) {"function":"av_load64"}
  route_v341:u64 = const() {"value":1}
  route_v342:bool = compare.eq(route_v340,route_v341)
  route_v343:u64 = const() {"value":8216}
  route_v344:u64 = call(route_v234,route_v343) {"function":"av_load64"}
  route_v345:u64 = const() {"value":64}
  route_v346:bool = compare.eq(route_v344,route_v345)
  route_v347:u64 = const() {"value":8736}
  route_v348:u64 = call(route_v234,route_v347) {"function":"av_load64"}
  route_v349:u64 = const() {"value":3544385890754644808}
  route_v350:bool = compare.eq(route_v348,route_v349)
  route_v351:u64 = const() {"value":8744}
  route_v352:u64 = call(route_v234,route_v351) {"function":"av_load64"}
  route_v353:u64 = const() {"value":1}
  route_v354:bool = compare.eq(route_v352,route_v353)
  route_v355:u64 = const() {"value":8760}
  route_v356:u64 = call(route_v234,route_v355) {"function":"av_load64"}
  route_v357:u64 = const() {"value":64}
  route_v358:bool = compare.eq(route_v356,route_v357)
  route_v359:u64 = const() {"value":24}
  route_v360:u64 = call(route_v234,route_v359) {"function":"av_load64"}
  route_v361:u64 = const() {"value":80}
  route_v362:u64 = call(request,route_v361) {"function":"av_load64"}
  route_v363:bool = compare.eq(route_v360,route_v362)
  route_v364:u64 = const() {"value":32}
  route_v365:u64 = call(route_v234,route_v364) {"function":"av_load64"}
  route_v366:u64 = const() {"value":24}
  route_v367:u64 = call(request,route_v366) {"function":"av_load64"}
  route_v368:bool = compare.eq(route_v365,route_v367)
  route_v369:u64 = const() {"value":40}
  route_v370:u64 = call(route_v234,route_v369) {"function":"av_load64"}
  route_v371:u64 = const() {"value":32}
  route_v372:u64 = call(request,route_v371) {"function":"av_load64"}
  route_v373:bool = compare.eq(route_v370,route_v372)
  route_v374:u64 = const() {"value":48}
  route_v375:u64 = call(route_v234,route_v374) {"function":"av_load64"}
  route_v376:u64 = const() {"value":40}
  route_v377:u64 = call(request,route_v376) {"function":"av_load64"}
  route_v378:bool = compare.eq(route_v375,route_v377)
  route_v379:u64 = const() {"value":56}
  route_v380:u64 = call(route_v234,route_v379) {"function":"av_load64"}
  route_v381:u64 = const() {"value":48}
  route_v382:u64 = call(request,route_v381) {"function":"av_load64"}
  route_v383:bool = compare.eq(route_v380,route_v382)
  route_v384:u64 = const() {"value":64}
  route_v385:u64 = call(route_v234,route_v384) {"function":"av_load64"}
  route_v386:bool = compare.eq(route_v385,route_v234)
  route_v387:u64 = const() {"value":80}
  route_v388:u64 = call(route_v234,route_v387) {"function":"av_load64"}
  route_v389:u64 = const() {"value":32768}
  route_v390:u64 = int.add.wrap(route_v234,route_v389)
  route_v391:bool = compare.eq(route_v388,route_v390)
  route_v392:u64 = const() {"value":88}
  route_v393:u64 = call(route_v234,route_v392) {"function":"av_load64"}
  route_v394:u64 = const() {"value":36864}
  route_v395:u64 = int.add.wrap(route_v234,route_v394)
  route_v396:bool = compare.eq(route_v393,route_v395)
  route_v397:u64 = const() {"value":128}
  route_v398:u64 = call(route_v234,route_v397) {"function":"av_load64"}
  route_v399:u64 = const() {"value":40960}
  route_v400:u64 = int.add.wrap(route_v234,route_v399)
  route_v401:bool = compare.eq(route_v398,route_v400)
  route_v402:u64 = const() {"value":144}
  route_v403:u64 = call(route_v234,route_v402) {"function":"av_load64"}
  route_v404:u64 = const() {"value":53312}
  route_v405:u64 = int.add.wrap(route_v234,route_v404)
  route_v406:bool = compare.eq(route_v403,route_v405)
  route_v407:u64 = const() {"value":272}
  route_v408:u64 = call(route_v234,route_v407) {"function":"av_load64"}
  route_v409:u64 = const() {"value":8752}
  route_v410:u64 = call(route_v234,route_v409) {"function":"av_load64"}
  route_v411:u64 = const() {"value":768}
  route_v412:u64 = call(route_v234,route_v411) {"function":"av_load64"}
  route_v413:u64 = const() {"value":360}
  route_v414:u64 = call(route_v234,route_v413) {"function":"av_load64"}
  route_v415:u64 = const() {"value":280}
  route_v416:u64 = call(route_v234,route_v415) {"function":"av_load64"}
  route_v417:u64 = const() {"value":304}
  route_v418:u64 = call(route_v234,route_v417) {"function":"av_load64"}
  route_v419:u64 = const() {"value":368}
  route_v420:u64 = call(route_v234,route_v419) {"function":"av_load64"}
  route_v421:u64 = const() {"value":312}
  route_v422:u64 = call(route_v234,route_v421) {"function":"av_load64"}
  route_v423:u64 = const() {"value":1}
  route_v424:u64 = int.sub.wrap(route_v410,route_v423)
  route_v425:u64 = const() {"value":1}
  route_v426:u64 = int.sub.wrap(route_v408,route_v425)
  route_v427:u64 = int.add.wrap(route_v408,route_v424)
  route_v428:u64 = const() {"value":784}
  route_v429:u64 = call(route_v234,route_v428) {"function":"av_load64"}
  route_v430:u64 = const() {"value":4095}
  route_v431:u64 = int.add.wrap(route_v429,route_v430)
  route_v432:u64 = const() {"value":18446744073709547520}
  route_v433:u64 = bit.and(route_v431,route_v432)
  route_v434:u64 = const() {"value":1073774592}
  route_v435:u64 = int.sub.wrap(route_v433,route_v434)
  route_v436:u64 = const() {"value":12}
  route_v437:u64 = int.shr.checked(route_v435,route_v436)
  route_v438:u64 = const() {"value":1}
  route_v439:u64 = bit.and(route_v426,route_v438)
  route_v440:u64 = const() {"value":0}
  route_v441:bool = compare.eq(route_v416,route_v440)
  route_v442:u64 = const() {"value":32768}
  route_v443:u64 = int.add.wrap(route_v234,route_v442)
  route_v444:u64 = const() {"value":36864}
  route_v445:u64 = int.add.wrap(route_v234,route_v444)
  route_v446:u64 = select(route_v441,route_v443,route_v445)
  route_v447:u64 = const() {"value":0}
  route_v448:bool = compare.eq(route_v416,route_v447)
  route_v449:u64 = const() {"value":36864}
  route_v450:u64 = int.add.wrap(route_v234,route_v449)
  route_v451:u64 = const() {"value":32768}
  route_v452:u64 = int.add.wrap(route_v234,route_v451)
  route_v453:u64 = select(route_v448,route_v450,route_v452)
  route_v454:u64 = int.add.wrap(route_v418,route_v420)
  route_v455:u64 = const() {"value":53368}
  route_v456:u64 = call(route_v234,route_v455) {"function":"av_load64"}
  route_v457:u64 = const() {"value":0}
  route_v458:bool = compare.gt(route_v408,route_v457)
  route_v459:u64 = const() {"value":0}
  route_v460:bool = compare.gt(route_v410,route_v459)
  route_v461:u64 = const() {"value":8208}
  route_v462:u64 = call(route_v234,route_v461) {"function":"av_load64"}
  route_v463:bool = compare.eq(route_v408,route_v462)
  route_v464:bool = compare.eq(route_v416,route_v439)
  route_v465:u64 = const() {"value":352}
  route_v466:u64 = call(route_v234,route_v465) {"function":"av_load64"}
  route_v467:bool = compare.eq(route_v466,route_v426)
  route_v468:u64 = const() {"value":18446744073709551615}
  route_v469:u64 = int.sub.wrap(route_v468,route_v424)
  route_v470:bool = compare.le(route_v408,route_v469)
  route_v471:bool = compare.eq(route_v414,route_v427)
  route_v472:u64 = const() {"value":18446744073709551615}
  route_v473:bool = compare.lt(route_v414,route_v472)
  route_v474:u64 = const() {"value":18446744073709551615}
  route_v475:bool = compare.lt(route_v410,route_v474)
  route_v476:bool = compare.le(route_v410,route_v412)
  route_v477:bool = compare.eq(current,route_v446)
  route_v478:bool = compare.eq(candidate,route_v453)
  route_v479:u64 = const() {"value":1073774592}
  route_v480:bool = compare.ge(route_v429,route_v479)
  route_v481:u64 = const() {"value":1074036736}
  route_v482:bool = compare.le(route_v429,route_v481)
  route_v483:bool = compare.eq(route_v420,route_v437)
  route_v484:u64 = const() {"value":64}
  route_v485:bool = compare.le(route_v420,route_v484)
  route_v486:u64 = const() {"value":64}
  route_v487:bool = compare.le(route_v418,route_v486)
  route_v488:bool = compare.ge(route_v456,route_v454)
  route_v489:u64 = int.sub.wrap(route_v456,route_v454)
  route_v490:bool = compare.eq(route_v422,route_v489)
  route_v491:u64 = const() {"value":16}
  route_v492:u64 = call(request,route_v491) {"function":"av_load64"}
  route_v493:u64 = const() {"value":216}
  route_v494:u64 = call(request,route_v493) {"function":"av_load64"}
  route_v495:bool = compare.eq(route_v492,route_v494)
  route_v496:u64 = const() {"value":264}
  route_v497:u64 = call(request,route_v496) {"function":"av_load64"}
  route_v498:u64 = const() {"value":0}
  route_v499:bool = compare.gt(route_v497,route_v498)
  route_v500:u64 = const() {"value":1073774592}
  route_v501:bool = compare.eq(route_v429,route_v500)
  route_v502:u64 = const() {"value":0}
  route_v503:bool = compare.eq(route_v420,route_v502)
  route_v504:bool = bool.and(route_v501,route_v503)
  route_v505:u64 = const() {"value":1}
  route_v506:bool = compare.eq(route_v410,route_v505)
  route_v507:bool = bool.not(route_v506)
  route_v508:bool = bool.or(route_v507,route_v504)
  route_v509:u64 = const() {"value":0}
  route_v510:bool = compare.eq(route_v418,route_v509)
  route_v511:u64 = const() {"value":320}
  route_v512:u64 = call(route_v234,route_v511) {"function":"av_load64"}
  route_v513:u64 = const() {"value":0}
  route_v514:bool = compare.eq(route_v512,route_v513)
  route_v515:u64 = const() {"value":328}
  route_v516:u64 = call(route_v234,route_v515) {"function":"av_load64"}
  route_v517:u64 = const() {"value":0}
  route_v518:bool = compare.eq(route_v516,route_v517)
  route_v519:u64 = const() {"value":336}
  route_v520:u64 = call(route_v234,route_v519) {"function":"av_load64"}
  route_v521:u64 = const() {"value":0}
  route_v522:bool = compare.eq(route_v520,route_v521)
  route_v523:u64 = const() {"value":344}
  route_v524:u64 = call(route_v234,route_v523) {"function":"av_load64"}
  route_v525:u64 = const() {"value":0}
  route_v526:bool = compare.eq(route_v524,route_v525)
  route_v527:bool = bool.and(route_v510,route_v514)
  route_v528:bool = bool.and(route_v527,route_v518)
  route_v529:bool = bool.and(route_v528,route_v522)
  route_v530:bool = bool.and(route_v529,route_v526)
  route_v531:u64 = const() {"value":1}
  route_v532:bool = compare.eq(route_v408,route_v531)
  route_v533:bool = bool.not(route_v532)
  route_v534:bool = bool.or(route_v533,route_v530)
  route_v535:u64 = const() {"value":1408}
  route_v536:u64 = call(request,route_v535) {"function":"av_load64"}
  route_v537:u64 = const() {"value":1416}
  route_v538:u64 = call(request,route_v537) {"function":"av_load64"}
  route_v539:u64 = const() {"value":1424}
  route_v540:u64 = call(request,route_v539) {"function":"av_load64"}
  route_v541:u64 = const() {"value":1432}
  route_v542:u64 = call(request,route_v541) {"function":"av_load64"}
  route_v543:u64 = const() {"value":1440}
  route_v544:u64 = call(request,route_v543) {"function":"av_load64"}
  route_v545:u64 = const() {"value":1448}
  route_v546:u64 = call(request,route_v545) {"function":"av_load64"}
  route_v547:u64 = const() {"value":12587008}
  route_v548:bool = compare.ge(route_v536,route_v547)
  route_v549:u64 = const() {"value":67108864}
  route_v550:bool = compare.lt(route_v536,route_v549)
  route_v551:u64 = const() {"value":4095}
  route_v552:u64 = bit.and(route_v536,route_v551)
  route_v553:u64 = const() {"value":0}
  route_v554:bool = compare.eq(route_v552,route_v553)
  route_v555:u64 = const() {"value":12587008}
  route_v556:bool = compare.ge(route_v538,route_v555)
  route_v557:u64 = const() {"value":67108864}
  route_v558:bool = compare.lt(route_v538,route_v557)
  route_v559:u64 = const() {"value":4095}
  route_v560:u64 = bit.and(route_v538,route_v559)
  route_v561:u64 = const() {"value":0}
  route_v562:bool = compare.eq(route_v560,route_v561)
  route_v563:bool = compare.ne(route_v538,route_v536)
  route_v564:u64 = const() {"value":12587008}
  route_v565:bool = compare.ge(route_v540,route_v564)
  route_v566:u64 = const() {"value":67108864}
  route_v567:bool = compare.lt(route_v540,route_v566)
  route_v568:u64 = const() {"value":4095}
  route_v569:u64 = bit.and(route_v540,route_v568)
  route_v570:u64 = const() {"value":0}
  route_v571:bool = compare.eq(route_v569,route_v570)
  route_v572:bool = compare.ne(route_v540,route_v536)
  route_v573:bool = compare.ne(route_v540,route_v538)
  route_v574:u64 = const() {"value":12587008}
  route_v575:bool = compare.ge(route_v542,route_v574)
  route_v576:u64 = const() {"value":67108864}
  route_v577:bool = compare.lt(route_v542,route_v576)
  route_v578:u64 = const() {"value":4095}
  route_v579:u64 = bit.and(route_v542,route_v578)
  route_v580:u64 = const() {"value":0}
  route_v581:bool = compare.eq(route_v579,route_v580)
  route_v582:bool = compare.ne(route_v542,route_v536)
  route_v583:bool = compare.ne(route_v542,route_v538)
  route_v584:bool = compare.ne(route_v542,route_v540)
  route_v585:u64 = const() {"value":12587008}
  route_v586:bool = compare.ge(route_v544,route_v585)
  route_v587:u64 = const() {"value":67108864}
  route_v588:bool = compare.lt(route_v544,route_v587)
  route_v589:u64 = const() {"value":4095}
  route_v590:u64 = bit.and(route_v544,route_v589)
  route_v591:u64 = const() {"value":0}
  route_v592:bool = compare.eq(route_v590,route_v591)
  route_v593:bool = compare.ne(route_v544,route_v536)
  route_v594:bool = compare.ne(route_v544,route_v538)
  route_v595:bool = compare.ne(route_v544,route_v540)
  route_v596:bool = compare.ne(route_v544,route_v542)
  route_v597:u64 = const() {"value":12587008}
  route_v598:bool = compare.ge(route_v546,route_v597)
  route_v599:u64 = const() {"value":67108864}
  route_v600:bool = compare.lt(route_v546,route_v599)
  route_v601:u64 = const() {"value":4095}
  route_v602:u64 = bit.and(route_v546,route_v601)
  route_v603:u64 = const() {"value":0}
  route_v604:bool = compare.eq(route_v602,route_v603)
  route_v605:bool = compare.ne(route_v546,route_v536)
  route_v606:bool = compare.ne(route_v546,route_v538)
  route_v607:bool = compare.ne(route_v546,route_v540)
  route_v608:bool = compare.ne(route_v546,route_v542)
  route_v609:bool = compare.ne(route_v546,route_v544)
  route_v610:bool = bool.and(route_v238,route_v242)
  route_v611:bool = bool.and(route_v610,route_v246)
  route_v612:bool = bool.and(route_v611,route_v250)
  route_v613:bool = bool.and(route_v612,route_v254)
  route_v614:bool = bool.and(route_v613,route_v258)
  route_v615:bool = bool.and(route_v614,route_v262)
  route_v616:bool = bool.and(route_v615,route_v266)
  route_v617:bool = bool.and(route_v616,route_v270)
  route_v618:bool = bool.and(route_v617,route_v274)
  route_v619:bool = bool.and(route_v618,route_v278)
  route_v620:bool = bool.and(route_v619,route_v282)
  route_v621:bool = bool.and(route_v620,route_v286)
  route_v622:bool = bool.and(route_v621,route_v290)
  route_v623:bool = bool.and(route_v622,route_v294)
  route_v624:bool = bool.and(route_v623,route_v298)
  route_v625:bool = bool.and(route_v624,route_v302)
  route_v626:bool = bool.and(route_v625,route_v306)
  route_v627:bool = bool.and(route_v626,route_v310)
  route_v628:bool = bool.and(route_v627,route_v314)
  route_v629:bool = bool.and(route_v628,route_v318)
  route_v630:bool = bool.and(route_v629,route_v322)
  route_v631:bool = bool.and(route_v630,route_v326)
  route_v632:bool = bool.and(route_v631,route_v330)
  route_v633:bool = bool.and(route_v632,route_v334)
  route_v634:bool = bool.and(route_v633,route_v338)
  route_v635:bool = bool.and(route_v634,route_v342)
  route_v636:bool = bool.and(route_v635,route_v346)
  route_v637:bool = bool.and(route_v636,route_v350)
  route_v638:bool = bool.and(route_v637,route_v354)
  route_v639:bool = bool.and(route_v638,route_v358)
  route_v640:bool = bool.and(route_v639,route_v363)
  route_v641:bool = bool.and(route_v640,route_v368)
  route_v642:bool = bool.and(route_v641,route_v373)
  route_v643:bool = bool.and(route_v642,route_v378)
  route_v644:bool = bool.and(route_v643,route_v383)
  route_v645:bool = bool.and(route_v644,route_v386)
  route_v646:bool = bool.and(route_v645,route_v391)
  route_v647:bool = bool.and(route_v646,route_v396)
  route_v648:bool = bool.and(route_v647,route_v401)
  route_v649:bool = bool.and(route_v648,route_v406)
  route_v650:bool = bool.and(route_v649,route_v458)
  route_v651:bool = bool.and(route_v650,route_v460)
  route_v652:bool = bool.and(route_v651,route_v463)
  route_v653:bool = bool.and(route_v652,route_v464)
  route_v654:bool = bool.and(route_v653,route_v467)
  route_v655:bool = bool.and(route_v654,route_v470)
  route_v656:bool = bool.and(route_v655,route_v471)
  route_v657:bool = bool.and(route_v656,route_v473)
  route_v658:bool = bool.and(route_v657,route_v475)
  route_v659:bool = bool.and(route_v658,route_v476)
  route_v660:bool = bool.and(route_v659,route_v477)
  route_v661:bool = bool.and(route_v660,route_v478)
  route_v662:bool = bool.and(route_v661,route_v480)
  route_v663:bool = bool.and(route_v662,route_v482)
  route_v664:bool = bool.and(route_v663,route_v483)
  route_v665:bool = bool.and(route_v664,route_v485)
  route_v666:bool = bool.and(route_v665,route_v487)
  route_v667:bool = bool.and(route_v666,route_v488)
  route_v668:bool = bool.and(route_v667,route_v490)
  route_v669:bool = bool.and(route_v668,route_v495)
  route_v670:bool = bool.and(route_v669,route_v499)
  route_v671:bool = bool.and(route_v670,route_v508)
  route_v672:bool = bool.and(route_v671,route_v534)
  route_v673:bool = bool.and(route_v672,route_v548)
  route_v674:bool = bool.and(route_v673,route_v550)
  route_v675:bool = bool.and(route_v674,route_v554)
  route_v676:bool = bool.and(route_v675,route_v556)
  route_v677:bool = bool.and(route_v676,route_v558)
  route_v678:bool = bool.and(route_v677,route_v562)
  route_v679:bool = bool.and(route_v678,route_v563)
  route_v680:bool = bool.and(route_v679,route_v565)
  route_v681:bool = bool.and(route_v680,route_v567)
  route_v682:bool = bool.and(route_v681,route_v571)
  route_v683:bool = bool.and(route_v682,route_v572)
  route_v684:bool = bool.and(route_v683,route_v573)
  route_v685:bool = bool.and(route_v684,route_v575)
  route_v686:bool = bool.and(route_v685,route_v577)
  route_v687:bool = bool.and(route_v686,route_v581)
  route_v688:bool = bool.and(route_v687,route_v582)
  route_v689:bool = bool.and(route_v688,route_v583)
  route_v690:bool = bool.and(route_v689,route_v584)
  route_v691:bool = bool.and(route_v690,route_v586)
  route_v692:bool = bool.and(route_v691,route_v588)
  route_v693:bool = bool.and(route_v692,route_v592)
  route_v694:bool = bool.and(route_v693,route_v593)
  route_v695:bool = bool.and(route_v694,route_v594)
  route_v696:bool = bool.and(route_v695,route_v595)
  route_v697:bool = bool.and(route_v696,route_v596)
  route_v698:bool = bool.and(route_v697,route_v598)
  route_v699:bool = bool.and(route_v698,route_v600)
  route_v700:bool = bool.and(route_v699,route_v604)
  route_v701:bool = bool.and(route_v700,route_v605)
  route_v702:bool = bool.and(route_v701,route_v606)
  route_v703:bool = bool.and(route_v702,route_v607)
  route_v704:bool = bool.and(route_v703,route_v608)
  route_v705:bool = bool.and(route_v704,route_v609)
  ret(route_v705)
end
fn bp_equal_words(left:u64,right:u64,bytes:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(left:u64,right:u64,bytes:u64)
  route_v706:u64 = const() {"value":0}
  jump loop(left,right,bytes,route_v706)
block loop(bp_equal_words__loop__left:u64,bp_equal_words__loop__right:u64,bp_equal_words__loop__bytes:u64,bp_equal_words__loop__offset:u64)
  route_v707:bool = compare.lt(bp_equal_words__loop__offset,bp_equal_words__loop__bytes)
  branch route_v707 compare(bp_equal_words__loop__left,bp_equal_words__loop__right,bp_equal_words__loop__bytes,bp_equal_words__loop__offset) yes()
block compare(bp_equal_words__compare__left:u64,bp_equal_words__compare__right:u64,bp_equal_words__compare__bytes:u64,bp_equal_words__compare__offset:u64)
  route_v708:u64 = call(bp_equal_words__compare__left,bp_equal_words__compare__offset) {"function":"av_load64"}
  route_v709:u64 = call(bp_equal_words__compare__right,bp_equal_words__compare__offset) {"function":"av_load64"}
  route_v710:bool = compare.eq(route_v708,route_v709)
  route_v711:u64 = const() {"value":8}
  route_v712:u64 = int.add.wrap(bp_equal_words__compare__offset,route_v711)
  branch route_v710 loop(bp_equal_words__compare__left,bp_equal_words__compare__right,bp_equal_words__compare__bytes,route_v712) no()
block yes()
  route_v713:bool = const() {"value":true}
  ret(route_v713)
block no()
  route_v714:bool = const() {"value":false}
  ret(route_v714)
end
fn bp_custody(request:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64)
  route_v715:u64 = const() {"value":120}
  route_v716:u64 = call(request,route_v715) {"function":"av_load64"}
  route_v717:u64 = const() {"value":128}
  route_v718:u64 = int.add.wrap(request,route_v717)
  route_v719:u64 = const() {"value":752}
  route_v720:u64 = int.add.wrap(route_v716,route_v719)
  route_v721:u64 = const() {"value":192}
  route_v722:bool = call(route_v718,route_v720,route_v721) {"function":"bp_equal_words"}
  route_v723:u64 = const() {"value":320}
  route_v724:u64 = int.add.wrap(request,route_v723)
  route_v725:u64 = const() {"value":8736}
  route_v726:u64 = int.add.wrap(route_v716,route_v725)
  route_v727:u64 = const() {"value":544}
  route_v728:bool = call(route_v724,route_v726,route_v727) {"function":"bp_equal_words"}
  route_v729:u64 = const() {"value":864}
  route_v730:u64 = int.add.wrap(request,route_v729)
  route_v731:u64 = const() {"value":16928}
  route_v732:u64 = int.add.wrap(route_v716,route_v731)
  route_v733:u64 = const() {"value":544}
  route_v734:bool = call(route_v730,route_v732,route_v733) {"function":"bp_equal_words"}
  route_v735:u64 = const() {"value":1408}
  route_v736:u64 = int.add.wrap(request,route_v735)
  route_v737:u64 = const() {"value":53440}
  route_v738:u64 = int.add.wrap(route_v716,route_v737)
  route_v739:u64 = const() {"value":48}
  route_v740:bool = call(route_v736,route_v738,route_v739) {"function":"bp_equal_words"}
  route_v741:bool = bool.and(route_v722,route_v728)
  route_v742:bool = bool.and(route_v741,route_v734)
  route_v743:bool = bool.and(route_v742,route_v740)
  route_v744:u64 = const() {"value":1456}
  branch route_v743 tail(request,route_v744) no()
block tail(bp_custody__tail__request:u64,bp_custody__tail__offset:u64)
  route_v745:u64 = const() {"value":1536}
  route_v746:bool = compare.lt(bp_custody__tail__offset,route_v745)
  branch route_v746 word(bp_custody__tail__request,bp_custody__tail__offset) yes()
block word(bp_custody__word__request:u64,bp_custody__word__offset:u64)
  route_v747:u64 = call(bp_custody__word__request,bp_custody__word__offset) {"function":"av_load64"}
  route_v748:u64 = const() {"value":0}
  route_v749:bool = compare.eq(route_v747,route_v748)
  route_v750:u64 = const() {"value":8}
  route_v751:u64 = int.add.wrap(bp_custody__word__offset,route_v750)
  branch route_v749 tail(bp_custody__word__request,route_v751) no()
block yes()
  route_v752:bool = const() {"value":true}
  ret(route_v752)
block no()
  route_v753:bool = const() {"value":false}
  ret(route_v753)
end
fn bp_anon_binding(context:u64,table:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(context:u64,table:u64)
  route_v754:u64 = const() {"value":0}
  jump loop(context,table,route_v754)
block loop(bp_anon_binding__loop__context:u64,bp_anon_binding__loop__table:u64,bp_anon_binding__loop__index:u64)
  route_v755:u64 = const() {"value":512}
  route_v756:bool = compare.lt(bp_anon_binding__loop__index,route_v755)
  branch route_v756 choose(bp_anon_binding__loop__context,bp_anon_binding__loop__table,bp_anon_binding__loop__index) yes()
block choose(bp_anon_binding__choose__context:u64,bp_anon_binding__choose__table:u64,bp_anon_binding__choose__index:u64)
  route_v757:u64 = const() {"value":64}
  route_v758:bool = compare.lt(bp_anon_binding__choose__index,route_v757)
  branch route_v758 slot(bp_anon_binding__choose__context,bp_anon_binding__choose__table,bp_anon_binding__choose__index) absent(bp_anon_binding__choose__context,bp_anon_binding__choose__table,bp_anon_binding__choose__index)
block slot(bp_anon_binding__slot__context:u64,bp_anon_binding__slot__table:u64,bp_anon_binding__slot__index:u64)
  route_v759:u64 = const() {"value":8224}
  route_v760:u64 = const() {"value":8}
  route_v761:u64 = int.mul.wrap(bp_anon_binding__slot__index,route_v760)
  route_v762:u64 = int.add.wrap(route_v759,route_v761)
  route_v763:u64 = call(bp_anon_binding__slot__context,route_v762) {"function":"av_load64"}
  route_v764:u64 = const() {"value":0}
  route_v765:bool = compare.eq(route_v763,route_v764)
  route_v766:u64 = const() {"value":0}
  route_v767:u64 = const() {"value":9223372036854775812}
  route_v768:u64 = bit.or(route_v763,route_v767)
  route_v769:u64 = select(route_v765,route_v766,route_v768)
  jump compare(bp_anon_binding__slot__context,bp_anon_binding__slot__table,bp_anon_binding__slot__index,route_v769)
block absent(bp_anon_binding__absent__context:u64,bp_anon_binding__absent__table:u64,bp_anon_binding__absent__index:u64)
  route_v770:u64 = const() {"value":0}
  jump compare(bp_anon_binding__absent__context,bp_anon_binding__absent__table,bp_anon_binding__absent__index,route_v770)
block compare(bp_anon_binding__compare__context:u64,bp_anon_binding__compare__table:u64,bp_anon_binding__compare__index:u64,bp_anon_binding__compare__expected:u64)
  route_v771:u64 = const() {"value":8}
  route_v772:u64 = int.mul.wrap(bp_anon_binding__compare__index,route_v771)
  route_v773:u64 = call(bp_anon_binding__compare__table,route_v772) {"function":"av_load64"}
  route_v774:u64 = const() {"value":0}
  route_v775:bool = compare.eq(bp_anon_binding__compare__expected,route_v774)
  route_v776:u64 = const() {"value":18446744073709551615}
  route_v777:u64 = const() {"value":18446744073709551516}
  route_v778:u64 = select(route_v775,route_v776,route_v777)
  route_v779:u64 = bit.and(route_v773,route_v778)
  route_v780:bool = compare.eq(route_v779,bp_anon_binding__compare__expected)
  route_v781:u64 = const() {"value":3}
  route_v782:u64 = bit.and(route_v773,route_v781)
  route_v783:u64 = const() {"value":2}
  route_v784:bool = compare.ne(route_v782,route_v783)
  route_v785:bool = bool.and(route_v780,route_v784)
  route_v786:u64 = const() {"value":1}
  route_v787:u64 = int.add.wrap(bp_anon_binding__compare__index,route_v786)
  branch route_v785 loop(bp_anon_binding__compare__context,bp_anon_binding__compare__table,route_v787) no()
block yes()
  route_v788:bool = const() {"value":true}
  ret(route_v788)
block no()
  route_v789:bool = const() {"value":false}
  ret(route_v789)
end
fn bp_expected_old(context:u64,index:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(context:u64,index:u64)
  route_v790:u64 = const() {"value":0}
  route_v791:bool = compare.eq(index,route_v790)
  branch route_v791 code(context) stack_check(context,index)
block code(bp_expected_old__code__context:u64)
  route_v792:u64 = const() {"value":53448}
  route_v793:u64 = call(bp_expected_old__code__context,route_v792) {"function":"av_load64"}
  route_v794:u64 = const() {"value":5}
  route_v795:u64 = bit.or(route_v793,route_v794)
  ret(route_v795)
block stack_check(bp_expected_old__stack_check__context:u64,bp_expected_old__stack_check__index:u64)
  route_v796:u64 = const() {"value":2}
  route_v797:bool = compare.eq(bp_expected_old__stack_check__index,route_v796)
  branch route_v797 stack(bp_expected_old__stack_check__context) data_check(bp_expected_old__stack_check__context,bp_expected_old__stack_check__index)
block stack(bp_expected_old__stack__context:u64)
  route_v798:u64 = const() {"value":53440}
  route_v799:u64 = call(bp_expected_old__stack__context,route_v798) {"function":"av_load64"}
  route_v800:u64 = const() {"value":9223372036854775815}
  route_v801:u64 = bit.or(route_v799,route_v800)
  ret(route_v801)
block data_check(bp_expected_old__data_check__context:u64,bp_expected_old__data_check__index:u64)
  route_v802:u64 = const() {"value":4}
  route_v803:bool = compare.ge(bp_expected_old__data_check__index,route_v802)
  route_v804:u64 = const() {"value":8}
  route_v805:bool = compare.lt(bp_expected_old__data_check__index,route_v804)
  route_v806:bool = bool.and(route_v803,route_v805)
  branch route_v806 data(bp_expected_old__data_check__context,bp_expected_old__data_check__index) heap_check(bp_expected_old__data_check__context,bp_expected_old__data_check__index)
block data(bp_expected_old__data__context:u64,bp_expected_old__data__index:u64)
  route_v807:u64 = const() {"value":53440}
  route_v808:u64 = const() {"value":2}
  route_v809:u64 = int.sub.wrap(bp_expected_old__data__index,route_v808)
  route_v810:u64 = const() {"value":8}
  route_v811:u64 = int.mul.wrap(route_v809,route_v810)
  route_v812:u64 = int.add.wrap(route_v807,route_v811)
  route_v813:u64 = call(bp_expected_old__data__context,route_v812) {"function":"av_load64"}
  route_v814:u64 = const() {"value":9223372036854775815}
  route_v815:u64 = bit.or(route_v813,route_v814)
  ret(route_v815)
block heap_check(bp_expected_old__heap_check__context:u64,bp_expected_old__heap_check__index:u64)
  route_v816:u64 = const() {"value":8}
  route_v817:bool = compare.ge(bp_expected_old__heap_check__index,route_v816)
  route_v818:u64 = const() {"value":72}
  route_v819:bool = compare.lt(bp_expected_old__heap_check__index,route_v818)
  route_v820:bool = bool.and(route_v817,route_v819)
  branch route_v820 heap(bp_expected_old__heap_check__context,bp_expected_old__heap_check__index) empty()
block heap(bp_expected_old__heap__context:u64,bp_expected_old__heap__index:u64)
  route_v821:u64 = const() {"value":8768}
  route_v822:u64 = const() {"value":8}
  route_v823:u64 = int.sub.wrap(bp_expected_old__heap__index,route_v822)
  route_v824:u64 = const() {"value":8}
  route_v825:u64 = int.mul.wrap(route_v823,route_v824)
  route_v826:u64 = int.add.wrap(route_v821,route_v825)
  route_v827:u64 = call(bp_expected_old__heap__context,route_v826) {"function":"av_load64"}
  route_v828:u64 = const() {"value":0}
  route_v829:bool = compare.eq(route_v827,route_v828)
  route_v830:u64 = const() {"value":0}
  route_v831:u64 = const() {"value":9223372036854775815}
  route_v832:u64 = bit.or(route_v827,route_v831)
  route_v833:u64 = select(route_v829,route_v830,route_v832)
  ret(route_v833)
block empty()
  route_v834:u64 = const() {"value":0}
  ret(route_v834)
end
fn bp_expected_new(request:u64,index:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(request:u64,index:u64)
  route_v835:u64 = const() {"value":8}
  route_v836:bool = compare.ge(index,route_v835)
  route_v837:u64 = const() {"value":72}
  route_v838:bool = compare.lt(index,route_v837)
  route_v839:bool = bool.and(route_v836,route_v838)
  branch route_v839 heap(request,index) empty()
block heap(bp_expected_new__heap__request:u64,bp_expected_new__heap__index:u64)
  route_v840:u64 = const() {"value":896}
  route_v841:u64 = const() {"value":8}
  route_v842:u64 = int.sub.wrap(bp_expected_new__heap__index,route_v841)
  route_v843:u64 = const() {"value":8}
  route_v844:u64 = int.mul.wrap(route_v842,route_v843)
  route_v845:u64 = int.add.wrap(route_v840,route_v844)
  route_v846:u64 = call(bp_expected_new__heap__request,route_v845) {"function":"av_load64"}
  route_v847:u64 = const() {"value":0}
  route_v848:bool = compare.eq(route_v846,route_v847)
  route_v849:u64 = const() {"value":0}
  route_v850:u64 = const() {"value":9223372036854775815}
  route_v851:u64 = bit.or(route_v846,route_v850)
  route_v852:u64 = select(route_v848,route_v849,route_v851)
  ret(route_v852)
block empty()
  route_v853:u64 = const() {"value":0}
  ret(route_v853)
end
fn bp_tables(request:u64,candidate:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64,candidate:u64)
  route_v854:u64 = const() {"value":120}
  route_v855:u64 = call(request,route_v854) {"function":"av_load64"}
  route_v856:u64 = const() {"value":24}
  route_v857:u64 = call(request,route_v856) {"function":"av_load64"}
  route_v858:u64 = const() {"value":20480}
  route_v859:u64 = int.add.wrap(route_v857,route_v858)
  route_v860:u64 = const() {"value":0}
  jump loop(request,route_v855,route_v859,candidate,route_v860)
block loop(bp_tables__loop__request:u64,bp_tables__loop__context:u64,bp_tables__loop__table:u64,bp_tables__loop__candidate:u64,bp_tables__loop__index:u64)
  route_v861:u64 = const() {"value":512}
  route_v862:bool = compare.lt(bp_tables__loop__index,route_v861)
  branch route_v862 word(bp_tables__loop__request,bp_tables__loop__context,bp_tables__loop__table,bp_tables__loop__candidate,bp_tables__loop__index) yes()
block word(bp_tables__word__request:u64,bp_tables__word__context:u64,bp_tables__word__table:u64,bp_tables__word__candidate:u64,bp_tables__word__index:u64)
  route_v863:u64 = call(bp_tables__word__context,bp_tables__word__index) {"function":"bp_expected_old"}
  route_v864:u64 = call(bp_tables__word__request,bp_tables__word__index) {"function":"bp_expected_new"}
  route_v865:u64 = const() {"value":8}
  route_v866:u64 = int.mul.wrap(bp_tables__word__index,route_v865)
  route_v867:u64 = call(bp_tables__word__table,route_v866) {"function":"av_load64"}
  route_v868:u64 = call(bp_tables__word__candidate,route_v866) {"function":"av_load64"}
  route_v869:u64 = const() {"value":0}
  route_v870:bool = compare.eq(route_v863,route_v869)
  route_v871:u64 = const() {"value":18446744073709551615}
  route_v872:u64 = const() {"value":18446744073709551519}
  route_v873:u64 = select(route_v870,route_v871,route_v872)
  route_v874:u64 = bit.and(route_v867,route_v873)
  route_v875:bool = compare.eq(route_v874,route_v863)
  route_v876:bool = compare.eq(route_v868,route_v864)
  route_v877:bool = bool.and(route_v875,route_v876)
  route_v878:u64 = const() {"value":1}
  route_v879:u64 = int.add.wrap(bp_tables__word__index,route_v878)
  branch route_v877 loop(bp_tables__word__request,bp_tables__word__context,bp_tables__word__table,bp_tables__word__candidate,route_v879) no()
block yes()
  route_v880:bool = const() {"value":true}
  ret(route_v880)
block no()
  route_v881:bool = const() {"value":false}
  ret(route_v881)
end
fn bp_store_pte(base:u64,offset:u64,value:u64) -> () effects(privilege,write,trap) entry(start)
block start(base:u64,offset:u64,value:u64)
  route_v882:u64 = int.add.wrap(base,offset)
  route_v883:u64 = const() {"value":4}
  route_v884:u64 = int.add.wrap(route_v882,route_v883)
  route_v885:u64 = const() {"value":32}
  route_v886:u64 = int.shr.checked(value,route_v885)
  route_v887:u32 = int.cast(value) {"mode":"wrap"}
  route_v888:u32 = int.cast(route_v886) {"mode":"wrap"}
  route_v889:u64 = const() {"value":1}
  route_v890:u64 = bit.and(value,route_v889)
  route_v891:u64 = const() {"value":1}
  route_v892:bool = compare.eq(route_v890,route_v891)
  branch route_v892 present(route_v882,route_v884,route_v887,route_v888) absent(route_v882,route_v884,route_v887,route_v888)
block present(bp_store_pte__present__address:u64,bp_store_pte__present__high_address:u64,bp_store_pte__present__low:u32,bp_store_pte__present__high:u32)
  _ = x86.mmio.write32(bp_store_pte__present__high_address,bp_store_pte__present__high)
  _ = x86.mmio.write32(bp_store_pte__present__address,bp_store_pte__present__low)
  ret()
block absent(bp_store_pte__absent__address:u64,bp_store_pte__absent__high_address:u64,bp_store_pte__absent__low:u32,bp_store_pte__absent__high:u32)
  _ = x86.mmio.write32(bp_store_pte__absent__address,bp_store_pte__absent__low)
  _ = x86.mmio.write32(bp_store_pte__absent__high_address,bp_store_pte__absent__high)
  ret()
end
fn bp_publish(root:u64,candidate:u64,first:u64,pages:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(root:u64,candidate:u64,first:u64,pages:u64)
  route_v893:u64 = const() {"value":20480}
  route_v894:u64 = int.add.wrap(root,route_v893)
  route_v895:u64 = int.add.wrap(first,pages)
  jump loop(root,route_v894,candidate,first,route_v895)
block loop(bp_publish__loop__root:u64,bp_publish__loop__table:u64,bp_publish__loop__candidate:u64,bp_publish__loop__index:u64,bp_publish__loop__end:u64)
  route_v896:bool = compare.lt(bp_publish__loop__index,bp_publish__loop__end)
  branch route_v896 store(bp_publish__loop__root,bp_publish__loop__table,bp_publish__loop__candidate,bp_publish__loop__index,bp_publish__loop__end) flush(bp_publish__loop__root)
block store(bp_publish__store__root:u64,bp_publish__store__table:u64,bp_publish__store__candidate:u64,bp_publish__store__index:u64,bp_publish__store__end:u64)
  route_v897:u64 = const() {"value":8}
  route_v898:u64 = int.add.wrap(bp_publish__store__index,route_v897)
  route_v899:u64 = const() {"value":8}
  route_v900:u64 = int.mul.wrap(route_v898,route_v899)
  route_v901:u64 = call(bp_publish__store__candidate,route_v900) {"function":"av_load64"}
  _ = call(bp_publish__store__table,route_v900,route_v901) {"function":"bp_store_pte"}
  route_v902:u64 = const() {"value":1}
  route_v903:u64 = int.add.wrap(bp_publish__store__index,route_v902)
  jump loop(bp_publish__store__root,bp_publish__store__table,bp_publish__store__candidate,route_v903,bp_publish__store__end)
block flush(bp_publish__flush__root:u64)
  _ = x86.cr3.write(bp_publish__flush__root)
  route_v904:u64 = const() {"value":0}
  ret(route_v904)
end
fn hsb_read_word(buffer:u64,at:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(buffer:u64,at:u64)
  route_v905:u64 = call(buffer,at) {"function":"av_load64"}
  ret(route_v905)
end
'''

STATIC_ABI=json.loads(r'''{
  "borrowed_signature": {
    "machine_argument_words": 6,
    "named_terminal": "native_disk_init_anon_publish",
    "parameters": [
      "readbuf",
      "mutbuf",
      "readbuf"
    ],
    "semantic_footprint_requires_new_binding": true
  },
  "caller_obligations": [
    "Authenticate the immutable pool and original claim, both live and staged books, and exact official/staged PMM metadata using combined ownership before publication.",
    "Allocate every grown frame with the existing PMM and clear it with the actual retained zero owner before publication.",
    "Keep the original six admitted mappings and anonymous book authoritative throughout the transaction.",
    "Keep exclusive nonreentrant BSP custody with no interrupt, NMI, other processor or external writer through physical publication and logical finish.",
    "Admit the complete resident context and paging slab, stable code, identity mappings and whole transitive caller stack.",
    "Advance the heap book and global mapping epoch exactly once only after successful physical publication; invalidate stale usercopy plans.",
    "Bind every PMM and usercopy consumer to the combined owner set and global epoch before enabling this mode."
  ],
  "effects": [
    "privilege",
    "read",
    "write",
    "trap"
  ],
  "heap_mode": {
    "anonymous_context_bytes": 40960,
    "atomic_publication_claimed": false,
    "candidate_ad_bits_allowed": 0,
    "candidate_bytes": 4096,
    "candidate_role": "private heap-only scratch, never installed as PDE0",
    "configuration_magic_ascii": "HKVMC002",
    "configuration_version": 2,
    "current_bytes": 4096,
    "epoch_guard": "anonymous_generation <= UINT64_MAX - (heap_generation - 1)",
    "hardware_fault_recovery_qualified": false,
    "header_fields": [
      "magic",
      "version",
      "operation",
      "root",
      "pdpt",
      "kernel_pd",
      "user_pd",
      "active_anonymous_table",
      "inactive_candidate_table",
      "kernel_first",
      "kernel_last",
      "heap_first",
      "heap_pages",
      "physical_first",
      "physical_last",
      "owner_context"
    ],
    "heap_flags": 9223372036854775815,
    "heap_generation_at_most_byte_epoch": true,
    "heap_generation_maximum_refuses_publication": true,
    "heap_generation_one_requires_initial_break_and_empty_heap": true,
    "heap_table_entries": [
      8,
      72
    ],
    "heap_window": [
      1073774592,
      1074036736
    ],
    "independent_anonymous_parity": "(anonymous_generation - 1) & 1",
    "initial_frames_context": [
      53440,
      48
    ],
    "initial_user_pages": {
      "code_entry": 0,
      "data_entries": [
        4,
        8
      ],
      "stack_entry": 2
    },
    "kernel_identity_huge_pages_checked": 512,
    "kernel_identity_leaf_flags": 131,
    "mapping_epoch": "anonymous_generation + (heap_generation - 1)",
    "mapping_epoch_maximum_refuses_publication": true,
    "new_heap_context": [
      16928,
      544
    ],
    "no_ordinary_refusal_after_first_pte_store": true,
    "old_heap_context": [
      8736,
      544
    ],
    "old_present_leaf_ad_bits_allowed": 96,
    "old_user_table_offset_from_root": 20480,
    "operations": {
      "grow": 2,
      "shrink": 3
    },
    "owner_envelope_bytes": 65600,
    "physical_window": [
      12587008,
      67108864
    ],
    "publication_magic_ascii": "HKVMR002",
    "publication_version": 2,
    "publisher_does_not_write": [
      "official PMM metadata",
      "either ownership book",
      "brk logical state",
      "anonymous history",
      "candidate table",
      "request"
    ],
    "publisher_writes": [
      "exact changed PT0 heap leaf span",
      "same CR3"
    ],
    "request_bytes": 1536,
    "request_context_offset": 2048,
    "request_magic_ascii": "HKBKP001",
    "request_regions": {
      "header": [
        0,
        128
      ],
      "initial_frames": [
        1408,
        48
      ],
      "new_heap_book": [
        864,
        544
      ],
      "old_heap_book": [
        320,
        544
      ],
      "plan": [
        192,
        128
      ],
      "state": [
        128,
        64
      ],
      "zero_tail": [
        1456,
        80
      ]
    },
    "request_version": 1,
    "same_cr3_reloaded_after_all_pte_stores": true,
    "state_snapshot_context": [
      752,
      192
    ],
    "store_order": {
      "absent": [
        "lower 32 bits clearing PRESENT",
        "upper 32 bits"
      ],
      "present": [
        "upper 32 bits including NX",
        "lower 32 bits including PRESENT"
      ]
    }
  },
  "legacy": {
    "byte_identical_previous_native_object_claimed": false,
    "dispatch": "request_bytes == 1536 selects the new mode; every other length calls the retained legacy entry",
    "entry_rename": {
      "from": "f0",
      "to": "bp_legacy"
    },
    "function_bodies_retained_except_entry_definition": true,
    "previous_native_publisher_object_replaced_if_integrated": true,
    "source": "src/disk_init_arena_anon_publish.hepta",
    "source_sha256": "8a9ee4bb19cd1e2adb6b5b937e38de016038d77020859d9e51361dd0eb4b0e6a"
  },
  "linked_export": "native_disk_init_anon_publish",
  "logical_admission": {
    "no_arbitrary_pointer_host_execution": true,
    "outer_numeric_and_context_admission_required": true,
    "reader_function": "hsb_read_word",
    "source": "src/disk_init_brk_shadow.hepta",
    "source_sha256": "ff45ba534cb4385eca45aac3519596fe1af2c29c29cefe4fd9b9d907cf974115",
    "transformation": [
      "readbuf and usize representations become checked resident u64 addresses",
      "three constant read-range loans become base-plus-offset scalar addresses",
      "loan.end annotations are removed",
      "read effects include the existing privilege effect",
      "hsb_read_word calls the retained av_load64 transport"
    ]
  },
  "prior_offline_candidate": {
    "abi_sha256": "a9f88bc0f7c22c0e26b4e895752160439db0fb38da4e10ec3f4ac19ea189ba0b",
    "full_bytes_currently_available": false,
    "old_compile_receipt_applies_to_this_reconstruction": false,
    "recorded_native_text_bytes": 58122,
    "recorded_standalone_required_stack_bytes": 41536,
    "source_bytes": 105256,
    "source_sha256": "74e337c1f382f88d974fdb3284bcfc651735b82e38212262f277c07bd93ebf35"
  },
  "profile": "hepta.hia.program.kernel-tlb.v1",
  "result": "u64",
  "scalar_parameters": [
    "u64",
    "u64",
    "u64",
    "u64",
    "u64",
    "u64"
  ],
  "schema": "heptakernel.disk-init-brk-publish-abi.v1",
  "scope": {
    "draft_only": true,
    "full_linux_acceptance": "HOLD",
    "full_runtime_stack_proved": false,
    "guest_executions": 0,
    "host_native_calls": 0,
    "physical_ownership_qualified": false,
    "physical_publication_qualified": false,
    "privileged_executions": 0,
    "runtime_qualified": false,
    "runtime_route_installed": false
  },
  "shared_contract": {
    "source": "compatibility/disk-init-shared-vm-v2.json",
    "source_sha256": "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
  },
  "source": "src/disk_init_brk_publish.hepta",
  "source_contract_alone_qualifies_native_compilation": false,
  "source_export": "f0",
  "status": {
    "interrupts_enabled": 16,
    "invalid_context_snapshot_or_tables": 10,
    "invalid_geometry_or_header": 6,
    "stale_hardware_or_identity": 9,
    "success": 0
  }
}
''')

def function(raw,name):
    rows=re.findall(rb'^fn '+re.escape(name.encode())+rb'\(.*?^end\n',raw,re.M|re.S)
    assert len(rows)==1,('one exact HIA function',name,len(rows))
    return rows[0]

def logical_function(before,name):
    loans=re.findall(rb'^  (\w+):readbuf = borrow\.read_range\((\w+),(\w+),(\w+)\)$',before,re.M)
    constants={key:int(value) for key,value in re.findall(
        rb'^  (\w+):usize = const\(\) \{"value":([0-9]+)\}$',before,re.M)}
    if name=='hs_admit':
        assert [(constants[at],constants[size]) for _,_,at,size in loans]==[(0,64),(0,64),(64,128)]
    else:assert not loans
    after=re.sub(rb'^  (\w+):readbuf = borrow\.read_range\((\w+),(\w+),(\w+)\)$',
        rb'  \1:u64 = int.add.wrap(\2,\3)',before,flags=re.M)
    after=re.sub(rb'^  _ = loan\.end\([^\n]+\)\n',b'',after,flags=re.M)
    after=re.sub(rb'\breadbuf\b',b'u64',after)
    after=re.sub(rb'\busize\b',b'u64',after)
    after=after.replace(b'effects(read,trap)',b'effects(privilege,read,trap)')
    assert re.search(rb'borrow\.|loan\.|buffer\.|load\(|store\(',after) is None
    return after,dict(original_function_sha256=sha(before),
        adapted_function_sha256=sha(after),borrow_read_range_to_scalar_add=len(loans))

def compose():
    legacy,shadow,shared=LEGACY.read_bytes(),SHADOW.read_bytes(),SHARED.read_bytes()
    assert sha(legacy)==LEGACY_SHA and sha(shadow)==SHADOW_SHA and sha(shared)==SHARED_SHA
    assert legacy.startswith(HEADER)
    old_names=[name.decode() for name in re.findall(rb'^fn (\w+)\(',legacy,re.M)]
    assert len(old_names)==14 and old_names[0]=='f0'
    old_bodies=legacy[len(HEADER):].replace(b'fn f0(',b'fn bp_legacy(',1)
    adapted=[];logical_lineage={}
    for name in LOGICAL:
        after,row=logical_function(function(shadow,name),name)
        adapted.append(after);logical_lineage[name]=row
    source=HEADER+AUTHORED.encode()+old_bodies+b''.join(adapted)
    assert sha(source)==SOURCE_SHA
    names=[name.decode() for name in re.findall(rb'^fn (\w+)\(',source,re.M)]
    assert len(names)==len(set(names))==39
    assert all(name.decode() in names for name in re.findall(rb'"function":"([^"]+)"',source))
    old_lineage={}
    for name in old_names:
        retained_name='bp_legacy' if name=='f0' else name
        before,after=function(legacy,name),function(source,retained_name)
        assert after.replace(b'fn bp_legacy(',b'fn f0(',1)==before
        old_lineage[name]=dict(retained_name=retained_name,
            original_function_sha256=sha(before),retained_function_sha256=sha(after))
    abi=copy.deepcopy(STATIC_ABI)
    abi['source_sha256']=sha(source)
    abi['legacy']['functions']=old_lineage
    abi['logical_admission']['functions']=logical_lineage
    return source,(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true');args=parser.parse_args()
    source,abi=compose()
    if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='SOURCE_BOUND',source_bytes=len(source),
        source_sha256=sha(source),abi_sha256=sha(abi),native_compilation_qualified=False,
        runtime_route_installed=False,privileged_executions=0)))

if __name__=='__main__':main()
