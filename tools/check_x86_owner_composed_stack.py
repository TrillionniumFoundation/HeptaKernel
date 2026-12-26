#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synchronous linked stack bounds for seventeen opt-in RF IRQ compositions."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_owner_irq_dispatch as dispatch
import build_x86_owner_irq_gs as gs
import build_x86_owner_retained_dispatch as retained
import build_x86_owner_quarantine as quarantine_gate
import build_x86_owner_irq_result as result_gate
import build_x86_owner_frame_contract as contract
import build_x86_owner_apic_prepare as apic
import build_x86_owner_idt_publish as idt
import build_x86_owner_live_stack as temporary
import build_x86_owner_pt_regs as registers
import build_x86_owner_boot_context as context
import build_x86_owner_boot_memory as discovery
import build_x86_owner_pmm_job as pmm
import build_x86_owner_lease_transition as transition
import build_x86_owner_reuse as reuse
import build_x86_owner_terminal_retire as terminal
import check_x86_owner_current_frame_linked_stack as linked
import inspect_x86_owner_current_frame_stack as inspector
from build_x86_owner_deferred_observe import ROOT, checked, require

REFUSAL_TEXT = {
    'normal': '3e68b461f95c71c466458d5d655687e97d5ad1f0614631ca0ea4b74ee34d3b4e',
    'selection': '06185520dfafce3997831913b473259339bf3026a964f3a9eb4a75c730e4e8c3',
    'eoi': '52e29ccbc2d2a6ad9c377103020f6fc47ba9bfb805cac65e8aee5207d5f3b03e',
    'recapture': '10c803d479bbc306dcb4ab509f63d07ff242c86c8e39f93fe6b040be8d980daf',
    'release': 'f71fa87eae77a7515e7be9b0bc974ae25261a2c37d97159142a9d6ad35534257',
    'job0': 'c0e241445c29ae3ab8d47417fc85c0917921613db0c6c7474892e80b93258a6d',
    'job1': '9fd621464aa1d3272e955d947eca8d7fee78827de5207c2fb99ddab1898f5c6d',
}
REFUSAL_CALLERS = {
    'normal': 'a94f922b3122dc6930cfdb286b03ac20fff203ad1def6c0156f1912fe1138d46',
    'selection': 'a947b3f757d6f43844db12596f2316ca6108e5e3cb783b0d81450a5358daa506',
    'eoi': 'facb0d117be92d0d6d5cf45dad9e1660aa960955e2ea1641354ebf68db0005df',
    'recapture': 'cd6f7bc407b2d7d620bfd20b932a8d5eba39ab169f09a42f9e5c1d78ad459d4d',
    'release': 'bfb9c23fe2e2e3add0d9a6106731e6d4a7aec9ecfd6a3b3f90cd1f834a287f4f',
    'job0': '4d38b5db0a40e6312bc7e18d88fa6b330b50dd1c6ef7ea8947be4b4896dae105',
    'job1': 'd0fbf1e2fe73b56c2405fdd1c5877bde13e43bbe6f5077c3e81f28858c075920',
}
DISPATCH_TEXT = '9f9c657c20c4d7da4f285c63bee367d0e230c937e4fea91f868c1848bb2060bb'
DISPATCH_IMAGES = {
    'normal': DISPATCH_TEXT,
    'msr': '5fb5362dbe58064cffbc5b1aba9389c0812d8eea26a1cc0af66f9afbcbad5c60',
    'frame': 'b90f604a92585c46a0521caa024164dd3ff6ff2718d6ba2019dee5a346738b7f',
    'table': '5e86427f3529dff081c800baba5a315aa2e9d4fc30f5437a199a88eeb6b0d903',
    'recapture': 'ec158004da4a73de4375de0465e018deee38bbbe1b1c94db02a074dea9256a8a',
    'release': 'a5debd4b698698a8e17dbad8b2d5b443893c1627071237bd0a39c652f1ebca3a',
    'job0': '9ffd21ad1405492055b6ee351afe05b1a27ccb445962afcb4db2d37d3584c4df',
    'job1': '14a6857856170890160c1c9893e0fd81a7b3f50ff8d3555ce7637cb3f60ce9a4',
}
DISPATCH_CALLERS = {
    'normal': '1b94751f7bab79a8820799c1414a9c7ab7984ac7ce6691a998dff84152bd7e85',
    'msr': '660ac255259d99553323e5c3b7a22caf1c1e24352ba506a4defddc28238c3783',
    'frame': '8593a27005a630a0651262b92dfd2398ed5069a505b50230a8c60810ebace2e8',
    'table': '4cfeec5c73de555dc85154997ad32e23ba982f64310331d2f657af5f0e288e74',
    'recapture': '16183b0ccdaa1dc65873f313cccdb5c2833b4ac228a1dd4bd0f798b6bb067742',
    'release': '32f87aa64765a622c5da1406df394d528da3991615adb0ef825e825e7d91654f',
    'job0': '49e498411cd79fcdbd40c0757e6fd5907c7955a4a134801f06fe89e1f5201612',
    'job1': 'a543175f4826aa1dc2ef78ad25a0809cf3ca563ba27bc6be2a7be8afaf42b217',
}
RETAINED_TEXT = '01e14be4766e0aea1a15d380532bbcc713c9fd5ac21897db66c6c0b0a1174b8b'
RETAINED_IMAGES = {
    'normal': RETAINED_TEXT,
    'epoch4': '6475cc6fa56d3e22d0d80f1b817e921c78b72d1130d580425f0be0e735f14cd9',
    'epoch6': '9c8aff0d1b01253a01300bee4da2743ebc6987c85fa8e40c6aa9f2645177d7fd',
    'epoch8': 'f721ca71e2488beeef0d43acd5d75f0b5d97a0ec8598af4b3dcb1c94be44b780',
    'oldip': '21bb46d08b61f7a634cc3720f79321082426d75478b4f820eb296b03d46e72d9',
    'job0': '0ac882b308064ce86a0fbadd912da0121f7d6c47a6c1db6e381cce5d031bfb60',
    'job1': 'b532421f35d43b8a88138615f8f5b8f9aac7ea3fb5fcfe0d30f06fac03a556c7',
}
RETAINED_CALLERS = {
    'normal': 'cac7fe332886bf45c14f1ba709244f502763471bf28a0025b83cbe63a23b3f2c',
    'epoch4': '15c0d8ea9c84e817aa349bd8dafe544241401c61f65aa7b90a304b9696e0f04a',
    'epoch6': '48d3ee0e35a9b48400827b02d482c19ab95d280d0af69282a2efbbc38eee136f',
    'epoch8': '9e5bd47f02da7bf75680fad7b4de616f8f82ad403615928453f0edd763d775ee',
    'oldip': 'a47a81c69b0183e630bf051582cf1e67ca69dcb0f5d965b7062e74968ad212df',
    'job0': '898dea7163bae6aa93b87cf4676aeb535bfdece8c4dde32bed079f39ea4d0e8c',
    'job1': '71d2944817020fae554568a315ac31611bd33a5e888e2f8759f1ae1c7e641c2b',
}
GS_TEXT = '995257c6a002f82b88e5769df5ca6fc84ea79a8a0f5fa28264b0891245b984f6'
GS_IMAGES = {
    'normal': GS_TEXT,
    'misaligned': 'a56dd87876badaaa6125c793d6690187f760da006af15402f40cfca116a806f6',
    'peer': '7b843333df6fd0289970f56a016014edb16aa137248a95b9443521c496ebdfc7',
    'second': '2ab0be2f53d7d7a3d09076a0b99b590cc2c4bbfe292347414b11ad3abcdba9d4',
}
GS_CALLERS = {
    'normal': '794de133456b71f678cc21cf1b4f601afa1d2fe562cf834d034c92eda49a44dd',
    'misaligned': '1a833869104722292698353237ca621513dd631e5d3a3abd5e4437ab4ca239f9',
    'peer': '611efe04fe1404c13ced194c12044038911c6fc61ab4ef1cbfc804f808edf5e8',
    'second': '809b17c02b339df9a069ec33eb366b5535fb5d8dbad25c6340bc6df7bb1ed445',
}
PROFILES = {
    **{text: 'retained' for text in RETAINED_IMAGES.values()},
    **{text: 'gs' for text in GS_IMAGES.values()},
    **{text: 'dispatch' for text in DISPATCH_IMAGES.values()},
    **{text: 'quarantine' for text in REFUSAL_TEXT.values()},
    'a80955dbfeddad5253dd5f83cbabacf7db0fa72e0e8a6e70c9b7c402d7f3e7d1': 'result',
    '81e0fd62258e1cf393558a3ebff6dcb7157de98d2b3d39369a859096723fd6bd': 'contract',
    'e1e1c608ea727ba47c5639d2ec56a193a6d4e56d6e0263aeb07075dbbd3ee4e3': 'apic',
    'd56e73129d6a7bec48926908583204fa037c26e5162c0b3b5190c9ee136d3e78': 'idt',
    '5c924e1fc056cfdcad29d4a1257b9d9a998b680a660c6248f6c48a4b4f81ae48': 'live',
    '9a766fa83f61eb93b426dc0ca78bd70c4be5edb888add37157f72a27589fb8e9': 'observer',
    '2ca94427f387096168631e508c3c6c6c54bcf2281cd17ae95734d6d7b33ae192': 'publication',
    'da8f1e96e185e47c7636601b80ec1a09f2db41ef65a14ce569cefdd67b43989b': 'terminal',
    'ccd7d4a722f82980a887eec3db1a4c581df7366a10af4daca9fed4c492265089': 'reuse',
    'd77cf607145a9d26f083a9fb0e8ca08c9e22dfb21102821d5799c9127340d10c': 'transition',
    '2ba40e6207e9897020b2fdb5e1bf0ef11a8774007f2faf8de8b23d5e8311f358': 'pmm',
    '10031d16498319ffcd6e8981523215f61450535c0a5d729c52ec07d5455f48ad': 'discovery',
    '0208173f594e64cc4c1479d38f1327c419b965a9e65f03d0a8efcd91432673e4': 'context',
    'd0d74283ccda3d96570ef8a025db25e5bb0b85167441d24178305d9e43833e25': 'registers',
}
PROVIDERS = {
    'schedule': 'a887773cfb82446f3b783b1c76b5d36dadc9c57e61f21e5ad83ff9644f1a706c',
    'restore': '3e0df766fe2c08764089fd516fc0ba4aa373258d879d96724119b6156097f29e',
    'irq': '3572ca8058a0606728933cc814cb06f09371cdbc89860c0ce43f7469cba4a2e2',
    'owner': '605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a',
    'observe': '27a328e816fe007633329ac1dfcb342e592328c329ade411d364347227fe0840',
    'publish': '37550da9f2d9b755eabb22043f5010dabd7ed03c822f4dab701d91acda98e60d',
    'terminal': '731ee024379416a2f481542c133ae45d249f525c3a5ea17f6c2188fbd44c72b1',
    'reuse': 'f30f38a7803c724cbdb89194d1413f3baae5bbc9a865bbf4b98ad3696969ae85',
    'transition': '0dfd9aefd7db5d509c73679d0a09e0c90e0606b2282c5c59dd022e9805ed7812',
    'allocator': 'ec0f9f21b0c6e982bff327b97beddf4743743de1a5a7248b655f3798bc82e8a1',
    'pagejob': '7f400f4a65bfee8cc4d91a6dc0371573dda72738a5ecc9caaaa43c64b0fd422e',
}
DISCOVERY_PROVIDERS = {
    **PROVIDERS,
    'pagejob': '80e48a5e80cbd0fc4767214aa3b4df15e5d660905f048fb066ecd96480c640d6',
    'bootmap': '3527ac41977a7605e811b498f08c35f6ee445940bd52d3017800d0cfe1d16fa8',
    'mmap': '53b12d01b999722770b4c561e0cf5c2dd6c00b0c950bc266c78c528e4e63cce1',
    'init': 'a0f44907f241929cc9e4471f6ad00510615598187f30341ad154deecdc0e7a82',
}
CONTEXT_PROVIDERS = {
    **DISCOVERY_PROVIDERS,
    'bootctx': '741cf79e99bfcf7f1f36b402935345053bf7be42ff80cf4a0e8eb3d279a3639d',
}
REGISTER_PROVIDERS = {
    **CONTEXT_PROVIDERS,
    'pagejob': 'c8e760a38956447e53fd7abbfaefaccafdf3c1bdc4f478801cce748deb3aed86',
    'bootmap': '444085224515ff31e084ff1acfc778ffac0818a7898ed0a7162807ad1eb70f26',
    'regs': 'b3721383560dbebfaa6fee83602bb3abd1818e1e1e309f12925877bf0f178e0c',
}
LIVE_PROVIDERS = {**REGISTER_PROVIDERS, 'live': 'b5c20ab6fbf7ef91209176375deae3b8540d787f49c484fdb7c10d632f63fb0b'}
IDT_PROVIDERS = {
    **LIVE_PROVIDERS,
    'idtgate': '5f717dc4f62033f591eeaa481fb090a244f0de9c29acbd05b6876426da1ebb09',
    'idtload': '51a1c384caf2e2f4a7689efe78ba8c70d46583f8d142780f8a12bb1f205f319e',
    'idtpub': 'd01d42f391ebeff84adac8cfe1c120c908aab6d722107e24fac4dbaf4d5e2d3a',
}
APIC_PROVIDERS = {
    **IDT_PROVIDERS,
    'picmask': '0e8fb63dba6b9e779279d54181de7ebaaf90d63b56895fb7ec9afa952716609c',
    'apic': '774a9fd052374c2b919ef2c58eed61a2730b3a53ae2c916af677562f4b7f30c9',
}
CONTRACT_PROVIDERS = {**APIC_PROVIDERS, 'contract': '998ff31a490a37d60dd0073eeedb6df37aee0a952b12605d9e215fe7d1524704'}
RESULT_PROVIDERS = {**CONTRACT_PROVIDERS, 'result': '7d42741485b42afe79f696c57e362713411f6bb633a16f46638a11e4a2d95175'}
QUARANTINE_PROVIDERS = {**RESULT_PROVIDERS, 'quarantine': 'c35345b872defcc8c5a1d64c8e22f4e836254d005cb39647a551f3d7058d58e9'}


DISPATCH_PROVIDERS = {
    **{name: QUARANTINE_PROVIDERS[name] for name in dispatch.NAMES},
    'dispatch': '3e2919587daadc6b78a4738cf2cb780fc71b8b532a47f1c0affe5901d2418323',
}


GS_PROVIDERS = {**DISPATCH_PROVIDERS, 'dispatch': '38f7a2cddf6f082b53deeeddfef872d55f8d781e9004cf56e6aeecf85f0b8f05'}
RETAINED_PROVIDERS = {
    **{name: GS_PROVIDERS[name] for name in retained.NAMES},
    'dispatch': '807476c0c839f5f4f06f295cb6947da53357af24991af5173708ce3b7030d535',
}


def terminal_paths(base, symbols, assembly, analyzer, native):
    """Prove the exact no-return stack change and subsequent sequential calls."""
    peak = 0
    for task in (0, 1):
        lo = symbols[f'task{task}_loop']
        end = symbols['owner_terminal_leave'] if task else symbols['task0_end']
        pos = lo
        while pos < end:
            ins = assembly[pos]
            op = ins.operation
            if op in (*base.CONDITIONAL, 'jmp'):
                target = base.direct_target(ins)
                if target in (symbols['abort'], symbols['frame_r15_mismatch']):
                    child = analyzer.function(target, 0, False)
                    require(not child['calls'] and child['halt_sites'], 'task diagnostic path')
                    peak = max(peak, child['bytes'])
                else:
                    require(target in assembly and (lo <= target < end or task and target == end),
                            'task control escapes fixed loop')
            else:
                require(op in ('pause', 'inc', 'cmp', 'mov') and
                        (op in ('pause', 'cmp') or ins.operands.startswith('QWORD PTR [rip')),
                        'task stack or register mutation')
            pos = ins.following
        require(pos == end and op == 'jmp' and target == (end if task else symbols['owner_terminal_park']),
                'task terminal edge')

    leave, control = symbols['owner_terminal_leave'], symbols['owner_terminal_control']
    require(assembly[leave].raw == b'\xfa', 'missing CLI before stack transition')
    new_stack = assembly[leave + 1]
    require(new_stack.raw == b'\x48\x8d\x25' + struct.pack('<i', symbols['stack64_top'] - new_stack.following),
            'off-stack LEA target')
    jump = assembly[new_stack.following]
    require(jump.operation == 'jmp' and base.direct_target(jump) == control, 'off-stack control transfer')
    release = assembly[symbols['owner_terminal_release']]
    require(release.operation == 'jmp' and base.direct_target(release) == symbols['hia_owner_lease_step'],
            'release tail transfer')
    quarantine = analyzer.function(symbols['owner_lease_quarantine'], 0, False)
    failure = 0
    if 'hia_owner_quarantine' in symbols:
        target = symbols['hia_owner_quarantine']
        failure = 8 + native.function(target)['bytes']
        site, = quarantine['calls']
        require(site['caller_debt'] == 0 and site['target'] == target and
                assembly[symbols['owner_lease_quarantine']].raw == b'\xfa' and
                quarantine['halt_sites'] == [dict(address=symbols['owner_lease_quarantine_halt'],
                                                  live_stack_bytes=0)], 'native refusal path')
    require(quarantine['bytes'] == failure and quarantine['halt_sites'], 'terminal failure path')
    pos, calls = control, []
    end = symbols.get('owner_reuse_begin', symbols['owner_terminal_halt'])
    while pos < end:
        ins = assembly[pos]
        op = ins.operation
        if op == 'call':
            target = base.direct_target(ins)
            if target == release.address:
                target = base.direct_target(release)
            calls.append((target, 8 + native.function(target)['bytes']))
        elif op == 'jmp' and 'owner_reuse_begin' in symbols:
            require(base.direct_target(ins) == ins.following == end, 'reuse entry transfer')
        elif op == 'jne':
            require(base.direct_target(ins) == symbols['owner_lease_quarantine'], 'bad refusal edge')
        else:
            require(op in ('mov', 'movabs', 'lea', 'test', 'cmp') and
                    ins.operands.split(',')[0] not in base.SP_NAMES and '[rsp' not in ins.operands,
                    'terminal control stack mutation')
        pos = ins.following
    expected = ('f5', 'hia_owner_terminal_quiet', 'hia_owner_terminal_retire', 'hia_owner_lease_step')
    if 'hia_owner_release_close' in symbols:
        expected += ('hia_owner_release_close',)
    require([x for x, _ in calls] == [symbols[key] for key in expected], 'terminal calls')
    require(pos == end and ('owner_reuse_begin' not in symbols or op == 'jmp'), 'terminal exit')
    pos = symbols['owner_terminal_halt']
    retry = assembly[symbols['owner_terminal_after_halt']]
    require(assembly[pos].raw == b'\xf4' and
            retry.address == pos + 1 and retry.operation == 'jmp' and base.direct_target(retry) == pos,
            'terminal HLT loop')
    bounds = dict(zip(expected, (size for _, size in calls), strict=True))
    if failure:
        bounds['hia_owner_quarantine'] = failure
    return peak, bounds


def fresh_paths(base, names, assembly, native):
    """Walk both the control-stack and task-stack sides of the one-way IRETs."""
    thunks = {'owner_terminal_release': 'hia_owner_lease_step',
              'owner_reuse_restore': 'hia_restore_frame',
              'owner_reuse_check_frame': 'hia_owner_current_frame'}
    dispatched = 'hia_owner_retained_next' in names
    if dispatched:
        del thunks['owner_reuse_check_frame']
    targets = {}
    for label, target in thunks.items():
        jump = assembly[names[label]]
        require(jump.operation == 'jmp' and base.direct_target(jump) == names[target], 'wrong tail jump')
        targets[jump.address] = names[target]
    control_exports = {'hia_owner_lease_step', 'hia_owner_reuse_prepare', 'hia_restore_frame',
                       'hia_owner_terminal_quiet'}
    job_exports = {'hia_owner_current_frame', 'hia_owner_reuse_account'}
    if dispatched:
        control_exports.remove('hia_owner_reuse_prepare')
        control_exports.add('hia_owner_retained_next')
        job_exports = {'hia_owner_retained_enter'}
    if 'hia_owner_release_close' in names:
        control_exports.add('hia_owner_release_close')
    with_allocator = 'hia_owner_pmm_page' in names
    if with_allocator:
        job_exports.update((*pmm.EXPORTS, 'hia_owner_pmm_page'))
    if 'owner_boot_root' in names:
        job_exports.update(symbol for _, symbol, _ in discovery.CORE.values())
    if 'owner_regs_page' in names:
        job_exports.update(registers.EXPORTS)
    if 'hia_owner_job_contract' in names:
        job_exports.add('hia_owner_job_contract')
    with_stack = 'owner_live_phase' in names
    samples = {}
    if with_stack:
        job_exports.update(('hia_owner_live_arm', 'hia_owner_live_scrub'))
        samples = {names['owner_live_' + key]: role for key, role in
                   (('before', 'job'), ('sample', 'temporary'), ('after', 'job'))}
    failure_stacks = set()
    page_sites = set()
    live = [(names['owner_reuse_begin'], 'control')]
    seen, calls = {}, {'control': {}, 'job': {}}
    if with_stack:
        calls['temporary'] = {}
    switched = set()
    while live:
        pos, stack = live.pop()
        if pos in seen:
            require(seen[pos] == stack, 'inconsistent accounting stack at merge')
            continue
        seen[pos] = stack
        if pos in (names['owner_lease_quarantine'], names['owner_terminal_halt']):
            continue
        require(names['owner_reuse_begin'] <= pos < names['owner_terminal_halt'], 'job path escape')
        ins = assembly[pos]
        op, args = ins.operation, ins.operands
        if op == 'call':
            target = base.direct_target(ins)
            target = targets.get(target, target)
            roles = job_exports if stack == 'job' else control_exports
            if stack == 'temporary':
                roles = {'hia_owner_live_check'}
            key, = [name for name in roles if names[name] == target]
            calls[stack][key] = 8 + native.function(target)['bytes']
            if key == 'hia_owner_pmm_page':
                page_sites.add(ins.following)
            if key == 'hia_restore_frame':
                require(stack == 'control', 'restore from job')
                live.append((names['owner_reuse_job'], 'job'))
                continue
        elif op in (*base.CONDITIONAL, 'jmp'):
            target = base.direct_target(ins)
            if target == names['owner_lease_quarantine']:
                # The fail-stop prefix uses the current stack. Never enter
                # from the temporary page or leave any stack switched.
                failure_stacks.add(stack)
            else:
                live.append((target, stack))
            if op == 'jmp':
                continue
        elif 'hia_owner_quarantine' in names and ins.raw == bytes.fromhex('4883e105'):
            require(stack == 'job', 'job1 token refusal site')
        elif 'hia_owner_retained_next' in names and ins.raw in (bytes.fromhex('4883e605'), bytes.fromhex('4883e606')):
            require((ins.raw[-1], stack) in ((5, 'job'), (6, 'control')), 'retained refusal site')
        elif pos in samples:
            # PUSHFQ and POP RCX are adjacent, with an eight-byte transient
            # charge fully discharged before the next native call.
            pop = assembly[ins.following]
            require(samples[pos] == stack and ins.raw == b'\x9c' and pop.raw == b'\x59' and
                    assembly[pop.following].operation == 'call', 'flags sample geometry')
            live.append((pop.following, stack))
            continue
        elif with_stack and pos == names['owner_live_switch']:
            saved = assembly[pos-3]
            require(stack == 'job' and saved.raw == b'\x48\x89\xe5' and seen.get(pos-3) == 'job' and
                    ins.raw == b'\x48\x89\xc4' and ins.following == names['owner_live_entered'],
                    'temporary stack activation')
            stack = 'temporary'
        elif with_stack and pos == names['owner_live_checked']:
            require(stack == 'temporary' and ins.raw == b'\x48\x89\xec' and
                    ins.following == names['owner_live_returned'], 'retained stack restoration')
            stack = 'job'
        elif op == 'lea' and args.startswith('rsp,'):
            require(stack == 'job' and ins.raw == b'\x48\x8d\x25' + struct.pack(
                    '<i', names['stack64_top'] - ins.following), 'bad accounting stack change')
            switched.add(pos)
            stack = 'control'
        else:
            require(op in ('mov', 'lea', 'cmp', 'xor', 'test', 'inc') and
                    args.split(',')[0] not in base.SP_NAMES and '[rsp' not in args,
                    'unexpected accounting stack effect')
        live.append((ins.following, stack))
    require(set(calls['control']) == control_exports and set(calls['job']) == job_exports and
            len(switched) == 1 and names['owner_terminal_halt'] in seen, 'incomplete fresh paths')
    if with_allocator:
        expected_sites = {names['owner_pmm_allocated'], names['owner_pmm_released']}
        if 'owner_regs_page' in names:
            expected_sites.update(names[key] for key in ('owner_regs_allocated', 'owner_regs_exhausted',
                                                          'owner_regs_released'))
        require(page_sites == expected_sites, 'allocator job call sites')
    # Job RSP starts below the previous raw160 frame. Both job entries
    # execute with IF clear and a stopped timer.
    if 'hia_owner_quarantine' in names:
        require(failure_stacks == {'control', 'job'}, 'unsafe fresh-work refusal context')
        for stack in failure_stacks:
            calls[stack]['hia_owner_quarantine'] = 8 + native.function(names['hia_owner_quarantine'])['bytes']
    peak = max(calls['job'].values()) + 160
    require(peak <= 16384 and max(calls['control'].values()) <= 8192, 'accounting stack limit')
    result = {'calls': calls, 'task_peak_including_retained_frame': peak,
              'control_peak': max(calls['control'].values())}
    if with_stack:
        require(all(seen.get(pos) == role for pos, role in samples.items()) and
                set(calls['temporary']) == {'hia_owner_live_check'}, 'temporary stack coverage')
        charge = max(8, calls['temporary']['hia_owner_live_check'])
        require(names['owner_pmm_end'] - names['owner_regs_page'] == 4096 and charge <= 4096-256,
                'temporary stack reaches guard or register image')
        result.update(temporary_peak=charge, temporary_capacity=4096-256)
    return result



def prove(folder):
    decoder = Path(shutil.which('objdump')).resolve()
    base = inspector.load_base(ROOT)
    checked(Path(linked.__file__), '7073c3978a11284e824bfbbac1b0b55e58b3139c6d497405476a442baafef9ea')
    checked(Path(inspector.__file__), '5f879bfd3ea5a3135ec4c543a92c5ef0ae69728a5a67e6cac16409ce58412efa')
    checked(Path(base.elf.__globals__['__file__']), '5d7766e71206871ed1248eac88a279e4a98acc8a9e5b630f3bd7751ea271bdab')
    inputs = {folder / name for name in ('guest.elf', 'guest32.elf', 'caller.S', 'caller.o')}
    inputs.add(decoder)
    before = {p: linked.identity(p) for p in inputs}
    images, names = linked.image_binding(base, {'guest': before[folder / 'guest.elf'],
                                                'image': before[folder / 'guest32.elf']})
    code = images[0]['sections']['.text']
    digest = sha256(code['data']).hexdigest()
    require(digest in PROFILES, 'unknown linked code')
    profile = PROFILES[digest]
    images_by_mode = {'dispatch': DISPATCH_IMAGES, 'gs': GS_IMAGES, 'retained': RETAINED_IMAGES}.get(profile, REFUSAL_TEXT)
    mode = next((name for name, value in images_by_mode.items() if digest == value), 'normal')
    count = {'observer': 5, 'publication': 6, 'terminal': 7, 'reuse': 8, 'transition': 9, 'pmm': 11, 'discovery': 14, 'context': 15, 'registers': 16, 'live': 17, 'idt': 20, 'apic': 22, 'contract': 23, 'result': 24, 'quarantine': 25, 'dispatch': 20, 'gs': 20, 'retained': 19}[profile]
    publish = terminal.publish
    observer = publish.parent
    expected = {'observer': observer.replace_span(observer.frozen_caller()),
                'publication': publish.caller(), 'terminal': terminal.caller(),
                'reuse': reuse.caller(), 'transition': transition.caller(),
                'pmm': pmm.caller(), 'discovery': discovery.caller(),
                'context': context.caller(), 'registers': registers.caller(), 'live': temporary.caller(), 'idt': idt.caller(), 'apic': apic.caller(), 'contract': contract.caller(), 'result': result_gate.caller(),
                'quarantine': quarantine_gate.caller(mode if profile == 'quarantine' else 'normal'), 'dispatch': dispatch.caller(mode if profile == 'dispatch' else 'normal'),
                'gs': gs.caller(mode if profile == 'gs' else 'normal'),
                'retained': retained.caller(mode if profile == 'retained' else 'normal')}[profile]
    require((folder / 'caller.S').read_text() == expected, 'caller source')
    {'observer': observer.check_layout, 'publication': publish.layout,
     'terminal': terminal.layout, 'reuse': reuse.layout, 'transition': transition.layout,
     'pmm': pmm.layout, 'discovery': discovery.layout, 'context': context.layout, 'registers': registers.layout, 'live': temporary.layout, 'idt': idt.layout, 'apic': apic.layout, 'contract': contract.layout, 'result': result_gate.layout,
     'quarantine': quarantine_gate.layout, 'dispatch': dispatch.layout, 'gs': gs.layout, 'retained': retained.layout}[profile](names)
    # Relocations overwrite their input bytes. Bind those bytes as well as
    # replaying every relocation against each loaded image.
    caller_pin = {
        'quarantine': REFUSAL_CALLERS.get(mode),
        'dispatch': DISPATCH_CALLERS.get(mode),
        'gs': GS_CALLERS.get(mode),
        'retained': RETAINED_CALLERS.get(mode),
        'result': 'ef4e64b43cb909133359e9a2a516bfefbbd90b62a8cc4617e3762fc903a39d5d',
        'contract': '81c948773b416a5f0fbbf2468f307decfae9c80904a40feb5696fc112d528437',
        'apic': '4611794b786096031ba323c63db9e7656cbdb917182a6d63729f1d5bd56e9932',
        'idt': '17d3d6900f2deaa2c6758149b5981fee8943c3c8f8c6593371f277676f467ea1',
        'live': '51cb0ba1b4c5b3222ba81edd1aeaa8790c3a000e1b4961f7ac7ce0e986427a06',
        'observer': '696fd07a10eef6df901e125106e32a397a0d86c678c07603b10207507d7d8a73',
        'publication': '468dc7ba837542e477736715c44bb851836e8bd93115f5edf5342a018abd09a4',
        'terminal': '2bc036981ee8c87b0f17e061c2251640bf5b5d19dd2ba45dfc3a4a6a0323026b',
        'reuse': '8a20477e797021f5fcf4478ee41171265f3fa6914369af8e84964d6cff92ab66',
        'transition': 'ab2e74353e8a48c61ca256dbf88985b1db04ae3356442a083560c5d335d2820f',
        'pmm': '1e10fc0305c28088153f555a9a4bdf3a75c1e1aa2efa6cff6c0c4ee8b41a6d74',
        'discovery': '19b5cf6f52b926759c4dd34f8afdf15d59aa0c898e210afa3958b9d0e152d1d2',
        'context': '09a67224cc44a99f7173e9d819e513ef9239b561d7e7cc24e407980f1d1a4222',
        'registers': '86c80ecdc3fb13cf132b4c57f99e8f40e24bede6d2c5b9785decffc3a65015cf',
    }
    # Ubuntu GNU as 2.42 emits different object bytes for the same
    # caller. Pin complete objects for both assembler families and still
    # bind all relocations and linked bytes below.
    ubuntu_242 = {
        'observer': '110d780057914c9d9f069d8610559a02d0e6fc0511d4e481042dd8307037575b',
        'publication': 'b9cbb95ed361cf84adfe30fd8e502a68c6c69c92217a0e218a894fabdf275fa3',
        'terminal': '605804d960f4dae18a79155df651d690c1952c08eaccd74575467da9297f8329',
        'reuse': '8bc2ffa06e12d90b466fe52ff69c95584865041a891dafb0f8e0dd197207ceb6',
        'transition': '9b531463a69ddb293de31da140c0a2ce63c032b1b7559dc8c612a0cc1146e55c',
        'pmm': 'e167f1fe9d26e55c9f13b1aa58670e18ecf348b92193626a339bde0fd4e8ea75',
        'discovery': 'bd7489ba13f0685f60940a0f5646f2739fa36e22d189463962d655522cf00d46',
        'context': 'a741bcfed14c57819d7997888169dccec5d7256ffe7dbf4f865efe79cbcb32d2',
        'registers': 'f9982814ffcb58252c98d706108221286d7588b3c6fcceffe2b849efefee6395',
    }
    candidate = folder / 'caller.o'
    digest_o = sha256(candidate.read_bytes()).hexdigest()
    require(digest_o == caller_pin[profile] or digest_o == ubuntu_242.get(profile), 'unknown caller object')
    receipts = linked.bind_observer(base, checked(candidate, digest_o), images)
    native_code, exports, spans = {}, set(), []
    starts = {}
    providers = {'discovery': DISCOVERY_PROVIDERS, 'context': CONTEXT_PROVIDERS,
                 'registers': REGISTER_PROVIDERS, 'live': LIVE_PROVIDERS, 'idt': IDT_PROVIDERS, 'apic': APIC_PROVIDERS, 'contract': CONTRACT_PROVIDERS, 'result': RESULT_PROVIDERS,
                 'quarantine': QUARANTINE_PROVIDERS, 'dispatch': DISPATCH_PROVIDERS, 'gs': GS_PROVIDERS, 'retained': RETAINED_PROVIDERS}.get(profile, PROVIDERS)
    for key, pin in list(providers.items())[:count]:
        path = folder / (key + '.o')
        checked(path, pin)
        before[path] = linked.identity(path)
        _, text, public = inspector.object_text(base, path)
        start, = {names[name] - row['value'] for name, row in public.items()}
        require(all(linked.bytes_at(image, start, len(text)) == text for image in images),
                'unbound native provider: ' + key)
        for name, row in public.items():
            symbol = images[0]['symbols'][name]
            require(symbol['size'] == row['size'] and symbol['info'] == row['info'] and
                    symbol['section'] == code['index'], 'native symbol')
            exports.add(names[name])
        starts[key] = start
        spans.append((start, start + len(text)))
        decoded = base.decode(text, start, decoder)
        for ins in decoded.values():
            if ins.operation == 'lock':
                require(ins.raw == inspector.LOCK_CMPXCHG64 and
                        ins.operands == 'cmpxchg QWORD PTR [rdx],rcx', 'unmodeled locked operation')
        native_code.update(decoded)
    require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])) and
            spans[-1][1] == code['address'] + code['size'], 'provider extents')

    # The exact RF provider is pinned above. Its 15 pushes and sole indirect
    # CALL use a 16-byte-aligned raw160 frame provided by either task loop.
    irq = linked.bytes_at(images[0], names['hia_irq_entry'], 562)
    require(irq[:24] == bytes.fromhex('5053515256575541504151415241534154415541564157fc') and
            irq[315:321] == bytes.fromhex('4883e4f0ffd0') and irq[532:560] == base.ENTER_TAIL,
            'RF IRQ save/dispatch/restore geometry')
    restore = linked.bytes_at(images[0], starts['restore'], spans[1][1] - starts['restore'])
    require(restore.count(base.ENTER_TAIL) == 1, 'restore terminal geometry')
    switch = starts['restore'] + restore.index(base.ENTER_TAIL)
    native = base.Analyzer(native_code, spans, {}, switch, 16384)

    prefix = linked.bootstrap32(names)
    setup = bytes.fromhex('66b810008ed88ec08ed0488d25') + struct.pack(
        '<i', names['stack64_top'] - names['long64'] - 17)
    require(names['_start'] == code['address'] and code['data'].startswith(prefix + setup),
            'unbound 32-bit or 64-bit setup')
    lo, hi = names['long64'], spans[0][0]
    assembly = base.decode(linked.bytes_at(images[0], lo, hi - lo), lo, decoder)
    if profile in ('discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        capture = assembly[lo + len(setup)]
        require(capture.raw == b'\x89\x1d' + struct.pack(
            '<i', names['owner_boot_meta'] - capture.following), 'Multiboot EBX capture')
    caller = linked.CallerAnalyzer(base, assembly, lo, hi, native, exports, names)
    boot = caller.function(lo + len(setup), 0, False)
    initial_calls = {}
    if profile in ('context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        for key in ('hia_owner_boot_prepare', 'hia_owner_lease_initialize', 'hia_owner_boot_commit'):
            site, = [call for call in boot['calls'] if call['target'] == names[key]]
            require(site['caller_debt'] == 0, 'boot ownership stack')
            initial_calls[key] = 8 + native.function(names[key])['bytes']
    if profile in ('idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        for key, count_sites in (('hia_owner_idt_gate', 2), ('hia_owner_idt_publish', 1),
                                 ('hia_owner_idt_load', 1), ('hia_owner_idt_gs', 1)):
            sites = [call for call in boot['calls'] if call['target'] == names[key]]
            require(len(sites) == count_sites and all(not site['caller_debt'] for site in sites),
                    'IDT bootstrap sites or stack')
            initial_calls[key] = 8 + native.function(names[key])['bytes']
        require(all(inst.operation not in ('lidt', 'wrmsr') for ip, inst in assembly.items()
                    if lo <= ip < names['owner_boot_prepared']), 'unexpected boot assembly publication')
    if profile in ('apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        for key in ('hia_owner_apic_snapshot', 'hia_owner_mask_pic', 'hia_owner_apic_prepare'):
            site, = [call for call in boot['calls'] if call['target'] == names[key]]
            require(site['caller_debt'] == 0, 'APIC setup stack')
            initial_calls[key] = 8 + native.function(names[key])['bytes']
        require(all(inst.operation not in ('rdmsr', 'in', 'out') for ip, inst in assembly.items()
                    if lo <= ip < names['owner_apic_prepared']), 'unexpected early boot IO')
    callback = caller.function(names['irq_dispatch'], 8, True)
    require(boot['terminal_handoff_calls'] and callback['return_sites'] == 1, 'handoff or return')
    expected_calls = {'hia_owner_lease_step', observer.EXPORT, 'hia_owner_current_frame',
                      'hia_owner_lease_select_mutate', 'f4'}
    if count > 5:
        expected_calls.add(publish.EXPORT)
    if count > 8:
        expected_calls.update(set(transition.EXPORTS) - {'hia_owner_release_close'})
    if profile in ('contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        expected_calls.add('hia_owner_irq_contract')
        expected_records = b''.join(struct.pack('<4Q', names[f'task{i}_stack_top'], names[f'task{i}_loop'],
                                                names[f'task{i}_end'], i) for i in (0, 1))
        for image in images:
            rodata = image['sections']['.rodata']
            start = names['owner_frame_contracts'] - rodata['address']
            require(start >= 0 and rodata['data'][start:start+64] == expected_records,
                    'current-frame contract table differs')
    if profile in ('result', 'quarantine'):
        expected_calls.update(result_gate.EXPORTS)
    if profile == 'quarantine':
        expected_calls.add('hia_owner_quarantine')
    if profile in ('dispatch', 'gs', 'retained'):
        expected_calls = {'hia_owner_irq_dispatch', 'hia_owner_quarantine'}
    calls = callback['calls']
    require(len(calls) == len(expected_calls) and {c['target'] for c in calls} ==
            {names[key] for key in expected_calls} and all(c['caller_debt'] == 24 for c in calls),
            'callback calls or saved registers')
    fresh = {}
    terminal_bounds = {}
    if count >= 7:
        local, terminal_bounds = terminal_paths(base, names, assembly, caller, native)
        if count >= 8:
            fresh = fresh_paths(base, names, assembly, native)
    else:
        tasks = [caller.function(names[f'task{i}_loop'], 0, False) for i in (0, 1)]
        require(all(not t['calls'] and not t['return_sites'] for t in tasks), 'task loop call')
        local = max(t['local_bytes'] for t in tasks)
    require(native.handoff_sites == {switch}, 'initial restore control transfer')
    irq_calls = {key: 8 + native.function(names[key])['bytes'] for key in expected_calls}
    irq_peak = 160 + 8 + callback['bytes']
    envelope = irq_peak + local + (-local % 16)
    control_peak = max(terminal_bounds.values(), default=0)
    bss = images[0]['sections']['.bss']
    end = bss['address']
    for stack, capacity in [('stack32', 4096), ('stack64', 8192), ('task0_stack', 16384), ('task1_stack', 16384)]:
        start, top = names[stack], names[stack + '_top']
        require(end <= start < top <= bss['address'] + bss['size'] and
                start % 16 == 0 and top - start == capacity, 'stack geometry')
        end = top
    require(max(boot['bytes'], control_peak) <= 8192 and envelope <= 16384, 'stack overflow')
    require(all(linked.identity(p) == record for p, record in before.items()), 'changed proof input')
    return {'profile': profile, 'linked_text_sha256': digest, 'bound_providers': count,
            'linked_images': 2, 'caller_relocations': sum(row['relocations'] for row in receipts),
            'initial_calls': initial_calls, 'bootstrap': boot['bytes'], 'ordinary_irq': irq_peak, 'diagnostic_irq': envelope,
            'irq_calls': irq_calls, 'terminal_calls': terminal_bounds, 'terminal_peak': control_peak, 'fresh_work': fresh,
            'native_functions': len(native.functions), 'native_reachable': len(native.decoded_reachable),
            'decoder_sha256': before[decoder]['sha256'], 'whole_kernel_stack_qualified': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folders', type=Path, nargs='+')
    args = parser.parse_args()
    print(json.dumps([prove(folder.resolve()) for folder in args.folders], sort_keys=True, indent=2))
