#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline replay of genuine cross-compiler Kconfig saved evidence bytes."""
from pathlib import Path
import json
import io
import re
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_kconfig_evaluated_inventory as inventory

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def probe(data, base, expected):
    for name, key in [('probe.o', 'compiled_sha256'), ('linked.o', 'linked_sha256')]:
        raw = data[base + '/' + name]
        require(fixed.digest(raw) == expected[key], 'target ELF raw hash')
        require(cross.elf_identity(raw) == (expected['elf_machine'], 2 if expected['bits'] == 64 else 1,
                                           2 if expected['endian'] == 'big' else 1, 1), 'actual target ELF identity')


def replay(directory=HERE):
    manifest = json.loads((directory/'member-sha256.json').read_bytes())
    summary = json.loads((directory/'summary.json').read_bytes())
    parts=[]
    for row in manifest['parts']:
        raw=(directory/row['path']).read_bytes()
        require(len(raw)==row['bytes'] and fixed.digest(raw)==row['sha256'],'archive part hash')
        parts.append(raw)
    archive=b''.join(parts)
    require(fixed.digest(archive) == manifest['archive_sha256'] == summary['archive_sha256'], 'archive identity')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
        members = t.getmembers()
        require(all(m.isfile() for m in members) and len(members) == len({m.name for m in members}), 'member shape')
        data = {m.name: t.extractfile(m).read() for m in members}
    require(set(data) == set(manifest['members']), 'member roster')
    for path, raw in data.items():
        require(fixed.digest(raw) == manifest['members'][path], 'member hash ' + path)
    held=inventory.read_evidence(directory.parent/'linux-kconfig-evaluated-hexagon-hold-20261224')
    total = 0
    for arch in summary['explicit_version_arches']:
        require(arch in cross.ARCH, 'unsupported architecture')
        report = json.loads(data[arch+'/report.json'])
        source = json.loads(data['materialized-source.json'])
        require(report['linux_commit'] == fixed.COMMIT and report['linux_root_tree'] == fixed.TREE, 'source identity')
        require(not report['inventory_complete'] and not report['full_rewrite_complete'], 'scope cannot close')
        require(report['status'] == 'PARTIAL_EVALUATED_HEXAGON_EXPLICIT_VERSION_PROFILE', 'scope status')
        require(report['requested_arch'] == arch and report['architecture_directory_covered'] == cross.source_arch(arch), 'arch identity')
        require(report['upstream_testconfig']['collected'] == report['upstream_testconfig']['passed'] == 21, 'original oracle denominator')
        require(len(source['rows']) == source['materialized_leaves'] == report['materialized_leaves'], 'source roster')
        require(source['kconfig_candidates'] == 1942 == report['kconfig_candidate_paths_materialized'], 'lexical scope')
        require(fixed.digest(fixed.json_bytes(source['rows'])) == source['materialized_sha256'] == report['source_materialized_sha256'], 'source identity binding')
        index = {x['path']: x['oid'] for x in source['rows']}
        require(len(index) == len(source['rows']), 'duplicate source')
        prefix, triple, machine, cls, symbol, _ = cross.ARCH[arch]
        tp = report['target_toolchain']['default_elf_probe']
        require(tp['elf_machine'] == machine and tp['bits'] == (64 if cls == 2 else 32) and tp['dumpmachine'] == triple, 'target identity')
        require(report['original_defconfig_generated_target']==(arch in cross.GENERATED_DEFCONFIGS),'generated target identity')
        require(report['original_defconfig_target']==cross.ARCH[arch][5],'default target')
        require(all(index[p]==oid for p,oid in report['original_defconfig_input_blobs'].items()),'original defconfig input pin')
        probe(data, arch+'/default-probe', tp)
        require([x['profile'] for x in report['results']] == list(fixed.PROFILES), 'profile roster')
        for x in report['results']:
            base=arch+'/'+x['profile']+'/'
            dot,auto,cmd = (data[base+'initial/'+name] for name in ('config','auto.conf','auto.conf.cmd.normalized'))
            for name,raw,key in [('config',dot,'config_sha256'),('auto.conf',auto,'auto_conf_sha256')]:
                require(raw==data[base+'cold/'+name] and fixed.digest(raw)==x[key]==x['cold_'+key], 'raw cold profile equality')
            require(cmd==data[base+'cold/auto.conf.cmd.normalized'] and x['dependency_cmd_sha256']==x['cold_dependency_cmd_sha256'], 'cold dependency binding')
            require(b'ifneq "$(srctree)" "<LINUX>"' in cmd.splitlines(), 'normalized srctree guard')
            cc,ld=cross.target_names(arch)
            for k,v in [('ARCH',arch),('CC',cc),('LD',ld)]:
                require(f'ifneq "$({k})" "{v}"'.encode() in cmd.splitlines(), 'ARCH/tool binding')
            dotmap,automap=fixed.parse_dotconfig(dot),fixed.parse_autoconf(auto)
            require(dotmap.get(symbol)=='y' and {k:v for k,v in dotmap.items() if v is not None}==automap, 'target symbol map')
            require((64 if dotmap.get('CONFIG_64BIT')=='y' else 32)==x['resolved_bits'], 'resolved bit width')
            require(('big' if dotmap.get('CONFIG_CPU_BIG_ENDIAN')=='y' else 'little')==x['resolved_endian'], 'resolved byte order')
            dep=cross.dependencies(cmd,arch)
            bound=[{'path':p,'oid':index[p]} for p in dep]
            require(fixed.json_bytes(bound)==data[base+'evaluated-dependencies.json'] and fixed.digest(fixed.json_bytes(bound))==x['dependencies_sha256'], 'dependency rows')
            require(fixed.json_bytes(dotmap)==data[base+'resolved-map.json'] and fixed.digest(fixed.json_bytes(dotmap))==x['resolved_map_sha256'], 'symbol rows')
            counts={'serialized_symbols':len(dotmap),'active_assignments':len(automap),'explicit_unset':sum(v is None for v in dotmap.values()),'y':sum(v=='y' for v in automap.values()),'m':sum(v=='m' for v in automap.values()),'parsed_include_files':len(dep)}
            require(counts==x['counts'], 'profile counts')
            tp=x['actual_target_elf_probe']
            expected_machine=93 if arch=='arc' and x.get('resolved_isa')=='arcompact' else machine
            if arch=='arc':
                require(tp['isa']==x['resolved_isa'],'ARC ISA target proof')
            require(tp['elf_machine']==expected_machine and tp['dumpmachine']==triple and tp['bits']==x['resolved_bits'] and tp['endian']==x['resolved_endian'], 'profile target ELF')
            if x['profile']=='defconfig' and arch in cross.GENERATED_DEFCONFIGS:
                log=data[base+'logs/defconfig.log.normalized'].decode()
                actual=[]
                for line in log.splitlines():
                    b=re.fullmatch(r'Using <LINUX>/(.+) as base',line);f=re.fullmatch(r'Merging <LINUX>/(.+)',line)
                    if b or f:
                        path=(b or f).group(1);actual.append({'role':'base' if b else 'merge','path':path,'oid':index[path]})
                require(actual==x['observed_original_defconfig_merges'],'generated defconfig actual merge rows')
                require(data[f'prior/{arch}/r2-actual-config']==dot,'prior actual generated config matches final')
            q=tp['hexagon_isa_qualification']
            require(q['requested_isa_version']==dotmap['CONFIG_HEXAGON_ARCH_VERSION']=='60','explicit requested v60')
            require(q['effective_isa_version']=='60' and q['original_cc_option_exit']==0 and q['exact_isa_match'] is True,'explicit requested ISA actually accepted')
            raw=data[base+'target-probe/compiler-macros.txt']
            require(fixed.digest(raw)==q['compiler_macros_sha256'] and b'#define __HEXAGON_ARCH__ 60' in raw.splitlines(),'real LLVM target macros')
            err=data[base+'target-probe/requested-option.stderr']
            require(fixed.digest(err)==q['original_cc_option_stderr_sha256'] and not err and '-mv60' in tp['compile_argv'],'real explicitly accepted v60')
            seed=x['explicit_hexagon_seed']
            unseeded=data[base+'original-unseeded.config'];requested=data[base+'requested-seed.config']
            require(unseeded==held[base+'initial/config'] and fixed.digest(unseeded)==seed['original_unseeded_sha256'],'same actual original v2 baseline')
            require(fixed.digest(requested)==seed['requested_seed_sha256'],'exact original scripts/config seed')
            before=fixed.parse_dotconfig(unseeded);after=fixed.parse_dotconfig(requested)
            require(before['CONFIG_HEXAGON_ARCH_VERSION']=='2','unchanged held v2')
            before['CONFIG_HEXAGON_ARCH_VERSION']='60'
            require(after==before,'one explicit input symbol changed')
            require(fixed.blob(data['source/scripts/config'])==seed['scripts_config_oid']==index['scripts/config'],'actual pinned original seed tool')
            probe(data, base+'target-probe', tp)
            total += 1
    require(total==3*len(summary['explicit_version_arches']), 'total profile count')
    source=json.loads(data['materialized-source.json']);idx={r['path']:r['oid'] for r in source['rows']}
    require(fixed.blob(data['source/elf-em.h'])==idx['include/uapi/linux/elf-em.h'],'original ELF identity source')
    print(json.dumps({'status':'PASS_OFFLINE_PRESERVED_HEXAGON_V60_PROFILE_BYTES','profiles':total,'members':len(data),'full_rewrite_complete':False}))


if __name__=='__main__':
    replay(Path(sys.argv[1]) if len(sys.argv)==2 else HERE)
