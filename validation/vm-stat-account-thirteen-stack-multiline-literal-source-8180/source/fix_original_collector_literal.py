#!/usr/bin/env python3
"""Literal-only saved-source adaptation; no imports or execution of any candidate."""
from pathlib import Path
import hashlib
import json
import re

ROOT = Path('/tmp/heptakernel-8180-thirteen-stack-binding')
OLD = Path('/tmp/heptakernel-8180-vm-linked99-recovery/source-blobs/da3398cc2c4fc0a74a28f76dcdd9a573fb247f9a')
def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

raw = OLD.read_bytes()
assert identity(raw)['git_blob'] == OLD.name
before = b'''    literal = config["original_collector_literal_text"]
    need(type(literal) is str and "\\n" not in literal,
         "one complete measured source-binding literal line")
    actual_literal = exact_json(literal.encode("utf-8"))
'''
after = b'''    literal = config["original_collector_literal_text"]
    need(type(literal) is str,
         "complete original measured source-binding JSON literal")
    actual_literal = exact_json(literal.encode("utf-8"))
'''
assert raw.count(before) == 1
new = raw.replace(before, after, 1)
assert new.count(after) == 1 and new.replace(after,before,1) == raw
def definitions(value):
    marks = list(re.finditer(rb'^(?:def|class) ([A-Za-z_][A-Za-z0-9_]*)\b',value,re.M))
    return {m.group(1).decode():value[m.start():marks[i+1].start() if i+1<len(marks) else len(value)]
            for i,m in enumerate(marks)}
old_defs,new_defs = definitions(raw),definitions(new)
assert old_defs.keys() == new_defs.keys()
changed = [name for name in old_defs if old_defs[name] != new_defs[name]]
assert changed == ['verify_original_inspection']
collector = (ROOT/'frozen/4d1ba2c9e583d99728cd1abed120b80520850d18').read_bytes()
text = collector.decode()
marker = 'ACTUAL_BINDING = '
assert text.count(marker) == 1
start = text.index(marker)+len(marker)
value,n = json.JSONDecoder().raw_decode(text[start:])
literal = text[start:start+n]
assert '\n' in literal and text[start+n:start+n+1] == '\n'
assert set(value) == {'files','independent_graph_review_schema','root_graph_review_schema'}
assert len(value['files']) == 8
baseline_path = ROOT/'frozen/59ac4a9ed7d39c2d4c25a57718211bca5b1786b6'
baseline = baseline_path.read_bytes()
assert identity(baseline)['git_blob'] == baseline_path.name
assert baseline.count(b'ACTUAL_BINDING = None\n') == 1
assert baseline.replace(b'ACTUAL_BINDING = None\n',(marker+literal+'\n').encode(),1) == collector
assert baseline.replace(b'ACTUAL_BINDING = None\n',(marker+json.dumps(value,separators=(',',':'))+'\n').encode(),1) != collector
source_path = ROOT/'source/restore_vm_stat_account_thirteen_stack_inputs.py.in'
source_path.write_bytes(new)
relation = {
    'schema':'heptakernel.thirteen-stack-original-collector-literal-compatibility-relation.v1',
    'status':'SOURCE_ONLY_FULL_LITERAL_INVERSE_VERIFIED',
    'baseline':identity(raw),'candidate':identity(new),
    'path':'tools/restore_vm_stat_account_thirteen_stack_inputs.py.in',
    'patches':[{'before':before.decode(),'after':after.decode(),'occurrences':1}],
    'whole_forward_and_reverse_bytes_equal':True,
    'unchanged_definition_count':len(old_defs)-1,'total_definitions':len(old_defs),
    'changed_definition':'verify_original_inspection',
    'complete_unchanged_definition_names':[x for x in old_defs if x not in changed],
    'original_inspector_collector':identity(collector),
    'original_inspector_collector_template':identity(baseline),
    'exact_original_binding_literal':literal,
    'strict_original_binding_keys':list(value),
    'strict_original_binding_file_count':len(value['files']),
    'original_binding_literal_newlines':literal.count('\n'),
    'whole_original_template_plus_saved_literal_equals_active_source':True,
    'one_line_reserialization_does_not_equal_original_active_source':True,
    'finding':'The already activated original4d1 has a multiline JSON literal; the previous consumer rejected that formatting before its unchanged strict field and complete source-byte checks.',
    'scope':'Only remove the newline prohibition and correct its diagnostic. Strict JSON parsing, exact fields/identities and whole original59ac-to4d1 reconstruction stay unchanged.',
    'original_limits_unchanged':True,
    'original_Inspector_source_and_process_unchanged':True,
    'execution':dict(AST=0,candidate_imports=0,restorer=0,collector=0,Inspector=0,objdump=0,Analyzer=0,linker=0,compiler=0,CI=0,ref_updates=0),
}
relation_path = ROOT/'source/multiline-collector-literal-relation.json'
relation_path.write_text(json.dumps(relation,indent=2)+'\n')
print(json.dumps({'source':identity(source_path.read_bytes()),'source_local_path':str(source_path),
    'relation':identity(relation_path.read_bytes()),'relation_local_path':str(relation_path)},indent=2))
