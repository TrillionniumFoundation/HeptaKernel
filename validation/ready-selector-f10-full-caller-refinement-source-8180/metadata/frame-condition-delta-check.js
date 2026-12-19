function verifyF10FrameConditionRevision(input, sha256) {
  "use strict";
  const need = (ok, text) => { if (!ok) throw new Error(text); };
  need(input && input.schema === "heptakernel.f10-frame-condition-revision-input.v1", "input schema");
  need(typeof sha256 === "function" && Array.isArray(input.files) && input.files.length === 2, "inputs");
  const results = input.files.map((row) => {
    need(typeof row.before === "string" && typeof row.after === "string", "whole source text");
    need(row.before.length <= 131072 && row.after.length <= 131072, "source byte budget");
    need(/^[\x00-\x7f]*$/.test(row.before) && /^[\x00-\x7f]*$/.test(row.after), "ASCII byte spelling");
    for (const side of ["before", "after"]) {
      need(row[side].length === row.identities[side].bytes, side + " bytes");
      need(sha256(row[side]) === row.identities[side].sha256, side + " SHA256");
      need(/^[0-9a-f]{40}$/.test(row.identities[side].git_blob), "Git identity syntax");
    }
    need(Array.isArray(row.edits) && row.edits.length === 3, "three exact text edits");
    let forward = row.before;
    const edits = row.edits.map((edit, ordinal) => {
      need(typeof edit.before === "string" && edit.before.length > 0 && typeof edit.after === "string" && edit.after.length > 0, "nonempty edit");
      const offset = forward.indexOf(edit.before);
      need(offset >= 0 && forward.indexOf(edit.before, offset + 1) < 0, "unique original edit");
      const firstLine = forward.slice(0, offset).split("\n").length;
      forward = forward.slice(0, offset) + edit.after + forward.slice(offset + edit.before.length);
      return {ordinal: ordinal + 1, offset_in_sequential_input: offset, first_line_in_sequential_input: firstLine, before: edit.before, after: edit.after};
    });
    need(forward === row.after, "complete forward reconstruction");
    let reverse = row.after;
    for (const edit of [...row.edits].reverse()) {
      const offset = reverse.indexOf(edit.after);
      need(offset >= 0 && reverse.indexOf(edit.after, offset + 1) < 0, "unique revised edit");
      reverse = reverse.slice(0, offset) + edit.before + reverse.slice(offset + edit.after.length);
    }
    need(reverse === row.before, "complete inverse reconstruction");
    return {role: row.role, before: row.identities.before, after: row.identities.after, edits,
      complete_forward_equal: true, complete_inverse_equal: true, all_other_bytes_unchanged: true};
  });
  return {schema: "heptakernel.f10-frame-condition-revision-check.v1",
    status: "EXACT_TWO_SOURCE_CONTRACT_REVISION_TEXT_PASS",
    scope: "New bounded source-text comparison only. It neither evaluates the checker or observer nor proves the added callee premise. Git blob custody is separately checked by complete API readback.",
    files: results, checker_API_calls: 0, observer_calls: 0, old_method_calls: 0,
    target_or_compiler_calls: 0, changed_checker_transfer_or_matching_algorithms: false,
    preserved_initial_syntax_terminals: ["c86f3e", "789509"],
    final_source_syntax_calls_at_this_check: 0};
}