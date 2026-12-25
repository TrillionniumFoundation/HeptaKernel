function projectExactOperationalText(text, parameters, I) {
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  let projected = text;
  const ordered = [...parameters].sort((a, b) => b.value.length - a.value.length);
  for (const p of ordered) {
    need(typeof p.value === "string" && p.value.length > 0 &&
      typeof p.placeholder === "string" && !text.includes(p.placeholder), "explicit nonempty unique private parameter");
    need(projected.includes(p.value), "every private parameter has an actual occurrence");
    projected = projected.split(p.value).join(p.placeholder);
  }
  let restored = projected;
  for (const p of ordered) restored = restored.split(p.placeholder).join(p.value);
  need(restored === text, "complete original byte restoration");
  return {
    schema: "heptakernel.explicit-private-operational-request-projection.v1",
    status: "UNEXECUTED",
    scope: "Labelled projection only. Original operational text remains computed-only/private; restore exact caller-supplied parameters and verify the full original identity.",
    original_computed_identity: I.identity(text),
    projected_text: projected,
    projected_text_identity: I.identity(projected),
    private_parameters: ordered.map(p => ({placeholder: p.placeholder, binding_alias: p.binding_alias || p.placeholder,
      utf8_bytes: I.utf8(p.value).length, sha256: I.sha256(I.utf8(p.value))})),
    whole_inverse_equal: true
  };
}
