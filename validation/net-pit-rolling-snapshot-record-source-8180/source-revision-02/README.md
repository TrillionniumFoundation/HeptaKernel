# Rolling snapshot lookup: function-wide identifiers

This source revision fixes repeated constant identifiers across blocks. The original uncompiled draft reused `one` in locate/record and `zero` in header/record/terminal. The existing compiler keeps one name/type table per function, while ROOT's first source reader checked local blocks only. The original source and this finding are retained.

Four constant definitions and their uses are renamed in three complete blocks. All operators, constant values, types, guards, edges, effects and ABI types are unchanged. The complete forward and inverse source relation is recorded. A proposed intermediate name collided with an existing boolean; the function-wide checker rejected that unpublished text before any write. The corrected public/private functions contain 168/22 unique definitions including block parameters.

The full record, ring-window, terminal count and saved counter arguments are unchanged. The reader still has two functions, fourteen blocks and at most 152 byte loads with no stores. Independent source review, compiler/link-view ABI qualification, immutable snapshot provenance and full frame/event comparison remain open. No HIA or compiler was invoked.
