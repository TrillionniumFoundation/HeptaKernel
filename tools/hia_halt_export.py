# SPDX-License-Identifier: GPL-2.0-only
"""Privileged HIA halt terminator for a single exported function."""


def halt_export(text, once, words):
    assert "halt" not in words
    words["halt"] = max(words.values()) + 1
    # The new terminal has no successor. Only the exported
    # function may use it. Existing trap codes continue to emit UD2.
    marker = "    if code < @allocation@ or code > @user@:"
    text = once(text, marker, """    if code == @halt@:
        if get(w, 200) != 9 or get(w, 72) != 0:
            return fail(w, 67)
        require_effects(w, 24)
        next_token(s, w)
        account_nodes(w, 3)
        # CLI, then HLT. After a wakeup, jump back to HLT.
        emit(o, w, 250)
        emit(o, w, 244)
        emit(o, w, 235)
        emit(o, w, 253)
        return 0
""" + marker)
    return text
