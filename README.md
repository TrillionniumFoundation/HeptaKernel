# Isolated CCITT / ITU-T first source campaign

This branch contains nine fixed inputs and the orchestration needed to generate and test four HIA texts. Its baseline is main commit `52cff6c3cc2d6df9901c4c788975e4ee0095e1fd`.

The single workflow runs the author and strict source VM once in a fresh directory. It preserves separate stdout/stderr, process and command records, exact inputs, generated HIA/ABI/LICENSE files and success or failure reports. Complete evidence is uploaded as an artifact and returned as a numbered log capsule with content digests.

Execution results are pending at this commit. Source-model success requires both successful child commands and complete evidence readback. Original C, HIA native compilation/execution and guest qualification remain separate work.

This branch is a minimal test fixture. For integration, review and copy individual generated files and their evidence to main, preserving the main kernel tree.
