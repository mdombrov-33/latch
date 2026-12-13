# Learning checkpoints

At completion of each milestone create `harness/walkthroughs/Mxx.md`, under ~900 words, with actual paths and symbols (not aspirational names), working command(s), and evidence IDs. Use this template:

- **Goal and mental model:** what the milestone adds, where it sits in the application.
- **Read in order:** 3–6 files and specific functions, why each exists; identify boilerplate safe to skip.
- **Trace one request:** input → validation → identity → decisions → state/effect → audit, as applicable. Include data shapes but no credentials or unrestricted traces.
- **Why it is built this way:** trade-offs, failure modes, and relation to invariants; do not repeat the full specification. Explain one alternative rejected.
- **Try it:** a reproducible happy-path command, two negative/failure experiments with synthetic fixtures, expected output/DB state and recovery. Use a disposable environment.
- **Proof and limits:** tests run and outcomes; known unverified behavior, residual risks, what to study next. Never pretend an unrun experiment succeeded.
- **Reading:** topic/chapter references to Thomas De Vos, Securing Enterprise AI Agents, not verbatim book text.

For individual features, completion report can be 4–8 lines with key path, reason, check, and any blocker; avoid per-feature long diaries. Do not auto-load walkthroughs during normal coding. A learning session should be read-only unless explicitly asked to edit. Demonstrate failure by changing test fixtures/config in disposable environments, not weakening production controls. User can ask questions of the implemented code; cite concrete symbols and explain exact data flow.
