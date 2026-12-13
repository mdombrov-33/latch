# Enterprise Access Agent — implementation starter

A synthetic enterprise IT access-request agent with real identity, authorization, durable workflows, secure MCP/RAG and audit. This is the specification and coding-agent harness, **not a finished application**. Extract into an empty folder (choose any project name), including hidden `.agents/` files. No dependency lockfile or migration is fabricated: Codex creates them with the real tools in the first relevant milestone.

## Start

Install Git, Python 3.11+ for the standalone harness, Just, uv, Bun and Docker with Compose on your machine. Backend Python version selection is a verified M00 task (prefer 3.12 until all dependencies demonstrate compatibility). No API key is needed to start.

```sh
git init
python3 scripts/harness.py check
python3 scripts/harness.py next
```

Optional: commit this starter as the baseline (`git add . && git commit -m 'docs: initialize specification and harness'`). Open Codex in this directory and paste `START-CODEX.md`. For later sessions simply ask: "Implement the next eligible feature, verify it, and stop at the milestone boundary." Use `just next`, `just context F001`, `just status`, `just check`. All recipes can also be invoked with `python3 scripts/harness.py ...` if Just is missing.

## How to learn

At each milestone read the walkthrough, inspect the cited code paths, follow a request through the system, and rerun the proposed negative experiments in the synthetic environment. No need to hand-type boilerplate. Ask Codex to explain actual files, not theoretical substitutes. Security-sensitive features must include an observable denial and proof that no unauthorized effect occurred.

## Specification

`docs/INDEX.md` is the human navigation page. `docs/archive/discovery.md` preserves all 36 accepted architectural decisions, not a startup dependency. All current design defaults are documented in the modular specs; model identifiers, exact package versions and limits are provisional until tested. The original PDF is deliberately not redistributed. No real provisioning or production credentials. Remote deployment is optional. No Kubernetes.

## Harness caveats

The standard-library harness controls ordinary state transitions and records actual command outcomes. It is not a sandbox or proof of correctness; a coding agent with write access could alter scripts/tests. Review diffs and use CI/branch protection for stronger assurance. Evidence is historical; changes can invalidate it. Reopen affected features and dependencies when a regression is found. No automatic Git commits, network calls or installs are performed by the harness itself. Application checks do not exist until their implementation feature creates them, and missing checks fail rather than count as passing.

A failed verification leaves the feature active. After resolving a documented blocker, run `python3 scripts/harness.py reopen F001 "dependency restored"` (substitute the actual feature ID), then start/verify again. Reopening a passing prerequisite also invalidates dependent feature states; old evidence remains on disk. `python3 -m unittest discover -s scripts/tests -v` runs isolated harness self-tests. `python3 scripts/harness.py budget` estimates repository guidance size; the actual Codex session cost must be measured in Codex.

For a single long reading copy of the technical design, use `just design` (or `python3 scripts/export_design.py`). It generates ignored `.local/design.md` from the canonical modules. Codex should not read that export during normal development.
