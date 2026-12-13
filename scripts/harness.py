#!/usr/bin/env python3
"""Small repository-local state and verification tool; no application dependencies.

A passing feature means its declared commands exited successfully, not that an
LLM's implementation is correct. CI and human review remain necessary.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
STATUSES = {"pending", "active", "blocked", "passing"}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write_json(path, data):
    """Replace state atomically so interruption cannot leave half a JSON file."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        json.dump(data, f, indent=2)
        f.write("\n")
        f.flush()
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


class Harness:
    def __init__(self, root=ROOT):
        self.root = Path(root).resolve()
        self.dir = self.root / "harness"
        self.state_path = self.dir / "state.json"
        raw = json.loads((self.dir / "features.json").read_text())
        if raw.get("schema_version") != 1:
            raise ValueError("unsupported feature schema")
        self.features = {f["id"]: f for f in raw["features"]}
        if len(self.features) != len(raw["features"]):
            raise ValueError("duplicate feature IDs")
        self.state = json.loads(self.state_path.read_text())
        self.records = self.state["records"]

    def path(self, rel):
        p = (self.root / rel).resolve()
        if not p.is_relative_to(self.root):
            raise ValueError(f"path escapes repository: {rel}")
        return p

    def validate(self):
        if self.state.get("schema_version") != 1 or set(self.records) != set(self.features):
            raise ValueError("state/feature registry mismatch")
        active = [k for k, v in self.records.items() if v.get("status") == "active"]
        if len(active) > 1 or (active[0] if active else None) != self.state.get("active"):
            raise ValueError("exactly zero or one active feature; active pointer must match")
        seen = set()
        invariant_doc = self.path("docs/security/invariants.md").read_text()
        for k, f in self.features.items():
            if not re.fullmatch(r"F\d{3}", k) or not re.fullmatch(r"M\d{2}", f["milestone"]):
                raise ValueError(f"bad feature/milestone identifier: {k}")
            if not f["acceptance"] or not f["references"] or not f["checks"] or not f["invariants"]:
                raise ValueError(f"missing acceptance/references/checks/invariants: {k}")
            if not set(f["depends_on"]) <= seen:
                raise ValueError(f"dependency must precede feature (cycle or unknown): {k}")
            seen.add(k)
            if not self.path(f"harness/milestones/{f['milestone']}.md").is_file():
                raise ValueError(f"missing milestone: {k}")
            for ref in f["references"]:
                if not self.path(ref).is_file() or not ref.startswith("docs/") or ref.startswith("docs/archive/"):
                    raise ValueError(f"invalid active reference: {k}: {ref}")
            for inv in f["invariants"]:
                if not re.fullmatch(r"SEC-\d{2}", inv) or f"| {inv} |" not in invariant_doc:
                    raise ValueError(f"unknown invariant: {k}: {inv}")
            for c in f["checks"]:
                if not isinstance(c.get("argv"), list) or not c["argv"] or not all(isinstance(a, str) and a for a in c["argv"]):
                    raise ValueError(f"invalid command argv: {k}")
                if not self.path(c["cwd"]).is_dir() or not isinstance(c["timeout"], int) or not 1 <= c["timeout"] <= 1800:
                    raise ValueError(f"invalid check cwd/timeout: {k}")
            record = self.records[k]
            if record.get("status") not in STATUSES:
                raise ValueError(f"invalid status: {k}")
            if record["status"] in {"active", "passing"} and not self.deps_pass(k):
                raise ValueError(f"{k} depends on unverified feature")
            if record["status"] == "passing":
                ev = record.get("evidence", "")
                if not ev.startswith("harness/evidence/") or not self.path(ev).is_file():
                    raise ValueError(f"missing passing evidence: {k}")
                evidence = json.loads(self.path(ev).read_text())
                if evidence.get("feature") != k or evidence.get("spec_sha256") != digest(f):
                    raise ValueError(f"stale or invalid evidence: {k}; reopen after spec changes")
                results = evidence.get("results", [])
                if [r.get("check") for r in results] != f["checks"] or not all(r.get("exit_code") == 0 for r in results):
                    raise ValueError(f"evidence has failed/missing checks: {k}")

    def deps_pass(self, k):
        return all(self.records[d]["status"] == "passing" for d in self.features[k]["depends_on"])

    def next(self):
        if self.state["active"]:
            return self.state["active"]
        for k in self.features:
            if self.records[k]["status"] == "pending" and self.deps_pass(k):
                return k
        return None

    def feature(self, k):
        if k not in self.features:
            raise ValueError(f"unknown feature: {k}")
        return self.features[k]

    def save(self):
        write_json(self.state_path, self.state)

    def start(self, k):
        self.feature(k)
        if self.state["active"] == k:
            print(f"Resume {k}")
            return
        if self.state["active"] or self.records[k]["status"] != "pending" or not self.deps_pass(k):
            raise ValueError("feature not eligible; resolve active feature or blocked dependencies")
        self.records[k] = {"status": "active", "started_at": now()}
        self.state["active"] = k
        self.save()
        print(f"Started {k}")

    def block(self, k, reason):
        self.feature(k)
        if self.state["active"] != k or not reason.strip():
            raise ValueError("only active feature may be blocked; reason required")
        self.records[k] = {"status": "blocked", "reason": reason[:500], "at": now()}
        self.state["active"] = None
        self.save()
        print(f"Blocked {k}: {reason[:500]}")

    def reopen(self, k, reason):
        self.feature(k)
        if not reason.strip():
            raise ValueError("reason required")
        # Dependency evidence is no longer trustworthy after a prerequisite regresses.
        affected = {k}
        for f, spec in self.features.items():
            if affected.intersection(spec["depends_on"]):
                affected.add(f)
        for f in affected:
            previous = self.records[f]
            if previous["status"] != "pending":
                self.records[f] = {"status": "pending", "reopened_at": now(), "reason": reason[:500], "previous_evidence": previous.get("evidence")}
        if self.state["active"] in affected:
            self.state["active"] = None
        self.save()
        print(f"Reopened {k}; affected dependency chain: {len(affected)} feature(s). Historical evidence retained.")

    def context(self, k):
        f = self.feature(k)
        print(f"{k} · {f['milestone']} · {f['title']} [{self.records[k]['status']}]")
        print("Dependencies:", ", ".join(f"{d}({self.records[d]['status']})" for d in f["depends_on"]) or "none")
        print("Invariants:", ", ".join(f["invariants"]))
        print("Acceptance:")
        for a in f["acceptance"]:
            print(f"- {a}")
        print("Read only relevant sections of:")
        size = 0
        for r in f["references"]:
            n = self.path(r).stat().st_size
            size += n
            print(f"- {r} (~{n//4} tokens)")
        print(f"Full referenced files estimated {size//4:,} tokens (bytes/4 heuristic, not tokenizer); select relevant sections if large.")
        if size > 24000:
            print("Context warning: use headings/targeted reads, never truncate required security rules.")
        print("Checks:")
        for c in f["checks"]:
            print(f"- cwd={c['cwd']}: {json.dumps(c['argv'])}")

    def verify(self, k):
        f = self.feature(k)
        if self.state["active"] != k or not self.deps_pass(k):
            raise ValueError("start feature before verification; prerequisites must pass")
        # Logs stay outside committed evidence; only command/exit code/hash are stored.
        log_dir = self.root / ".local" / "verification"
        log_dir.mkdir(parents=True, exist_ok=True)
        run_id = f"{k}-{uuid.uuid4().hex[:12]}"
        results = []
        for i, check in enumerate(f["checks"]):
            start = time.monotonic()
            log = log_dir / f"{run_id}-{i+1}.log"
            print(f"Run {i+1}/{len(f['checks'])}: {check['argv']} (cwd={check['cwd']})", flush=True)
            with log.open("wb") as out:
                try:
                    p = subprocess.run(check["argv"], cwd=self.path(check["cwd"]), stdout=out, stderr=subprocess.STDOUT, timeout=check["timeout"], check=False)
                    rc = p.returncode
                except FileNotFoundError:
                    rc = 127
                    out.write(b"Required command unavailable.\n")
                except subprocess.TimeoutExpired:
                    rc = 124
                    out.write(b"Verification timeout.\n")
            # Hash the complete log incrementally; do not inject large or sensitive output into context.
            h = hashlib.sha256()
            with log.open("rb") as stream:
                for part in iter(lambda: stream.read(65536), b""):
                    h.update(part)
            results.append({"check": check, "exit_code": rc, "seconds": round(time.monotonic()-start, 3), "log_sha256": h.hexdigest()})
            print(f"Exit {rc}; local log: {log.relative_to(self.root)} (inspect selectively; may contain sensitive output)", flush=True)
            if rc:
                break
        passed = len(results) == len(f["checks"]) and all(r["exit_code"] == 0 for r in results)
        try:
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root, capture_output=True, text=True, check=False, timeout=5)
            head = head.stdout.strip() if head.returncode == 0 else None
        except (FileNotFoundError, subprocess.TimeoutExpired):
            head = None
        ev = {"feature": k, "run_id": run_id, "at": now(), "spec_sha256": digest(f), "git_head_before_commit": head, "results": results, "passing": passed}
        rel = f"harness/evidence/{run_id}.json"
        write_json(self.path(rel), ev)
        if passed:
            self.records[k] = {"status": "passing", "evidence": rel, "verified_at": now()}
            self.state["active"] = None
        else:
            self.records[k]["last_failed_evidence"] = rel
        self.save()
        print(f"{'PASS' if passed else 'FAIL'} {k} · {rel}")
        return 0 if passed else 1

    def status(self):
        counts = {s: sum(r["status"] == s for r in self.records.values()) for s in sorted(STATUSES)}
        print(f"{len(self.features)} features | " + " | ".join(f"{s}: {n}" for s, n in counts.items()))
        for m in dict.fromkeys(f["milestone"] for f in self.features.values()):
            fs = [k for k, f in self.features.items() if f["milestone"] == m]
            p = sum(self.records[k]["status"] == "passing" for k in fs)
            print(f"{m} {p}/{len(fs)} passing")
        if self.state["active"]:
            print("Active:", self.state["active"])
        for k, r in self.records.items():
            if r["status"] == "blocked":
                print(f"Blocked {k}: {r.get('reason', '')[:160]}")
        print("Next:", self.next() or "none")

    def budget(self):
        # Byte count is a transparent approximation; actual Codex usage depends on model/tokenizer and other inputs.
        root_bytes = self.path("AGENTS.md").stat().st_size
        skill_bytes = sum(len(p.read_text().split("---", 2)[1].encode()) for p in self.root.glob(".agents/skills/*/SKILL.md"))
        print(f"Root AGENTS.md: {root_bytes} bytes (~{root_bytes//4} tokens)")
        print(f"Skill frontmatter: {skill_bytes} bytes (~{skill_bytes//4} tokens); actual discovery formatting differs")
        print(f"Estimated repository-controlled startup text: ~{(root_bytes+skill_bytes)//4} tokens; excludes Codex system/tools/global instructions.")
        sizes = [(sum(self.path(r).stat().st_size for r in f["references"]), k) for k, f in self.features.items()]
        large = [(k,n//4) for n,k in sizes if n>24000]
        print(f"Largest full-reference packet: {max(sizes)[1]} ~{max(sizes)[0]//4} tokens; {len(large)} over 6k. Read selected sections, not every byte.")
        if root_bytes > 6000 or skill_bytes > 2000:
            raise ValueError("startup budget exceeded; reduce instruction/skill metadata")


@contextlib.contextmanager
def lock(root):
    # Advisory lock prevents ordinary concurrent CLI writers; not a security sandbox.
    with (root / "harness/.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("next", "status", "check", "budget"):
        sub.add_parser(name)
    for name in ("context", "start", "verify", "block", "reopen"):
        s = sub.add_parser(name)
        s.add_argument("id")
        if name in ("block", "reopen"):
            s.add_argument("reason")
    args = p.parse_args()
    try:
        with lock(ROOT):
            h = Harness(ROOT)
            # A stale spec may be reopened to invalidate evidence; all other paths check consistency first.
            if args.command != "reopen":
                h.validate()
            if args.command == "check":
                h.budget()
                print(f"PASS: {len(h.features)} feature records, dependencies, refs, state and evidence structure.")
            elif args.command == "next":
                k = h.next()
                if k:
                    f = h.feature(k)
                    print(f"{k} · {f['milestone']} · {f['title']} [{h.records[k]['status']}]\nRun: just context {k}")
                elif all(r["status"] == "passing" for r in h.records.values()):
                    print("All features passing (historical evidence; run release regression).")
                else:
                    print("No eligible feature. Inspect status and resolve blockers.")
            elif args.command in ("status", "budget"):
                getattr(h, args.command)()
            elif args.command in ("block", "reopen"):
                getattr(h, args.command)(args.id, args.reason)
                h.validate()
            else:
                result = getattr(h, args.command)(args.id)
                if result is not None:
                    return result
        return 0
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        print(f"Harness error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
