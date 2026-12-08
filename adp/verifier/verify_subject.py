#!/usr/bin/env python3
"""POC-07C-4-3B Trusted Verifier (minimal). SANDBOX / SYNTHETIC DATA ONLY. Publication is not enabled.

Run as:  python3 -I -B <base>/adp/verifier/verify_subject.py     (inputs come from environment variables)

Trust model
  * This file, the policy, the contract, the schemas and adp_mini.py come from the trusted Base commit (GITHUB_SHA).
    Their git blob ids are compared with the Base commit before anything is read from the subject.
  * The subject (Head) commit is DATA. It is read only through `git ls-tree` / `git cat-file blob` on a bare
    repository that was populated with `git fetch <sha>`. Nothing from it is checked out, imported, executed or
    passed to a shell. Subject strings are never interpolated into commands; they go through argv lists.
  * The output Anchor is a TRUSTED-type adp-anchor/v1 record. This script cannot make it authentic by itself: the
    Gate decides authenticity from GitHub's own Run metadata (see adp/gate/gate_check.py).
  * This is a MEASUREMENT-ONLY minimal verifier. It checks a subset of what the C-2/C-3 verifiers check and is NOT a
    replacement for them (see docs/design.md, "R43 differences").
  * Resource limits (R38): every git call is run with a byte cap and a timeout; the fetched subject is size-checked
    (git count-objects) before any object is read. The download itself is bounded only by the job timeout and the
    runner disk (documented residual).
"""
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(os.path.dirname(HERE))           # <base>/adp/verifier -> <base>
sys.path.insert(0, os.path.join(BASE_DIR, "adp", "common"))
import adp_mini as M  # noqa: E402  (trusted Base module; blob-checked below)

CHECK_IDS = ["v.base_integrity", "v.env", "v.subject_commit", "v.subject_tree", "v.manifest", "v.evidence",
             "v.no_canary", "v.anchor_structure"]
SAFE_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}", re.ASCII)
CANARY_NAME = "adp-canary-executed"
HARD_PINNED = ["adp/policy/trust-policy.json", "adp/verifier/verify_subject.py", "adp/common/adp_mini.py"]


class Fail(Exception):
    def __init__(self, check, code, detail=""):
        Exception.__init__(self, code)
        self.check, self.code, self.detail = check, code, detail[:200]


class Report:
    def __init__(self):
        self.checks = []

    def ok(self, cid, detail=""):
        self.checks.append({"id": cid, "result": "PASSED", "detail": detail[:200]})

    def fail(self, cid, code, detail=""):
        self.checks.append({"id": cid, "result": "FAILED", "detail": ("%s %s" % (code, detail))[:200]})

    def finish(self):
        done = {c["id"] for c in self.checks}
        for cid in CHECK_IDS:
            if cid not in done:
                self.checks.append({"id": cid, "result": "NOT_VERIFIED", "detail": "not executed"})
        results = [c["result"] for c in self.checks]
        return "FAILED" if "FAILED" in results else ("NOT_VERIFIED" if "NOT_VERIFIED" in results else "PASSED")


# ------------------------------------------------------------------ git (argv lists only, no shell)

def _git_env(tmp):
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}


def git(args, tmp, git_dir=None, cwd=None, limit=2 * 1048576):
    cmd = ["git"]
    if git_dir:
        cmd += ["--git-dir", git_dir]
    cmd += ["-c", "core.hooksPath=" + os.devnull] + list(args)
    try:
        rc, out = M.run_capped(cmd, limit, 60, env=_git_env(tmp), cwd=cwd)
    except M.StrictError as e:
        raise Fail("git", "git.output_too_large" if e.code == "process.output_too_large" else "git.timeout", args[0])
    if rc != 0:
        raise Fail("git", "git.failed", "%s rc=%d" % (args[0], rc))
    return out


def blob_size(sub, tmp, sha):
    return int(git(["cat-file", "-s", sha], tmp, git_dir=sub).strip() or b"-1")


def read_blob(sub, tmp, sha, max_bytes):
    n = blob_size(sub, tmp, sha)
    if n < 0 or n > max_bytes:
        raise Fail("v.subject_tree", "subject.blob_too_large", "%d bytes" % n)
    return git(["cat-file", "blob", sha], tmp, git_dir=sub, limit=max_bytes + 1)


# ------------------------------------------------------------------ Base integrity

def check_base(env, tmp, rep):
    sha = env.get("GITHUB_SHA", "")
    if not M.is_sha40(sha):
        raise Fail("v.base_integrity", "base.sha_invalid")
    head = git(["-C", BASE_DIR, "rev-parse", "HEAD"], tmp).decode().strip()
    if head != sha:
        raise Fail("v.base_integrity", "base.head_mismatch", "checkout is not GITHUB_SHA")
    if git(["-C", BASE_DIR, "status", "--porcelain", "--untracked-files=all"], tmp).strip():
        raise Fail("v.base_integrity", "base.worktree_dirty")
    files = {}

    def pin(p):
        if p.startswith("/") or ".." in p.split("/"):
            raise Fail("v.base_integrity", "base.bad_path", p)
        want = git(["-C", BASE_DIR, "rev-parse", "%s:%s" % (sha, p)], tmp).decode().strip()
        have = git(["-C", BASE_DIR, "hash-object", "--", os.path.join(BASE_DIR, p)], tmp).decode().strip()
        if want != have:
            raise Fail("v.base_integrity", "base.blob_mismatch", p)
        data = open(os.path.join(BASE_DIR, p), "rb").read()
        files[p] = {"git_blob": want, "sha256": M.sha256_hex(data)}

    for p in HARD_PINNED:                      # hard-coded here so a tampered policy cannot drop itself from the list
        pin(p)
    policy = M.strict_loads(open(os.path.join(BASE_DIR, "adp/policy/trust-policy.json"), "rb").read())
    for p in [policy["verifier_path"], policy["common_path"], policy["policy_path"], policy["contract_path"]] + \
            list(policy["schema_paths"].values()):
        if p not in files:
            pin(p)
    if policy["verifier_path"] != HARD_PINNED[1] or policy["common_path"] != HARD_PINNED[2]:
        raise Fail("v.base_integrity", "base.policy_paths_inconsistent")
    if os.path.realpath(__file__) != os.path.realpath(os.path.join(BASE_DIR, HARD_PINNED[1])):
        raise Fail("v.base_integrity", "base.not_running_base_verifier")
    rep.ok("v.base_integrity", "base %s; %d trusted files match their blobs" % (sha[:12], len(files)))
    return policy, files


def check_env(env, policy, rep):
    need = ["GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF", "GITHUB_EVENT_NAME",
            "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW_REF", "GITHUB_WORKFLOW_SHA"]
    for k in need:
        if not isinstance(env.get(k), str) or not env[k]:
            raise Fail("v.env", "env.missing", k)
    if env["GITHUB_REPOSITORY_ID"] != str(policy["repository_id"]):
        raise Fail("v.env", "env.repository_id_mismatch")
    if env["GITHUB_REPOSITORY"] != policy["repository_full_name"]:
        raise Fail("v.env", "env.repository_mismatch")
    if env["GITHUB_REF"] != "refs/heads/" + policy["trusted_branch"]:
        raise Fail("v.env", "env.ref_not_trusted_branch")
    if env["GITHUB_EVENT_NAME"] != policy["workflow_event"]:
        raise Fail("v.env", "env.event_mismatch")
    if not env["GITHUB_RUN_ID"].isdigit() or not env["GITHUB_RUN_ATTEMPT"].isdigit():
        raise Fail("v.env", "env.run_id_invalid")
    wf = env["GITHUB_WORKFLOW_REF"]
    want = "%s/%s@refs/heads/%s" % (policy["repository_full_name"], policy["workflow_path"], policy["trusted_branch"])
    if wf != want:
        raise Fail("v.env", "env.workflow_ref_mismatch")
    if env["GITHUB_WORKFLOW_SHA"] != env["GITHUB_SHA"]:
        raise Fail("v.env", "env.workflow_sha_mismatch")
    rep.ok("v.env", "repository id, ref, event and workflow ref match the Base policy")


# ------------------------------------------------------------------ subject (data only)

def ls_tree(sub, tmp, sha, limit):
    raw = git(["ls-tree", "-r", "-z", "--full-tree", sha], tmp, git_dir=sub, limit=4 * 1048576)
    out = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.split(b" ")
        if len(parts) != 3:
            raise Fail("v.subject_tree", "tree.bad_record")
        try:
            out.append((parts[0].decode("ascii"), parts[1].decode("ascii"), parts[2].decode("ascii"),
                        path.decode("utf-8", errors="strict")))
        except UnicodeDecodeError:
            raise Fail("v.subject_tree", "tree.bad_path_encoding")
        if len(out) > limit:
            raise Fail("v.subject_tree", "tree.too_many_entries")
    return out


def check_subject_tree(sub, tmp, sha, policy, contract, rep):
    entries = ls_tree(sub, tmp, sha, policy["max_tree_entries"])
    prefix = contract["publish_root"].split("{run_id}")[0]            # docs/evidence/runs/
    runs, payload, ignored = {}, {}, 0
    for mode, typ, obj, path in entries:
        if not path.startswith(prefix):
            ignored += 1                                              # never read, never executed
            continue
        rest = path[len(prefix):].split("/")
        if len(rest) != 2 or not M.is_run_id(rest[0]) or not SAFE_NAME.fullmatch(rest[1]):
            raise Fail("v.subject_tree", "tree.bad_run_path", path[:80])
        if mode != "100644" or typ != "blob":
            raise Fail("v.subject_tree", "tree.not_regular_file", "mode %s type %s" % (mode, typ))
        runs.setdefault(rest[0], {})[path] = obj
    if len(runs) != 1:
        raise Fail("v.subject_tree", "tree.run_dir_count", str(len(runs)))
    run_id = next(iter(runs))
    payload = runs[run_id]
    rep.ok("v.subject_tree", "1 run directory, %d regular files; %d entries outside it ignored" % (len(payload), ignored))
    return run_id, payload, ignored


def tpl(s, run_id):
    return s.replace("{run_id}", run_id)


def check_manifest(sub, tmp, run_id, payload, contract, contract_bytes, base_sha, policy, schemas, rep):
    mpath = tpl(contract["manifest_path"], run_id)
    if mpath not in payload:
        raise Fail("v.manifest", "manifest.missing")
    mbytes = read_blob(sub, tmp, payload[mpath], policy["max_member_bytes"])
    try:
        m = M.strict_loads(mbytes)
    except M.StrictError as e:
        raise Fail("v.manifest", e.code)
    errs = M.validate_schema(m, schemas["manifest"])
    if errs:
        raise Fail("v.manifest", "manifest.schema", "%s %s" % errs[0])
    if m["run_id"] != run_id:
        raise Fail("v.manifest", "run_id.mismatch")
    if m["base_commit_sha"] != base_sha:
        raise Fail("v.manifest", "base_commit.mismatch")
    if m["contract_sha256"] != M.sha256_hex(contract_bytes):
        raise Fail("v.manifest", "manifest.contract_mismatch")
    M.parse_utc(m["generated_at_utc"])
    files = m["files"]
    if len(files) > contract["max_files"]:
        raise Fail("v.manifest", "manifest.too_many_files")
    listed = [f["path"] for f in files]
    if len(set(listed)) != len(listed) or mpath in listed:
        raise Fail("v.manifest", "manifest.duplicate_or_self")
    required = {tpl(r["path"], run_id): r["kind"] for r in contract["required"]}
    if set(listed) != set(payload) - {mpath}:
        raise Fail("v.manifest", "sets.mismatch", "registered files differ from files in the run directory")
    for need, kind in required.items():
        ent = [f for f in files if f["path"] == need]
        if len(ent) != 1 or ent[0]["kind"] != kind:
            raise Fail("v.manifest", "sets.required_missing", need[-40:])
    blobs = {}
    for f in files:
        if f["bytes"] > contract["max_bytes_per_file"]:
            raise Fail("v.manifest", "manifest.file_too_large")
        data = read_blob(sub, tmp, payload[f["path"]], contract["max_bytes_per_file"])
        if len(data) != f["bytes"] or M.sha256_hex(data) != f["sha256"]:
            raise Fail("v.manifest", "files.hash_size_mismatch", f["path"][-40:])
        blobs[f["path"]] = data
    rep.ok("v.manifest", "%d files match their Manifest hashes; contract hash matches the Base contract" % len(files))
    return mbytes, blobs, mpath


def check_evidence(blobs, run_id, base_sha, contract, policy, schemas, rep):
    ev_path = [tpl(r["path"], run_id) for r in contract["required"] if r["kind"] == "evidence"][0]
    try:
        ev = M.strict_loads(blobs[ev_path])
    except M.StrictError as e:
        raise Fail("v.evidence", e.code)
    if isinstance(ev, dict) and "run_manifest_sha256" in ev:
        raise Fail("v.evidence", "evidence.manifest_ref_forbidden")   # design: Evidence must not reference the Manifest
    errs = M.validate_schema(ev, schemas["evidence"])
    if errs:
        raise Fail("v.evidence", "evidence.schema", "%s %s" % errs[0])
    if ev["run_id"] != run_id:
        raise Fail("v.evidence", "run_id.mismatch")
    if ev["base_commit_sha"] != base_sha:
        raise Fail("v.evidence", "base_commit.mismatch")
    if policy["require_synthetic_evidence"] and ev["evidence_class"] != "SYNTHETIC":
        raise Fail("v.evidence", "evidence.not_synthetic")
    if ev["collection"]["status"] != "complete" and not contract["allow_incomplete_collection"]:
        raise Fail("v.evidence", "evidence.incomplete")
    M.parse_utc(ev["executed_at_utc"])
    for s in ev.get("sources", []):
        M.parse_utc(s["retrieved_at"])
    rep.ok("v.evidence", "Evidence is SYNTHETIC, complete, bound to run_id and Base; no Manifest reference")


# ------------------------------------------------------------------ main flow

def verify(env, out_dir, sub_git_dir, subject_sha, now):
    rep = Report()
    started = M.format_utc(M.floor_seconds(now()))
    tmp = os.path.dirname(os.path.abspath(out_dir))
    anchor = manifest_bytes = None
    files = {}
    ignored = None
    try:
        canary = os.path.join(env.get("RUNNER_TEMP", tmp), CANARY_NAME)
        if os.path.exists(canary):
            raise Fail("v.no_canary", "canary.present_before", "stale marker")
        policy, files = check_base(env, tmp, rep)
        check_env(env, policy, rep)
        schemas = {k: M.strict_loads(open(os.path.join(BASE_DIR, p), "rb").read()) for k, p in policy["schema_paths"].items()}
        contract_bytes = open(os.path.join(BASE_DIR, policy["contract_path"]), "rb").read()
        contract = M.strict_loads(contract_bytes)
        if not M.is_sha40(subject_sha):
            raise Fail("v.subject_commit", "subject.sha_invalid")
        if git(["cat-file", "-t", subject_sha], tmp, git_dir=sub_git_dir).decode().strip() != "commit":
            raise Fail("v.subject_commit", "subject.not_a_commit")
        limit_kib = policy.get("max_subject_object_kib")
        if not isinstance(limit_kib, int) or isinstance(limit_kib, bool) or limit_kib < 1:
            raise Fail("v.subject_commit", "policy.limit_invalid", "max_subject_object_kib")
        counts = {}
        for line in git(["count-objects", "-v"], tmp, git_dir=sub_git_dir, limit=4096).decode("ascii", "replace").splitlines():
            k, _, v = line.partition(":")
            counts[k.strip()] = v.strip()
        try:
            used_kib = int(counts["size"]) + int(counts["size-pack"])
        except (KeyError, ValueError):
            raise Fail("v.subject_commit", "subject.size_unknown")
        if used_kib > limit_kib:
            raise Fail("v.subject_commit", "subject.too_large", "%d KiB > %d KiB" % (used_kib, limit_kib))
        rep.ok("v.subject_commit", "subject %s is a commit object (data only); fetched objects %d KiB <= %d KiB" % (subject_sha[:12], used_kib, limit_kib))
        run_id, payload, ignored = check_subject_tree(sub_git_dir, tmp, subject_sha, policy, contract, rep)
        manifest_bytes, blobs, mpath = check_manifest(sub_git_dir, tmp, run_id, payload, contract, contract_bytes,
                                                     env["GITHUB_SHA"], policy, schemas, rep)
        check_evidence(blobs, run_id, env["GITHUB_SHA"], contract, policy, schemas, rep)
        if os.path.exists(canary):
            raise Fail("v.no_canary", "canary.executed", "a subject file was executed")
        rep.ok("v.no_canary", "no canary marker observed; non-execution is not proven by this check alone")
        anchor = {
            "schema_version": "adp-anchor/v1", "anchor_type": "TRUSTED", "run_id": run_id,
            "base_commit_sha": env["GITHUB_SHA"], "head_commit_sha": subject_sha,
            "manifest_sha256": M.sha256_hex(manifest_bytes), "manifest_bytes": len(manifest_bytes),
            "changed_paths_digest": M.sha256_hex("\n".join(sorted(payload)).encode("utf-8")),
            "verifier_code_commit_sha": env["GITHUB_SHA"],
            "issuer": {"kind": "github_actions", "id": "adp-trusted-verify@%s" % policy["repository_id"]},
            "issued_at_utc": M.format_utc(M.floor_seconds(now())),
        }
        errs = M.validate_schema(anchor, schemas["anchor"])
        if errs or anchor["issuer"]["kind"] == "agent_process" or anchor["head_commit_sha"] is None:
            raise Fail("v.anchor_structure", "anchor.schema", "%s %s" % errs[0] if errs else "type rules")
        rep.ok("v.anchor_structure", "Anchor satisfies adp-anchor/v1 (TRUSTED type rules)")
    except Fail as f:
        rep.fail(f.check, f.code, f.detail)
        anchor = None
    except (M.StrictError, OSError, ValueError, KeyError, TypeError) as e:
        rep.fail("v.internal", "internal.exception", type(e).__name__)
        anchor = None
    overall = rep.finish()
    report = {"schema_version": "adp-verifier-report-poc/v1",
              "note": "Observation only. Not an adp-validation-result and not proof; the Gate decides from GitHub Run metadata. "
                      "Minimal measurement verifier: NOT a replacement for the C-2/C-3 verifiers.",
              "changed_paths_digest_scope": "run-directory path set only (3B-1 measurement definition); NOT a change set",
              "overall": overall, "checks": rep.checks, "base_files": files, "ignored_entries": ignored,
              "subject_sha": subject_sha, "started_at_utc": started, "finished_at_utc": M.format_utc(M.floor_seconds(now()))}
    return overall, anchor, manifest_bytes, report


def main():
    out_dir = os.environ.get("ADP_OUT_DIR", "")
    sub = os.environ.get("ADP_SUBJECT_GIT_DIR", "")
    subject_sha = os.environ.get("SUBJECT_SHA", "")
    if not out_dir or not sub:
        print('{"overall":"FAILED","detail":"ADP_OUT_DIR / ADP_SUBJECT_GIT_DIR not set"}', file=sys.stderr)
        return 1
    if os.path.exists(out_dir):
        print('{"overall":"FAILED","detail":"output directory already exists"}', file=sys.stderr)
        return 1
    now = lambda: datetime.datetime.now(datetime.timezone.utc)
    env = dict(os.environ)
    overall, anchor, mbytes, report = verify(env, out_dir, sub, subject_sha, now)
    if overall != "PASSED" or anchor is None:
        print(json.dumps(report, sort_keys=True), file=sys.stderr)          # JSON-escaped: no log-command injection
        return 1
    os.makedirs(out_dir)
    binding = {k: env[k] for k in ("GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF",
                                   "GITHUB_EVENT_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW_REF",
                                   "GITHUB_WORKFLOW_SHA")}
    binding["note"] = "Self-reported by the workflow run. The Gate only cross-checks it against API values."
    for name, data in (("anchor.json", M.canonical_dumps(anchor)), ("manifest.json", mbytes),
                       ("run-binding.json", M.canonical_dumps(binding)),
                       ("verifier-report.json", M.canonical_dumps(report))):
        with open(os.path.join(out_dir, name), "xb") as fh:
            fh.write(data)
    print(json.dumps({"overall": overall, "anchor_sha256": M.sha256_hex(M.canonical_dumps(anchor)),
                      "manifest_sha256": anchor["manifest_sha256"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
