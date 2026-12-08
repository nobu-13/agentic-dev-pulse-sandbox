#!/usr/bin/env python3
"""POC-07C-4-3B Gate-side check (READ ONLY). MEASUREMENT ONLY. It never enables publication.

Usage:
  python3 gate_check.py --repo OWNER/NAME --expected-repository-id N --run-id N --subject-sha SHA40 [--json-out FILE]

What it trusts
  * Values GitHub returns through GET requests (Run metadata, artifact metadata, blobs), the arguments the human gives
    it (repo, expected repository id, run id, subject sha), and the TRUST_ROOT / CAPS constants in THIS file.
What it does not trust
  * The Anchor body (issuer, kind, id), run-binding.json, verifier-report.json, the artifact name, the Actor.
  * The Base policy file as a source of rules (R37): it is only CHECKED against TRUST_ROOT. It may tighten the limits
    below the CAPS, never loosen them. A policy that differs from TRUST_ROOT fails the run.
This file and its constants are trusted only as a human-reviewed copy; where that copy lives is a C-5 item.

Exit code: 0 PASSED, 1 FAILED, 2 NOT_VERIFIED. `publication` is always PUBLICATION_NOT_IMPLEMENTED.
The result is a MEASUREMENT record (measurement_only=true). `measurement_authenticity_candidate` is NOT a proof of
authenticity or independence; see `assumptions`, `guarantees` and `not_guaranteed` in the output.

Hashes are kept apart (R32): archive_sha256 (zip bytes vs API digest), anchor_json_sha256 (identifies the Anchor
instance), manifest_sha256 (Anchor field vs the artifact copy vs the Manifest the Gate fetched itself).

Time rules (R42), all in UTC, whole seconds:
  now := the Gate clock, floored to the second.  issued := Anchor issued_at_utc (whole seconds, no fractions).
  age := now - issued.  age < 0  -> FAILED anchor.issued_in_future (no tolerance).
  age >= TTL -> FAILED anchor.expired.   0 <= age < TTL -> acceptable (lower bound inclusive, upper bound exclusive).
  The TTL is the Base policy value, which must be an integer in 1..CAPS["anchor_max_age_seconds"].
  An unparsable timestamp (":60", impossible dates) -> FAILED anchor.datetime_invalid.
"""
import argparse
import base64
import datetime
import io
import json
import os
import stat
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import adp_mini as M  # noqa: E402

PUBLICATION = "PUBLICATION_NOT_IMPLEMENTED"

# --- R37: constants held by the Gate. The Base policy is compared with these; it never supplies them.
TRUST_ROOT = {
    "schema_version": "adp-trust-policy-poc/v1",
    "trusted_branch": "main",
    "workflow_event": "workflow_dispatch",
    "workflow_path": ".github/workflows/adp-trusted-verify.yml",
    "verifier_path": "adp/verifier/verify_subject.py",
    "common_path": "adp/common/adp_mini.py",
    "policy_path": "adp/policy/trust-policy.json",
    "contract_path": "adp/policy/integrity-contract.poc.json",
    "schema_paths": {"anchor": "adp/schemas/adp-anchor-v1.schema.json",
                     "evidence": "adp/schemas/adp-evidence-v1.schema.json",
                     "manifest": "adp/schemas/adp-manifest-v1.schema.json"},
    "allowed_run_attempt": 1,
    "require_synthetic_evidence": True,
    "artifact_name_template": "adp-anchor-{run_id}-{run_attempt}",
    "artifact_members": ["anchor.json", "manifest.json", "run-binding.json", "verifier-report.json"],
}
# Upper bounds. The policy may use a smaller value, never a larger one (R37, R38).
CAPS = {"anchor_max_age_seconds": 86400, "max_member_bytes": 1048576, "max_archive_bytes": 1048576,
        "max_tree_entries": 500, "max_subject_object_kib": 65536}
# R38: Gate-side resource limits (not policy-controlled).
LIMITS = {"json_body_bytes": 2 * 1048576, "tree_body_bytes": 4 * 1048576, "zip_max_ratio": 100,
          "zip_ratio_min_bytes": 4096, "zip_total_factor": 4, "http_timeout_s": 120}

GATE_IDS = ["gate.repository", "gate.policy_trust_root", "gate.run_provenance", "gate.run_attempt",
            "gate.base_is_main_tip", "gate.base_files", "gate.artifact_selection", "gate.archive_digest",
            "gate.archive_members", "gate.anchor_structure", "gate.anchor_binding", "gate.anchor_time",
            "gate.manifest_three_way", "gate.changed_paths", "gate.sidecar_crosscheck", "gate.verifier_report"]

# R44: what a PASSED measurement does and does not say.
ASSUMPTIONS = [
    "GitHub API answers (Run, artifact, contents, tree, blob) are accurate and complete.",
    "The Base commit on main was placed by a trustworthy process (the sandbox has no Human Gate / Ruleset).",
    "This Gate file and its TRUST_ROOT / CAPS constants are the reviewed copy.",
    "The Gate clock is correct; no clock tolerance is applied.",
]
GUARANTEES = [
    "The Run metadata (event, branch, workflow path, commit, repository id, attempt) matched the reviewed constants.",
    "The downloaded archive bytes equal the digest GitHub recorded (transport integrity only).",
    "The Anchor's Manifest hash equals the Manifest the Gate fetched itself from the subject commit.",
]
NOT_GUARANTEED = [
    "Independence of the verifier from the Agent is NOT proven (measurement only).",
    "No change-set evaluation: changed_paths_digest covers the run directory path set only (3B-1 measurement definition).",
    "No protection against a Base workflow/policy change approved through a weak Human Gate.",
    "No publication decision, no race or concurrency control (C-5).",
    "Not a replacement for the C-2/C-3 verifier (the minimal Verifier checks only a subset).",
]
SCOPE_NOTES = {
    "changed_paths_digest": "run-directory path set only; NOT a change set; not used for protected-path assurance.",
    "authenticity_field": "measurement_authenticity_candidate is a measurement label, not an authenticity proof.",
}
SIDECAR_KEYS = ["GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF", "GITHUB_EVENT_NAME",
                "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW_REF", "GITHUB_WORKFLOW_SHA"]


class Unavailable(Exception):
    """A required fact could not be obtained (HTTP error, timeout, malformed answer). Never proves anything."""


class TooLarge(Unavailable):
    """An answer exceeded a Gate resource limit (R38). Treated as FAILED anchor.limit_exceeded."""


class Done(Exception):
    pass


# ------------------------------------------------------------------ fetchers (GET only)

class GhFetcher:
    """Calls the `gh` CLI with fixed argv lists; paths are built only from validated pieces. GET only.
    Output is read with a byte cap and a timeout (R38)."""

    def _run(self, args, max_bytes):
        try:
            return M.run_capped(["gh", "api"] + args, max_bytes, LIMITS["http_timeout_s"])
        except M.StrictError as e:
            if e.code == "process.output_too_large":
                raise TooLarge("answer larger than %d bytes" % max_bytes)
            raise Unavailable(e.code)
        except OSError as e:
            raise Unavailable(type(e).__name__)

    def get_json(self, path, max_bytes=LIMITS["json_body_bytes"]):
        _, raw = self._run(["-i", path], max_bytes)
        sep = raw.find(b"\r\n\r\n")
        sep_len = 4
        if sep < 0:
            sep, sep_len = raw.find(b"\n\n"), 2
        if sep < 0:
            raise Unavailable("no HTTP header block")
        head = raw[:sep].decode("latin-1").splitlines()
        try:
            status = int(head[0].split()[1])
        except (IndexError, ValueError):
            raise Unavailable("bad status line")
        headers = {}
        for line in head[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        body = raw[sep + sep_len:]
        try:
            obj = json.loads(body.decode("utf-8")) if body.strip() else None
        except ValueError:
            raise Unavailable("body is not JSON")
        return status, obj, headers

    def get_bytes(self, path, max_bytes):
        rc, out = self._run([path], max_bytes)
        if rc != 0 or not out:
            raise Unavailable("download failed")
        return out


# ------------------------------------------------------------------ result recording

class Rec:
    def __init__(self):
        self.checks, self.obs, self.hashes = [], {}, {}

    def ok(self, cid, detail=""):
        self.checks.append({"id": cid, "result": "PASSED", "detail": detail[:200]})

    def fail(self, cid, code, detail=""):
        self.checks.append({"id": cid, "result": "FAILED", "code": code, "detail": detail[:200]})
        raise Done()

    def nv(self, cid, code, detail=""):
        self.checks.append({"id": cid, "result": "NOT_VERIFIED", "code": code, "detail": detail[:200]})
        raise Done()


def _get(f, rec, cid, path, max_bytes=LIMITS["json_body_bytes"]):
    try:
        st, obj, hdr = f.get_json(path, max_bytes=max_bytes)
    except TooLarge as e:
        rec.fail(cid, "anchor.limit_exceeded", "%s: %s" % (path.split("?")[0][-60:], e))
    except Unavailable as e:
        rec.nv(cid, "anchor.source_unavailable", "%s: %s" % (path.split("?")[0][-60:], e))
    if st != 200 or obj is None:
        rec.nv(cid, "anchor.source_unavailable", "HTTP %s for %s" % (st, path.split("?")[0][-60:]))
    return obj, hdr


def _contents(f, rec, cid, repo, path, ref):
    obj, _ = _get(f, rec, cid, "repos/%s/contents/%s?ref=%s" % (repo, path, ref))
    if not isinstance(obj, dict) or obj.get("type") != "file" or obj.get("encoding") != "base64":
        rec.nv(cid, "anchor.source_incomplete", path)
    try:
        data = base64.b64decode(obj["content"], validate=False)
    except (KeyError, ValueError):
        rec.nv(cid, "anchor.source_incomplete", path)
    return obj.get("sha"), data


# ------------------------------------------------------------------ the checks

def evaluate(f, repo, expected_repo_id, run_id, subject_sha, now):
    rec = Rec()
    try:
        _evaluate(f, rec, repo, expected_repo_id, run_id, subject_sha, M.floor_seconds(now))
    except Done:
        pass
    except Exception as e:  # fail closed: never crash into an undefined result
        rec.checks.append({"id": "gate.internal", "result": "FAILED", "code": "internal.exception",
                           "detail": type(e).__name__})
    done = {c["id"] for c in rec.checks}
    for cid in GATE_IDS:
        if cid not in done:
            rec.checks.append({"id": cid, "result": "NOT_VERIFIED", "code": "prerequisite", "detail": "not evaluated"})
    results = [c["result"] for c in rec.checks]
    overall = "FAILED" if "FAILED" in results else ("NOT_VERIFIED" if "NOT_VERIFIED" in results else "PASSED")
    return {"gate": "adp-gate-check-poc/v1", "measurement_only": True,
            "inputs": {"repo": repo, "expected_repository_id": expected_repo_id, "run_id": run_id,
                       "subject_sha": subject_sha},
            "checks": rec.checks, "overall": overall,
            "measurement_authenticity_candidate": "TRUSTED_ANCHORED" if overall == "PASSED" else "NOT_PROVEN",
            "publication": PUBLICATION, "hashes": rec.hashes, "observations": rec.obs,
            "assumptions": ASSUMPTIONS, "guarantees": GUARANTEES if overall == "PASSED" else [],
            "not_guaranteed": NOT_GUARANTEED, "scope_notes": SCOPE_NOTES,
            "note": "Measurement result only. The Human Gate is a separate mandatory condition. Publication stays disabled."}


def _check_policy_against_trust_root(rec, policy, repo, expected):
    cid = "gate.policy_trust_root"
    if not isinstance(policy, dict):
        rec.fail(cid, "policy.invalid", "not an object")
    diffs = [k for k, v in TRUST_ROOT.items() if policy.get(k) != v]
    if policy.get("repository_id") != expected:
        diffs.append("repository_id")
    if policy.get("repository_full_name") != repo:
        diffs.append("repository_full_name")
    if diffs:
        rec.fail(cid, "policy.diverges_from_trust_root", ",".join(sorted(diffs)))
    over = []
    for k, cap in CAPS.items():
        v = policy.get(k)
        if not isinstance(v, int) or isinstance(v, bool) or v < 1 or v > cap:
            over.append(k)
    if over:
        rec.fail(cid, "policy.exceeds_cap", ",".join(sorted(over)))
    rec.ok(cid, "Base policy equals the Gate's TRUST_ROOT; limits are within the Gate caps (it may only tighten)")


def _evaluate(f, rec, repo, expected, run_id, subject_sha, now):
    if not (isinstance(repo, str) and M.REPO_RE.fullmatch(repo) and isinstance(expected, int) and expected > 0
            and isinstance(run_id, int) and run_id > 0 and M.is_sha40(subject_sha)):
        rec.fail("gate.repository", "gate.bad_arguments", "repo, ids or sha malformed")
    # --- repository identity (numeric id, not the name)
    r, _ = _get(f, rec, "gate.repository", "repos/%s" % repo)
    if r.get("id") != expected:
        rec.fail("gate.repository", "anchor.repository_mismatch", "API id %r" % (r.get("id"),))
    rec.ok("gate.repository", "repository id %d" % expected)
    # --- Run metadata (GitHub's record of who ran what)
    run, hdr = _get(f, rec, "gate.run_provenance", "repos/%s/actions/runs/%d" % (repo, run_id))
    rec.obs["run_metadata"] = {k: run.get(k) for k in ("id", "run_attempt", "event", "head_branch", "head_sha", "path",
                                                       "status", "conclusion", "created_at", "run_started_at",
                                                       "updated_at", "workflow_id")}
    rec.obs["run_metadata"]["triggering_actor"] = (run.get("triggering_actor") or {}).get("login")  # recorded, not trusted
    rec.obs["api_date_header"] = hdr.get("date")
    rec.obs["gate_now_utc"] = M.format_utc(now)
    if run.get("id") != run_id:
        rec.fail("gate.run_provenance", "run.id_mismatch")
    if (run.get("repository") or {}).get("id") != expected or (run.get("head_repository") or {}).get("id") != expected:
        rec.fail("gate.run_provenance", "anchor.repository_mismatch", "run belongs to another repository")
    base = run.get("head_sha")
    if not M.is_sha40(base):
        rec.nv("gate.run_provenance", "anchor.source_incomplete", "run.head_sha missing")
    # Base policy: read at the Run's commit, then CHECKED against the Gate's constants (never adopted)
    _, pbytes = _contents(f, rec, "gate.run_provenance", repo, TRUST_ROOT["policy_path"], base)
    try:
        policy = M.strict_loads(pbytes)
    except M.StrictError as e:
        rec.fail("gate.policy_trust_root", "policy.invalid", e.code)
    _check_policy_against_trust_root(rec, policy, repo, expected)
    path = (run.get("path") or "").split("@")[0]
    if run.get("event") != TRUST_ROOT["workflow_event"]:
        rec.fail("gate.run_provenance", "anchor.untrusted_issuer", "event %r" % (run.get("event"),))
    if run.get("head_branch") != TRUST_ROOT["trusted_branch"]:
        rec.fail("gate.run_provenance", "anchor.untrusted_issuer", "head_branch %r" % (run.get("head_branch"),))
    if path != TRUST_ROOT["workflow_path"]:
        rec.fail("gate.run_provenance", "anchor.untrusted_issuer", "workflow path %r" % path[:80])
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        rec.fail("gate.run_provenance", "run.not_successful", "%s/%s" % (run.get("status"), run.get("conclusion")))
    rec.ok("gate.run_provenance", "workflow_dispatch of %s on main at %s" % (TRUST_ROOT["workflow_path"], base[:12]))
    # --- R31: re-runs are rejected; a fresh dispatch is required
    if run.get("run_attempt") != TRUST_ROOT["allowed_run_attempt"]:
        rec.fail("gate.run_attempt", "anchor.rerun_rejected", "run_attempt %r; request a new dispatch" % (run.get("run_attempt"),))
    rec.ok("gate.run_attempt", "run_attempt == %d" % TRUST_ROOT["allowed_run_attempt"])
    # --- stale Base (strict): the Run's commit must be the current tip of main
    ref, _ = _get(f, rec, "gate.base_is_main_tip", "repos/%s/git/ref/heads/%s" % (repo, TRUST_ROOT["trusted_branch"]))
    tip = (ref.get("object") or {}).get("sha")
    if tip != base:
        rec.fail("gate.base_is_main_tip", "base_commit.mismatch", "main moved since the Run")
    rec.ok("gate.base_is_main_tip", "main tip == Run commit")
    # --- Base files as GitHub sees them at the Run commit
    base_blobs = {}
    for p in [TRUST_ROOT["verifier_path"], TRUST_ROOT["common_path"], TRUST_ROOT["policy_path"],
              TRUST_ROOT["contract_path"], TRUST_ROOT["workflow_path"]] + list(TRUST_ROOT["schema_paths"].values()):
        blob, data = _contents(f, rec, "gate.base_files", repo, p, base)
        base_blobs[p] = (blob, data)
    rec.ok("gate.base_files", "%d Base files fetched at the Run commit" % len(base_blobs))
    # --- artifact selection (exactly one, expected name, belongs to this Run)
    lst, _ = _get(f, rec, "gate.artifact_selection", "repos/%s/actions/runs/%d/artifacts?per_page=100" % (repo, run_id))
    arts = lst.get("artifacts")
    if not isinstance(arts, list) or lst.get("total_count") != len(arts):
        rec.nv("gate.artifact_selection", "anchor.source_incomplete", "count mismatch or malformed list")
    if len(arts) == 0:
        rec.nv("gate.artifact_selection", "anchor.missing", "no artifact (deleted, expired or never created)")
    if len(arts) != 1:
        rec.fail("gate.artifact_selection", "anchor.ambiguous", "%d artifacts" % len(arts))
    art = arts[0]
    want_name = TRUST_ROOT["artifact_name_template"].replace("{run_id}", str(run_id)).replace("{run_attempt}", str(run.get("run_attempt")))
    if art.get("name") != want_name:
        rec.fail("gate.artifact_selection", "anchor.ambiguous", "unexpected artifact name")
    if art.get("expired") is not False:
        rec.nv("gate.artifact_selection", "anchor.missing", "artifact expired or state unknown")
    wr = art.get("workflow_run") or {}
    if wr.get("id") != run_id or wr.get("head_sha") != base or wr.get("repository_id") != expected:
        rec.fail("gate.artifact_selection", "anchor.untrusted_issuer", "artifact is not bound to this Run/commit/repository")
    rec.ok("gate.artifact_selection", "one artifact bound to Run %d" % run_id)
    # --- R38: size limit BEFORE any download
    size = art.get("size_in_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        rec.nv("gate.archive_digest", "anchor.source_incomplete", "size_in_bytes missing")
    if size > policy["max_archive_bytes"]:
        rec.fail("gate.archive_digest", "anchor.limit_exceeded", "archive %d bytes > %d (not downloaded)" % (size, policy["max_archive_bytes"]))
    # --- archive bytes vs API digest (transport integrity only, not authenticity)
    try:
        zbytes = f.get_bytes("repos/%s/actions/artifacts/%d/zip" % (repo, int(art["id"])), policy["max_archive_bytes"])
    except TooLarge:
        rec.fail("gate.archive_digest", "anchor.limit_exceeded", "download exceeded the archive limit")
    except (Unavailable, KeyError, ValueError, TypeError):
        rec.nv("gate.archive_digest", "anchor.source_unavailable", "download failed")
    rec.hashes["archive_sha256"] = M.sha256_hex(zbytes)
    dg = art.get("digest")
    if not isinstance(dg, str) or not dg.startswith("sha256:") or not M.is_sha256(dg[7:]):
        rec.nv("gate.archive_digest", "anchor.digest_unavailable", "API digest absent or not sha256")
    if dg[7:] != rec.hashes["archive_sha256"] or size != len(zbytes):
        rec.fail("gate.archive_digest", "anchor.archive_digest_mismatch", "downloaded bytes differ from the API record")
    rec.ok("gate.archive_digest", "archive sha256 equals the API digest (integrity of transport only)")
    # --- archive members (no traversal, symlinks, extras, duplicates, bombs)
    members = _read_zip(rec, zbytes, policy)
    # --- Anchor JSON
    try:
        anchor = M.strict_loads(members["anchor.json"])
    except M.StrictError as e:
        rec.fail("gate.anchor_structure", "anchor.schema", e.code)
    rec.hashes["anchor_json_sha256"] = M.sha256_hex(members["anchor.json"])
    try:
        schema = M.strict_loads(base_blobs[TRUST_ROOT["schema_paths"]["anchor"]][1])
        errs = M.validate_schema(anchor, schema)
    except M.StrictError as e:
        rec.fail("gate.anchor_structure", "schema.lint", e.code)
    if errs:
        rec.fail("gate.anchor_structure", "anchor.schema", "%s %s" % errs[0])
    if anchor["anchor_type"] != "TRUSTED" or anchor["head_commit_sha"] is None or anchor["issuer"]["kind"] != "github_actions":
        rec.fail("gate.anchor_structure", "anchor.issuer_not_independent", "type/issuer rules")
    rec.ok("gate.anchor_structure", "adp-anchor/v1, TRUSTED, issuer.kind github_actions (the issuer string proves nothing)")
    # --- binding to facts GitHub reported (not to what the Anchor says about itself)
    bad = []
    if anchor["base_commit_sha"] != base:
        bad.append("base_commit.mismatch")
    if anchor["verifier_code_commit_sha"] != base:
        bad.append("anchor.verifier_not_pinned")
    if anchor["head_commit_sha"] != subject_sha:
        bad.append("anchor.head_mismatch")
    if anchor["issuer"]["id"] != "adp-trusted-verify@%d" % expected:
        bad.append("anchor.issuer_id_unexpected")
    if bad:
        rec.fail("gate.anchor_binding", bad[0], ",".join(bad))
    rec.ok("gate.anchor_binding", "base, verifier commit and head match GitHub's records and the requested subject")
    # --- R28/R42: validity window (see the module docstring for the exact rule)
    try:
        issued = M.parse_utc(anchor["issued_at_utc"])
    except M.StrictError as e:
        rec.fail("gate.anchor_time", "anchor.datetime_invalid", e.code)
    ttl = policy["anchor_max_age_seconds"]
    age = int((now - issued).total_seconds())
    rec.obs["anchor_age_seconds"] = age
    rec.obs["time_rule"] = "0 <= floor(now) - issued < %d s; future: no tolerance; Gate clock only" % ttl
    started = run.get("run_started_at")
    if isinstance(started, str):
        try:
            rec.obs["issued_minus_run_started_seconds"] = int((issued - M.parse_utc(started.split(".")[0].rstrip("Z") + "Z")).total_seconds())
        except M.StrictError:
            pass
    if age < 0:
        rec.fail("gate.anchor_time", "anchor.issued_in_future", "%d s ahead of the Gate clock" % -age)
    if age >= ttl:
        rec.fail("gate.anchor_time", "anchor.expired", "age %d s >= %d" % (age, ttl))
    rec.ok("gate.anchor_time", "issued_at <= now < issued_at + %d s (age %d s)" % (ttl, age))
    # --- Manifest: Anchor field, artifact copy and the blob the Gate fetched itself must all agree
    contract = M.strict_loads(base_blobs[TRUST_ROOT["contract_path"]][1])
    root = contract["publish_root"].replace("{run_id}", anchor["run_id"])
    tree, _ = _get(f, rec, "gate.manifest_three_way", "repos/%s/git/trees/%s?recursive=1" % (repo, subject_sha),
                   max_bytes=LIMITS["tree_body_bytes"])
    if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        rec.nv("gate.manifest_three_way", "anchor.source_incomplete", "tree truncated or malformed")
    if len(tree["tree"]) > policy["max_tree_entries"]:
        rec.fail("gate.manifest_three_way", "anchor.limit_exceeded", "%d tree entries > %d" % (len(tree["tree"]), policy["max_tree_entries"]))
    mpath = root + "MANIFEST.json"
    mblobs = [e for e in tree["tree"] if e.get("path") == mpath and e.get("type") == "blob"]
    if len(mblobs) != 1:
        rec.fail("gate.manifest_three_way", "anchor.manifest_mismatch", "Manifest not found in the subject commit")
    bl, _ = _get(f, rec, "gate.manifest_three_way", "repos/%s/git/blobs/%s" % (repo, mblobs[0]["sha"]))
    try:
        gate_manifest = base64.b64decode(bl["content"])
    except (KeyError, ValueError):
        rec.nv("gate.manifest_three_way", "anchor.source_incomplete", "blob not decodable")
    rec.hashes["manifest_sha256_anchor_field"] = anchor["manifest_sha256"]
    rec.hashes["manifest_sha256_artifact_copy"] = M.sha256_hex(members["manifest.json"])
    rec.hashes["manifest_sha256_gate_fetched"] = M.sha256_hex(gate_manifest)
    if not (anchor["manifest_sha256"] == rec.hashes["manifest_sha256_artifact_copy"] == rec.hashes["manifest_sha256_gate_fetched"]
            and anchor["manifest_bytes"] == len(gate_manifest) == len(members["manifest.json"])):
        rec.fail("gate.manifest_three_way", "anchor.manifest_mismatch", "Anchor / artifact copy / subject Manifest differ")
    rec.ok("gate.manifest_three_way", "Anchor field, artifact copy and the Gate-fetched Manifest are identical")
    # --- changed_paths_digest recomputed from the subject tree (R39: run directory only, NOT a change set)
    paths = sorted(e["path"] for e in tree["tree"] if e.get("path", "").startswith(root))
    rec.obs["entries_outside_run_dir"] = sum(1 for e in tree["tree"] if not e.get("path", "").startswith(root))
    rec.obs["changed_paths_digest_scope"] = SCOPE_NOTES["changed_paths_digest"]
    if M.sha256_hex("\n".join(paths).encode("utf-8")) != anchor["changed_paths_digest"]:
        rec.fail("gate.changed_paths", "anchor.changed_paths_mismatch", "digest of the run directory paths differs")
    rec.ok("gate.changed_paths", "run-directory path-set digest matches (measurement definition; NOT a change-set evaluation)")
    # --- sidecar cross-check (self-reported; only compared with API values)
    try:
        side = M.strict_loads(members["run-binding.json"])
        rpt = M.strict_loads(members["verifier-report.json"])
    except M.StrictError as e:
        rec.fail("gate.sidecar_crosscheck", "anchor.schema", e.code)
    expect = {"GITHUB_REPOSITORY_ID": str(expected), "GITHUB_REPOSITORY": repo, "GITHUB_SHA": base,
              "GITHUB_REF": "refs/heads/" + TRUST_ROOT["trusted_branch"], "GITHUB_EVENT_NAME": TRUST_ROOT["workflow_event"],
              "GITHUB_RUN_ID": str(run_id), "GITHUB_RUN_ATTEMPT": str(run.get("run_attempt")),
              "GITHUB_WORKFLOW_SHA": base}
    diffs = [k for k, v in expect.items() if side.get(k) != v]
    if diffs:
        rec.fail("gate.sidecar_crosscheck", "anchor.sidecar_mismatch", ",".join(diffs))
    rec.ok("gate.sidecar_crosscheck", "run-binding.json agrees with the API (including the run attempt)")
    # --- verifier report: recorded Base blobs must equal what GitHub shows at the Run commit
    if rpt.get("overall") != "PASSED":
        rec.fail("gate.verifier_report", "verifier.not_passed", str(rpt.get("overall")))
    recorded = rpt.get("base_files") or {}
    for p, (blob, data) in base_blobs.items():
        if p == TRUST_ROOT["workflow_path"]:
            continue                                  # the verifier does not read the workflow file
        ent = recorded.get(p)
        if not isinstance(ent, dict) or ent.get("git_blob") != blob or ent.get("sha256") != M.sha256_hex(data):
            rec.fail("gate.verifier_report", "anchor.verifier_modified", p)
    rec.hashes["workflow_file_blob"] = base_blobs[TRUST_ROOT["workflow_path"]][0]
    rec.ok("gate.verifier_report", "Verifier, common module, policy, contract and schemas match GitHub's blobs at the Run commit")


def _read_zip(rec, zbytes, policy):
    cid = "gate.archive_members"
    cap = policy["max_member_bytes"]
    try:
        zf = zipfile.ZipFile(io.BytesIO(zbytes))
        infos = zf.infolist()
    except (zipfile.BadZipFile, OSError):
        rec.fail(cid, "anchor.archive_invalid", "not a zip")
    names = [i.filename for i in infos]
    if len(infos) > len(TRUST_ROOT["artifact_members"]) or sorted(names) != sorted(TRUST_ROOT["artifact_members"]) \
            or len(set(names)) != len(names):
        rec.fail(cid, "anchor.archive_members", "member set differs from the expected four files")
    total, out = 0, {}
    for i in infos:
        mode = (i.external_attr >> 16) & 0xFFFF
        ftype = stat.S_IFMT(mode)            # 0 when the archiver stored no file type: treated as a regular file
        if i.is_dir() or i.flag_bits & 0x1 or (ftype != 0 and ftype != stat.S_IFREG):
            rec.fail(cid, "anchor.archive_members", "directory, encrypted or non-regular member")
        if i.file_size > cap:
            rec.fail(cid, "anchor.archive_members", "member too large")
        if i.file_size >= LIMITS["zip_ratio_min_bytes"] and i.file_size > LIMITS["zip_max_ratio"] * max(i.compress_size, 1):
            rec.fail(cid, "anchor.archive_members", "compression ratio above %d:1" % LIMITS["zip_max_ratio"])
        total += i.file_size
        data = zf.open(i).read(cap + 1)
        if len(data) != i.file_size:
            rec.fail(cid, "anchor.archive_members", "size mismatch")
        out[i.filename] = data
    if total > LIMITS["zip_total_factor"] * cap:
        rec.fail(cid, "anchor.archive_members", "archive too large")
    rec.ok(cid, "exactly the 4 expected regular files")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--expected-repository-id", type=int, required=True)
    ap.add_argument("--run-id", type=int, required=True)
    ap.add_argument("--subject-sha", required=True)
    ap.add_argument("--json-out")
    a = ap.parse_args(argv)
    res = evaluate(GhFetcher(), a.repo, a.expected_repository_id, a.run_id, a.subject_sha,
                   datetime.datetime.now(datetime.timezone.utc))
    text = json.dumps(res, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        with open(a.json_out, "x") as fh:
            fh.write(text + "\n")
    return {"PASSED": 0, "FAILED": 1, "NOT_VERIFIED": 2}[res["overall"]]


if __name__ == "__main__":
    sys.exit(main())
