"""Minimal strict helpers shared by the POC-07C-4-3B Verifier and Gate (standard library only).

SANDBOX / POC ONLY. This is not the C-2 integrity implementation; it supports just the JSON Schema keywords that
the three adp-*-v1 schemas used here need. Any other keyword makes validation fail closed.
"""
import datetime
import hashlib
import json
import os
import re
import select
import subprocess
import time

MAX_JSON_BYTES = 1048576
MAX_DEPTH = 32
MAX_NUMBER_DIGITS = 4300   # explicit, so the result does not depend on the interpreter's int/str conversion limit

RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", re.ASCII)
SHA40_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
REPO_RE = re.compile(r"[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}", re.ASCII)


class StrictError(Exception):
    def __init__(self, code, detail=""):
        Exception.__init__(self, "%s: %s" % (code, detail))
        self.code, self.detail = code, detail


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def is_run_id(s):
    return isinstance(s, str) and RUN_ID_RE.fullmatch(s) is not None


def is_sha40(s):
    return isinstance(s, str) and SHA40_RE.fullmatch(s) is not None


def is_sha256(s):
    return isinstance(s, str) and SHA256_RE.fullmatch(s) is not None


def parse_utc(s):
    """Strict UTC timestamp 'YYYY-MM-DDTHH:MM:SSZ' (ASCII, round-trip checked, year 1970..2100)."""
    if not isinstance(s, str) or UTC_RE.fullmatch(s) is None:
        raise StrictError("datetime.format", "not YYYY-MM-DDTHH:MM:SSZ")
    try:
        dt = datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise StrictError("datetime.invalid", str(e)[:80])
    if dt.strftime("%Y-%m-%dT%H:%M:%SZ") != s or not 1970 <= dt.year <= 2100:
        raise StrictError("datetime.invalid", "round trip or year range")
    return dt


def format_utc(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def floor_seconds(dt):
    return dt.replace(microsecond=0)


def _no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise StrictError("json.duplicate_key", k[:50])
        out[k] = v
    return out


def _bad_const(name):
    raise StrictError("json.non_finite", name)


def _parse_int(text):
    if len(text.lstrip("-")) > MAX_NUMBER_DIGITS:
        raise StrictError("json.number_too_long", str(MAX_NUMBER_DIGITS))
    return int(text)


def _parse_float(text):
    if len(text) > MAX_NUMBER_DIGITS:
        raise StrictError("json.number_too_long", str(MAX_NUMBER_DIGITS))
    return float(text)


def _depth(obj):
    stack = [(obj, 1)]
    while stack:
        o, d = stack.pop()
        if d > MAX_DEPTH:
            raise StrictError("json.too_deep", str(MAX_DEPTH))
        if isinstance(o, dict):
            stack.extend((v, d + 1) for v in o.values())
        elif isinstance(o, list):
            stack.extend((v, d + 1) for v in o)


def strict_loads(data, max_bytes=MAX_JSON_BYTES):
    """bytes -> object. Rejects: non-bytes, oversize, BOM, invalid UTF-8, duplicate keys, NaN/Infinity, numbers longer
    than MAX_NUMBER_DIGITS characters, deep nesting."""
    if not isinstance(data, (bytes, bytearray)):
        raise StrictError("json.not_bytes")
    if len(data) == 0 or len(data) > max_bytes:
        raise StrictError("json.size", str(len(data)))
    if bytes(data[:3]) == b"\xef\xbb\xbf":
        raise StrictError("json.bom")
    try:
        text = bytes(data).decode("utf-8", errors="strict")
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_bad_const,
                         parse_int=_parse_int, parse_float=_parse_float)
    except StrictError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise StrictError("json.invalid", type(e).__name__)
    _depth(obj)
    return obj


def canonical_dumps(obj):
    return (json.dumps(obj, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("ascii")


# ---------------------------------------------------------------- tiny JSON Schema subset

_ANNOT = {"$schema", "title", "description"}
_KNOWN = _ANNOT | {"type", "const", "enum", "pattern", "additionalProperties", "required", "properties", "minimum",
                   "maximum", "minLength", "maxLength", "minItems", "maxItems", "items", "definitions", "$ref"}


def _same(a, b):
    return type(a) is type(b) and a == b


def _type_ok(v, t):
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    return False


_TYPES = {"object", "array", "string", "integer", "boolean", "null"}
_INT_KEYWORDS = ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems")


def lint_schema(schema):
    """Static check of EVERY position of a schema (also branches the data never reaches): unsupported keywords, wrong
    value types, bad patterns, dangling $ref. Returns a list of (path, message). Empty list = acceptable."""
    errs = []
    defs = schema.get("definitions", {}) if isinstance(schema, dict) else {}

    def walk(s, path, depth):
        if depth > 40:
            errs.append((path, "too_deep"))
            return
        if not isinstance(s, dict):
            errs.append((path, "not_object"))
            return
        for k in s:
            if k not in _KNOWN:
                errs.append((path + "." + str(k)[:30], "unsupported_keyword"))
        if "type" in s:
            ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
            if not ts or any((not isinstance(x, str)) or x not in _TYPES for x in ts):
                errs.append((path + ".type", "bad_value"))
        if "required" in s and not (isinstance(s["required"], list) and all(isinstance(x, str) for x in s["required"])):
            errs.append((path + ".required", "bad_value"))
        if "enum" in s and not isinstance(s["enum"], list):
            errs.append((path + ".enum", "bad_value"))
        if "pattern" in s:
            try:
                if not isinstance(s["pattern"], str):
                    raise re.error("not a string")
                re.compile(s["pattern"])
            except re.error:
                errs.append((path + ".pattern", "bad_value"))
        for kw in _INT_KEYWORDS:
            if kw in s and (not isinstance(s[kw], int) or isinstance(s[kw], bool)):
                errs.append((path + "." + kw, "bad_value"))
        if "additionalProperties" in s and not isinstance(s["additionalProperties"], bool):
            errs.append((path + ".additionalProperties", "schema_valued_not_supported"))
        if "$ref" in s:
            r = s["$ref"]
            if not (isinstance(r, str) and r.startswith("#/definitions/") and isinstance(defs.get(r[len("#/definitions/"):]), dict)):
                errs.append((path + ".$ref", "dangling"))
        if "properties" in s:
            if isinstance(s["properties"], dict):
                for name, sub in s["properties"].items():
                    walk(sub, path + ".properties." + str(name)[:30], depth + 1)
            else:
                errs.append((path + ".properties", "bad_value"))
        if "items" in s:
            walk(s["items"], path + ".items", depth + 1)
        if "definitions" in s:
            if isinstance(s["definitions"], dict):
                for name, sub in s["definitions"].items():
                    walk(sub, path + ".definitions." + str(name)[:30], depth + 1)
            else:
                errs.append((path + ".definitions", "bad_value"))

    walk(schema, "$", 0)
    return errs


def validate_schema(obj, schema):
    """Returns a list of (path, message). Empty list = valid. A schema that fails lint_schema, or uses an unsupported
    keyword, raises StrictError (fail closed)."""
    problems = lint_schema(schema)
    if problems:
        raise StrictError("schema.lint", "%s %s" % problems[0])
    root = schema
    errs = []

    def resolve(ref):
        if not isinstance(ref, str) or not ref.startswith("#/definitions/"):
            raise StrictError("schema.bad_ref", str(ref)[:40])
        d = root.get("definitions", {}).get(ref[len("#/definitions/"):])
        if not isinstance(d, dict):
            raise StrictError("schema.bad_ref", str(ref)[:40])
        return d

    def walk(v, s, path, depth=0):
        if depth > 40:
            raise StrictError("schema.too_deep")
        if not isinstance(s, dict):
            raise StrictError("schema.not_object", path)
        for k in s:
            if k not in _KNOWN:
                raise StrictError("schema.unsupported_keyword", k)
        if "$ref" in s:
            walk(v, resolve(s["$ref"]), path, depth + 1)
        t = s.get("type")
        if t is not None:
            ts = t if isinstance(t, list) else [t]
            if not any(_type_ok(v, x) for x in ts):
                errs.append((path, "type"))
                return
        if "const" in s and not _same(v, s["const"]):
            errs.append((path, "const"))
        if "enum" in s and not any(_same(v, e) for e in s["enum"]):
            errs.append((path, "enum"))
        if isinstance(v, str):
            if "pattern" in s and re.search(s["pattern"], v) is None:
                errs.append((path, "pattern"))
            if "minLength" in s and len(v) < s["minLength"]:
                errs.append((path, "minLength"))
            if "maxLength" in s and len(v) > s["maxLength"]:
                errs.append((path, "maxLength"))
        if isinstance(v, int) and not isinstance(v, bool):
            if "minimum" in s and v < s["minimum"]:
                errs.append((path, "minimum"))
            if "maximum" in s and v > s["maximum"]:
                errs.append((path, "maximum"))
        if isinstance(v, list):
            if "minItems" in s and len(v) < s["minItems"]:
                errs.append((path, "minItems"))
            if "maxItems" in s and len(v) > s["maxItems"]:
                errs.append((path, "maxItems"))
            if "items" in s:
                for i, x in enumerate(v):
                    walk(x, s["items"], "%s[%d]" % (path, i), depth + 1)
        if isinstance(v, dict):
            props = s.get("properties", {})
            for r in s.get("required", []):
                if r not in v:
                    errs.append((path + "." + r, "required"))
            if s.get("additionalProperties") is False:
                for k in v:
                    if k not in props:
                        errs.append((path + "." + str(k)[:30], "additionalProperties"))
            elif "additionalProperties" in s and s["additionalProperties"] is not True:
                raise StrictError("schema.unsupported_keyword", "additionalProperties(schema)")
            for k, sub in props.items():
                if k in v:
                    walk(v[k], sub, path + "." + k, depth + 1)

    walk(obj, schema, "$")
    return errs


# ---------------------------------------------------------------- bounded subprocess output

def run_capped(cmd, limit, timeout, env=None, cwd=None):
    """Runs an argv list (never a shell). Returns (returncode, stdout bytes). stdout is read in chunks and the process is
    killed as soon as more than `limit` bytes arrive or `timeout` seconds pass (StrictError process.output_too_large /
    process.timeout), so a hostile or huge answer is never held in memory in full."""
    p = subprocess.Popen(list(cmd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=cwd, shell=False)
    buf = bytearray()
    deadline = time.monotonic() + timeout
    try:
        fd = p.stdout.fileno()
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise StrictError("process.timeout", str(timeout))
            ready, _, _ = select.select([fd], [], [], min(left, 1.0))
            if not ready:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > limit:
                raise StrictError("process.output_too_large", str(limit))
        try:
            rc = p.wait(timeout=max(deadline - time.monotonic(), 0.1))
        except subprocess.TimeoutExpired:
            raise StrictError("process.timeout", str(timeout))
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()
    return rc, bytes(buf)
