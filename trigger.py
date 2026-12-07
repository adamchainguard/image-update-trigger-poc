#!/usr/bin/env python3
"""Image update trigger: decide whether a new container image build is worth pulling.

Watches image tags, compares each new build with the build you run, and
answers PULL, REVIEW, or SKIP from the rules in rules.json.

  poll      Check every watched tag once, or on an interval.      (option 1)
  serve     Receive Chainguard registry push events on a webhook. (option 2)
  diff      Compare any two images and print the decision.
  baseline  Record the build you run for a watched image.
  replay    Process one saved push event file.

Python standard library only. Comparing images needs syft and grype on the
PATH, or chainctl and grype with "diff_tool": "chainctl".

Proof of concept. Read the limits in README.md before you depend on it.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUSH_EVENT = "dev.chainguard.registry.push.v1"
EVENT_ISSUER = "https://issuer.enforce.dev"
SEVERITY = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
CONFIG_FIELDS = ("Entrypoint", "Cmd", "User", "WorkingDir", "ExposedPorts", "Volumes", "StopSignal")

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
ID_RE = re.compile(r"^[0-9a-f]{40}(/[0-9a-f]{16})*$")
MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


# ----------------------------------------------------------------- image refs


def parse_ref(ref):
    """'cgr.dev/chainguard/nginx:latest' -> ('cgr.dev', 'chainguard/nginx', 'latest')."""
    name, _, digest = ref.partition("@")
    host, _, rest = name.partition("/")
    if "." not in host or not rest:
        raise ValueError(f"write the registry in full, for example cgr.dev/chainguard/nginx:latest (got {ref!r})")
    repo, _, tag = rest.partition(":")
    if not REPO_RE.match(repo):
        raise ValueError(f"unexpected repository name in {ref!r}")
    if digest and not DIGEST_RE.match(digest):
        raise ValueError(f"unexpected digest in {ref!r}")
    return host, repo, digest or tag or "latest"


def repo_of(ref):
    host, repo, _ = parse_ref(ref)
    return f"{host}/{repo}"


# ------------------------------------------------------------ registry client


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class Registry:
    """Minimal read-only OCI registry client.

    Signs in anonymously, or with REGISTRY_USERNAME and REGISTRY_PASSWORD when
    both are set (for cgr.dev, a pull token's identity ID and token).
    """

    def __init__(self):
        self._opener = urllib.request.build_opener(_NoRedirect)
        self._tokens = {}

    def _open(self, url, headers, method="GET"):
        req = urllib.request.Request(url, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=30) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read()

    def _token(self, challenge):
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        query = urllib.parse.urlencode({k: fields[k] for k in ("service", "scope") if k in fields})
        headers = {}
        user, password = os.environ.get("REGISTRY_USERNAME"), os.environ.get("REGISTRY_PASSWORD")
        if user and password:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        status, _, body = self._open(f"{fields['realm']}?{query}", headers)
        if status != 200:
            raise RuntimeError(f"registry sign-in failed (HTTP {status})")
        data = json.loads(body)
        return data.get("token") or data.get("access_token")

    def _get(self, host, repo, path, accept):
        url = f"https://{host}/v2/{repo}/{path}"
        headers = {"Accept": accept}
        if (host, repo) in self._tokens:
            headers["Authorization"] = f"Bearer {self._tokens[(host, repo)]}"
        status, resp_headers, body = self._open(url, headers)
        if status == 401 and "bearer" in resp_headers.get("WWW-Authenticate", "").lower():
            self._tokens[(host, repo)] = self._token(resp_headers["WWW-Authenticate"])
            headers["Authorization"] = f"Bearer {self._tokens[(host, repo)]}"
            status, resp_headers, body = self._open(url, headers)
        if status in (301, 302, 303, 307, 308):
            # Blob storage: follow once, without sending the registry token along.
            status, resp_headers, body = self._open(resp_headers["Location"], {})
        if status != 200:
            raise RuntimeError(f"{host}/{repo}: HTTP {status} for {path}")
        return resp_headers, body

    def manifest(self, ref):
        """Return (digest, manifest) for an image reference."""
        host, repo, reference = parse_ref(ref)
        headers, body = self._get(host, repo, f"manifests/{reference}", MANIFEST_TYPES)
        digest = headers.get("Docker-Content-Digest") or "sha256:" + hashlib.sha256(body).hexdigest()
        return digest, json.loads(body)

    def digest(self, ref):
        return self.manifest(ref)[0]

    def config(self, ref, platform):
        """Return the image's runtime configuration for one platform."""
        host, repo, _ = parse_ref(ref)
        _, manifest = self.manifest(ref)
        if "manifests" in manifest:  # a multi-platform index
            want_os, _, want_arch = platform.partition("/")
            for entry in manifest["manifests"]:
                p = entry.get("platform", {})
                if p.get("os") == want_os and p.get("architecture") == want_arch:
                    _, manifest = self.manifest(f"{host}/{repo}@{entry['digest']}")
                    break
            else:
                raise RuntimeError(f"{ref}: no image for {platform}")
        _, body = self._get(host, repo, f"blobs/{manifest['config']['digest']}", "*/*")
        return json.loads(body).get("config") or {}


# ------------------------------------------------------------------ the diff


def run(cmd):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=900, check=False)
    except FileNotFoundError:
        raise RuntimeError(f"{cmd[0]} is not installed or not on the PATH") from None
    if done.returncode != 0:
        lines = done.stderr.strip().splitlines()
        raise RuntimeError(lines[-1] if lines else f"{cmd[0]} failed")
    return json.loads(done.stdout)


def diff_with_scanners(old, new, platform):
    """Packages from syft, CVEs from grype, compared here."""
    def packages(ref):
        out = {}
        for a in run(["syft", ref, "--platform", platform, "-o", "syft-json", "-q"])["artifacts"]:
            name = a["name"] if a.get("type") == "apk" else f"{a.get('type')}/{a['name']}"
            out[name] = a["version"]
        return out

    def cves(ref):
        matches = run(["grype", ref, "--platform", platform, "-o", "json", "-q"])["matches"]
        return {m["vulnerability"]["id"]: m["vulnerability"]["severity"] for m in matches}

    p_old, p_new = packages(old), packages(new)
    c_old, c_new = cves(old), cves(new)
    return {
        "packages": {
            "changed": [{"name": n, "previous": p_old[n], "current": p_new[n]}
                        for n in sorted(p_old) if n in p_new and p_old[n] != p_new[n]],
            "added": sorted(set(p_new) - set(p_old)),
            "removed": sorted(set(p_old) - set(p_new)),
        },
        "cves": {
            "fixed": [{"id": i, "severity": c_old[i]} for i in sorted(set(c_old) - set(c_new))],
            "introduced": [{"id": i, "severity": c_new[i]} for i in sorted(set(c_new) - set(c_old))],
        },
    }


def diff_with_chainctl(old, new, platform):
    """The same comparison through `chainctl images diff`."""
    raw = run(["chainctl", "images", "diff", old, new, "--platform", platform, "-o", "json"])
    packages, vulns = raw.get("packages") or {}, raw.get("vulnerabilities") or {}
    changed = {p["name"]: (p["previous"]["version"], p["current"]["version"]) for p in packages.get("changed", [])}
    return {
        "packages": {
            "changed": [{"name": n, "previous": a, "current": b} for n, (a, b) in sorted(changed.items())],
            "added": sorted({p["name"] for p in packages.get("added", [])}),
            "removed": sorted({p["name"] for p in packages.get("removed", [])}),
        },
        "cves": {
            "fixed": [{"id": v["id"], "severity": v.get("severity", "Unknown")} for v in vulns.get("removed", [])],
            "introduced": [{"id": v["id"], "severity": v.get("severity", "Unknown")} for v in vulns.get("added", [])],
        },
    }


def diff_config(old, new):
    """List the runtime settings that differ between two image configurations."""
    changes = []
    for field in CONFIG_FIELDS:
        if old.get(field) != new.get(field):
            changes.append(f"{field}: {json.dumps(old.get(field))} -> {json.dumps(new.get(field))}")
    env_old = dict(e.split("=", 1) for e in old.get("Env") or [] if "=" in e)
    env_new = dict(e.split("=", 1) for e in new.get("Env") or [] if "=" in e)
    for name in sorted(set(env_old) | set(env_new)):
        if name not in env_new:
            changes.append(f"environment variable removed: {name}")
        elif name not in env_old:
            changes.append(f"environment variable added: {name}")
        elif env_old[name] != env_new[name]:
            changes.append(f"environment variable changed: {name}")
    return changes


def compare(old, new, rules, registry):
    """Everything the rules look at, for two image references."""
    platform = rules.get("platform", "linux/amd64")
    differ = diff_with_chainctl if rules.get("diff_tool") == "chainctl" else diff_with_scanners
    diff = differ(old, new, platform)
    diff["config"] = diff_config(registry.config(old, platform), registry.config(new, platform))
    return diff


# ----------------------------------------------------------------- the rules


def split_version(version):
    """'2.40-r2' -> ('2.40', 'r2'). The part after -r counts rebuilds."""
    upstream, sep, revision = version.rpartition("-r")
    return (upstream, "r" + revision) if sep and revision.isdigit() else (version, "")


def major_minor(upstream):
    return tuple(re.findall(r"\d+", upstream)[:2])


def decide(diff, rules):
    """Apply the rules to a comparison. Returns (decision, reasons)."""
    pull, review = [], []
    threshold = SEVERITY[rules.get("min_severity", "high").lower()]
    watch = tuple(rules.get("watch_packages", []))

    def serious(cve):
        return SEVERITY.get(str(cve.get("severity", "")).lower(), 0) >= threshold

    # 1. The new image no longer has a CVE at or above the threshold.
    pull += [f"fixes {c['id']} ({c['severity']})" for c in diff["cves"]["fixed"] if serious(c)]
    review += [f"introduces {c['id']} ({c['severity']})" for c in diff["cves"]["introduced"] if serious(c)]

    for p in diff["packages"]["changed"]:
        name, before, after = p["name"], p["previous"], p["current"]
        old_up, new_up = split_version(before)[0], split_version(after)[0]
        if watch and name.startswith(watch):
            # 2. A watched package changed.
            if old_up != new_up:
                pull.append(f"watched package {name}: {before} -> {after}")
            else:
                review.append(f"watched package {name} rebuilt at the same version: {before} -> {after}")
        elif major_minor(old_up) != major_minor(new_up):
            # 3. Signs that something may break. The script cannot know, so a person decides.
            review.append(f"version jump in {name}: {before} -> {after}")

    review += [f"package removed: {n}" for n in diff["packages"]["removed"]]
    review += [f"watched package added: {n}" for n in diff["packages"]["added"] if watch and n.startswith(watch)]
    review += [f"image configuration changed, {c}" for c in diff.get("config", [])]

    if pull:
        return "PULL", pull + review
    if review:
        return "REVIEW", review
    return "SKIP", ["nothing the rules look at changed"]


# --------------------------------------------------------------------- state


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return default


def save_state(path, state):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n")
    tmp.replace(path)


def report(image, decision, reasons, new=None, baseline=None, log=None):
    record = {
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "image": image,
        "decision": decision,
        "reasons": reasons,
        "new_digest": new,
        "baseline_digest": baseline,
    }
    print(json.dumps(record, indent=2), flush=True)
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    return record


# ------------------------------------------------------------------ evaluate


def evaluate(image, new, state, rules, registry, log=None, comparer=compare):
    """Decide what to do about `new`, the digest a watched tag now points to.

    The baseline is the build you run. It moves only on PULL, so builds you
    skip keep being compared with what you run.
    """
    entry = state.setdefault("images", {}).get(image)
    if entry is None:
        state["images"][image] = {"baseline": new, "seen": new}
        return report(image, "BASELINE", ["first look at this tag, recorded as the build you run"], new, new, log)
    if new == entry.get("seen"):
        return None
    entry["seen"] = new
    baseline = entry["baseline"]
    if new == baseline:
        return report(image, "SKIP", ["the tag points at the build you run"], new, baseline, log)

    repo = repo_of(image)
    try:
        decision, reasons = decide(comparer(f"{repo}@{baseline}", f"{repo}@{new}", rules, registry), rules)
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as err:
        decision, reasons = "REVIEW", [f"could not compare the images: {err}"]
    if decision == "PULL" and rules.get("advance_baseline_on_pull", True):
        entry["baseline"] = new
    return report(image, decision, reasons, new, baseline, log)


# ---------------------------------------------------------- option 1: polling


def poll_once(rules, state_path, registry, log):
    state = load_json(state_path, {"images": {}})
    for image in rules.get("images", []):
        try:
            current = registry.digest(image)
        except (RuntimeError, ValueError, OSError) as err:
            print(f"{image}: could not read the tag: {err}", file=sys.stderr)
            continue
        if evaluate(image, current, state, rules, registry, log) is None:
            print(f"{image}: no new build", file=sys.stderr)
        save_state(state_path, state)


def cmd_poll(args, rules, registry):
    while True:
        poll_once(rules, args.state, registry, args.log)
        if not args.interval:
            return
        time.sleep(args.interval)


# ----------------------------------------------------------- option 2: events


def image_from_event(body, rules):
    """Return (image, digest) for a push event, or (None, why it is ignored)."""
    if body.get("error"):
        return None, "the push failed"
    if body.get("type") != "manifest" or not body.get("tag"):
        return None, "not a tag push"
    if not DIGEST_RE.match(body.get("digest", "")):
        return None, "no usable digest"
    repository = body.get("repository", "")
    if ID_RE.match(repository) or not REPO_RE.match(repository):
        # Some pushes name the repository by ID. Use its display name instead.
        name = body.get("display_name", "")
        if not REPO_RE.match(name) or not rules.get("organization"):
            return None, "cannot work out the repository name"
        repository = f"{rules['organization']}/{name}"
    image = f"{rules.get('registry', 'cgr.dev')}/{repository}:{body['tag']}"
    if image not in rules.get("images", []):
        return None, f"{image} is not in the watch list"
    return image, body["digest"]


def handle_event(event, rules, state_path, registry, log, lock):
    image, digest = image_from_event(event.get("body") or {}, rules)
    if image is None:
        print(f"ignored: {digest}", file=sys.stderr, flush=True)
        return None
    with lock:
        state = load_json(state_path, {"images": {}})
        result = evaluate(image, digest, state, rules, registry, log)
        save_state(state_path, state)
    return result


def token_problem(headers, rules):
    """Read the claims in the event's token WITHOUT verifying its signature.

    A real receiver must verify the signature against the issuer's keys. This
    check only catches an event sent to the wrong place.
    """
    auth = headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return "no bearer token"
    try:
        payload = auth.split(" ", 1)[1].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return "unreadable token"
    if claims.get("iss") != EVENT_ISSUER:
        return "unexpected issuer"
    want = rules.get("subscription_identity")
    if want and not str(claims.get("sub", "")).startswith(f"webhook:{want}"):
        return "token is for a different organization"
    return None


def cmd_serve(args, rules, registry):
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.headers.get("Ce-Type") != PUSH_EVENT:
                return self.reply(204)  # a subscription sends every event type
            problem = token_problem(self.headers, rules)
            if problem and not rules.get("allow_events_without_token"):
                print(f"rejected: {problem}", file=sys.stderr, flush=True)
                return self.reply(401)
            try:
                event = json.loads(raw)
            except ValueError:
                return self.reply(400)
            self.reply(202)  # answer now, compare in the background
            threading.Thread(target=handle_event, daemon=True,
                             args=(event, rules, args.state, registry, args.log, lock)).start()

        def reply(self, code):
            self.send_response(code)
            self.end_headers()

        def log_message(self, *_):
            pass

    print(f"listening on {args.bind}:{args.port}", file=sys.stderr, flush=True)
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()


# ------------------------------------------------------------ other commands


def cmd_diff(args, rules, registry):
    if args.diff_file:
        diff = json.loads(Path(args.diff_file).read_text())
    else:
        diff = compare(args.old, args.new, rules, registry)
    decision, reasons = decide(diff, rules)
    report(f"{args.old} -> {args.new}", decision, reasons)


def cmd_baseline(args, rules, registry):
    if args.image not in rules.get("images", []):
        sys.exit(f"{args.image} is not in the watch list in rules.json")
    digest = args.build if DIGEST_RE.match(args.build) else registry.digest(args.build)
    state = load_json(args.state, {"images": {}})
    # Forget the last build seen, so the next poll compares the tag again.
    state.setdefault("images", {})[args.image] = {"baseline": digest, "seen": None}
    save_state(args.state, state)
    print(f"{args.image}: the build you run is recorded as {digest}")


def cmd_replay(args, rules, registry):
    event = json.loads(Path(args.event).read_text())
    if handle_event(event, rules, args.state, registry, args.log, threading.Lock()) is None:
        print("nothing to decide for this event", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", default=str(HERE / "rules.json"), help="rules file (default: rules.json)")
    ap.add_argument("--state", default=str(HERE / "state.json"), help="where the builds you run are recorded")
    ap.add_argument("--log", default=str(HERE / "decisions.jsonl"), help="every decision is appended here")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("poll", help="check every watched tag")
    p.add_argument("--interval", type=int, default=0, help="seconds between checks (default: check once and exit)")
    p.set_defaults(fn=cmd_poll)

    p = sub.add_parser("serve", help="receive push events on a webhook")
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("diff", help="compare two images and print the decision")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--diff-file", help="use a saved comparison instead of scanning")
    p.set_defaults(fn=cmd_diff)

    p = sub.add_parser("baseline", help="record the build you run for a watched image")
    p.add_argument("image", help="a watched image, as written in rules.json")
    p.add_argument("build", help="a digest (sha256:...) or an image reference")
    p.set_defaults(fn=cmd_baseline)

    p = sub.add_parser("replay", help="process one saved push event")
    p.add_argument("event")
    p.set_defaults(fn=cmd_replay)

    args = ap.parse_args(argv)
    rules = load_json(args.rules, None)
    if rules is None:
        sys.exit(f"no rules file at {args.rules}")
    try:
        args.fn(args, rules, Registry())
    except (RuntimeError, ValueError) as err:
        sys.exit(str(err))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
