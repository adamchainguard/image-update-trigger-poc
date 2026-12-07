# Image update trigger

A proof of concept that answers one question about a new container image build: should you pull it?

Chainguard rebuilds most container images at least once a day. Teams that don't take every build need a rule for the builds they do take. This script watches the tags you name, compares each new build with the build you run, and prints `PULL`, `REVIEW`, or `SKIP`.

This is an unofficial proof of concept. Chainguard doesn't support it, and you shouldn't run it in production as written.

## How it decides

| Decision | The script returns it if |
| --- | --- |
| `PULL` | Your scanner reports a Common Vulnerabilities and Exposures (CVE) entry at or above your threshold in the build you run, and the new build doesn't have it. |
| `PULL` | A package on your watch list has a new version. |
| `REVIEW` | A package on your watch list was rebuilt at the same version. |
| `REVIEW` | A package jumped a major or minor version, or a package was removed. |
| `REVIEW` | The image configuration changed: entrypoint, command, user, working directory, ports, volumes, stop signal, or environment variables. |
| `REVIEW` | The new build has a CVE at or above your threshold that the build you run doesn't have. |
| `REVIEW` | The script couldn't compare the two builds. |
| `SKIP` | None of the rows above apply. |

The baseline is the build you run. The script moves the baseline on `PULL` and leaves it alone on `REVIEW` and `SKIP`. A CVE fix that arrives three builds after your baseline returns `PULL`, because the script compares every new build with the build you run.

## Try it

You need Python 3.9 or later, plus [syft](https://github.com/anchore/syft) and [grype](https://github.com/anchore/grype) on your `PATH`. The script has no other dependencies.

```bash
git clone https://github.com/adamchainguard/image-update-trigger-poc
cd image-update-trigger-poc
python3 trigger.py poll
```

The rules file watches `cgr.dev/chainguard/nginx:latest`, a public image you can read without signing in. The first poll records the build behind the tag as your baseline and prints `BASELINE`. A second poll prints `no new build` until Chainguard publishes the next one.

To see a decision without waiting, tell the script you run a different build, then poll again:

```bash
python3 trigger.py baseline cgr.dev/chainguard/nginx:latest cgr.dev/chainguard/nginx:latest-dev
python3 trigger.py poll
```

The `-dev` variant carries a shell and a package manager, and `latest` doesn't. The script returns `REVIEW` and lists each removed package:

```json
{
  "image": "cgr.dev/chainguard/nginx:latest",
  "decision": "REVIEW",
  "reasons": [
    "package removed: apk-tools",
    "package removed: bash",
    "package removed: busybox"
  ]
}
```

The real output lists every removed package and both digests. To see a `PULL`, run the rules against a made-up comparison:

```bash
python3 trigger.py diff old new --diff-file examples/synthetic-comparison.json
```

You can compare any two images the same way, without the watch list:

```bash
python3 trigger.py diff cgr.dev/chainguard/nginx:latest-dev cgr.dev/chainguard/nginx:latest
```

## Option 1: Poll the registry

Start here. Polling needs read access to the registry and nothing else. You don't need a public endpoint or an event subscription.

Run one check from cron:

```
0 * * * * cd /path/to/image-update-trigger-poc && python3 trigger.py poll
```

Or keep the script running and check every hour:

```bash
python3 trigger.py poll --interval 3600
```

Each check asks the registry for the digest behind every watched tag. A check costs one or two small requests per tag. The script scans images after a digest changes.

The script keeps two files next to itself. `state.json` holds your baseline and the last build the script saw for each tag. `decisions.jsonl` gets one line per decision.

After you deploy a build, record it as your baseline:

```bash
python3 trigger.py baseline cgr.dev/chainguard/nginx:latest sha256:<the digest you deployed>
```

## Option 2: Receive push events

Chainguard sends a push event each time an image in your organization is added or updated. The script can take those events on a webhook and run the same comparison.

1. In `rules.json`, list your images with your organization in the path, such as `cgr.dev/example.com/nginx:latest`. Set `organization` to the same organization name.
2. Start the receiver and put it behind HTTPS:

   ```bash
   python3 trigger.py serve --bind 0.0.0.0 --port 8080
   ```

3. Create a subscription that points at your URL. Use `chainctl events subscriptions create https://your-url --parent your-organization`, or the Terraform provider's [`chainguard_subscription`](https://github.com/chainguard-dev/terraform-provider-chainguard/blob/main/docs/resources/subscription.md) resource.

A subscription delivers every event type for the organization. The script answers `204` to everything except `dev.chainguard.registry.push.v1` and ignores pushes for images outside your watch list.

The script reads the claims in each event's token and doesn't verify the signature. Add signature verification before you expose the receiver to the internet. [Subscribing to Chainguard CloudEvents](https://www.chainguard.dev/docs/platform/administration/cloudevents/events-example) describes the checks, and [Chainguard Events](https://www.chainguard.dev/docs/platform/administration/cloudevents/events-reference) lists the event fields.

To test the receiver on your own machine, set `allow_events_without_token` to `true` and post `examples/sample-push-event.json` with the header `Ce-Type: dev.chainguard.registry.push.v1`.

## Private images

The script makes two kinds of registry calls, and each kind signs in its own way.

- syft and grype use your Docker credentials. Run `docker login cgr.dev` with a pull token. [Authenticate to Chainguard's Registry](https://www.chainguard.dev/docs/chainguard/containers/registry/authenticating) covers pull tokens.
- The script's own digest and configuration lookups sign in with `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` if you set both. For `cgr.dev`, use the pull token's identity ID and the token.

## Rules

| Key | Meaning |
| --- | --- |
| `images` | The tags to watch, written in full: `cgr.dev/chainguard/nginx:latest` |
| `min_severity` | `low`, `medium`, `high`, or `critical`. grype assigns the severity. |
| `watch_packages` | Package name prefixes. `glibc` matches `glibc-2.44-locale-posix`. |
| `platform` | The platform to compare. The default is `linux/amd64`. |
| `diff_tool` | `syft-grype` (default), or `chainctl` to compare with `chainctl images diff` |
| `advance_baseline_on_pull` | `true` moves the baseline on `PULL`. Set `false` if you record deployments yourself with the `baseline` command. |
| `registry`, `organization` | Events only. The script uses them to name an image from a push event. |
| `subscription_identity` | Events only. The organization ID the event token should name. |
| `allow_events_without_token` | Events only. `true` skips the token check for local testing. |

## Limits

- The script can't tell if a change breaks your workload. A version jump, a removed package, or a configuration change returns `REVIEW` so a person decides.
- The script prints decisions. It doesn't pull, mirror, or deploy anything.
- The script compares one platform per run.
- The receiver doesn't verify event token signatures.
- A rebuilt package keeps its version number, so the script can report the rebuild and can't report what changed inside it.

## Tests

```bash
python3 -m unittest -v
```

The tests cover the decision rules, the baseline logic, and event handling. They don't touch the network. Manual runs against the public nginx image, without credentials, covered the polling flow, both comparison tools, and the webhook receiver. Nobody has tested signing in with a pull token or receiving events from a live subscription.
