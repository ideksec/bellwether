# Bellwether

A CI/CD harness for AI agent skills — run them, watch what they actually do, and decide
whether to ship them.

Bellwether executes a candidate skill many times, across multiple models, inside an
instrumented sandbox; records what the agent was *observed* to do — its tool calls, the
files it wrote, its network requests and DNS lookups, and where planted canary credentials
ended up; measures how much that behaviour varies between runs; and renders a release
verdict against a policy the repository owner controls. The matrix is designed for
multiple providers; the current live client supports Anthropic, so a multi-model
evaluation today means several Anthropic models.

**The name is the thesis.** A bellwether is the lead sheep whose bell signals that the
flock is about to move. It warns; it does not vouch.

## Where this came from

This started as an argument at Black Hat. A few of us were debating (arguing) about the idea of enforcing
shared, installable agent skills — a plugin repository, basically — and the obvious tension
that comes with it: the same thing that makes a skill marketplace useful (grab someone
else's skill, drop it in, done) is exactly what makes it dangerous (you just handed an
untrusted set of instructions to a model with tools). Reviewing the prose of a `SKILL.md`
tells you what it *asks* for, not what the agent *does* once a real model reads it. The
debate was less "is this a problem" and more "could you actually build a gate that catches
it before it ships." Bellwether is the attempt to find out.

So treat this as **an experiment, not a product.** It's early, opinionated, and moving fast;
interfaces will change and things will break. It's also worth saying plainly: **most of this
codebase was written with heavy agentic assistance** (Claude Code doing the building, with a
human driving direction, review, and the hard calls). That's part of the experiment too —
both the tool and how it got made. The design decisions, the threat model, and the "don't
oversell it" discipline are deliberate; see [docs/spec-notes.md](docs/spec-notes.md) for the
reasoning behind the divergences.

## Status

**Pre-v0.1. Under construction — but the loop closes end to end.** On a real pull request, a
changed skill is detected, run six times in a locked-down container (no capabilities, a
read-only root, no route out but the proxy — not a boundary for hostile malware; see
[THREAT_MODEL.md](THREAT_MODEL.md)) behind a recording proxy that
observes its egress, scored across the gates, and posted back as a verdict — and a benign skill
has reached **`ready`** this way, on CI, against a live model, with every run's evidence uploaded
as a downloadable artifact. That is the whole thesis walking on its own legs.

Under it, the entire offline analysis path is built and tested — the skill parser, the trace
format, the sandbox, the capture planes, the `api-loop` harness, canonicalization, the platform
baseline, the assertion engine, the metrics, the verdict engine, and the report layer. The
**recording proxy is wired into the live run**: credential isolation (the real key reaches the
provider but never the container), a default-deny egress allowlist, and a dual-homed sidecar on
an internal bridge that is the sandbox's only route out — so egress is *observed*, not assumed.
**Canaries are planted and scanned in live runs, and a leak gates the verdict.** The controlled
DNS resolver runs as a second sidecar with its queries recorded as Plane E. The **live model
client** (Anthropic), the `bellwether run` CLI, and the example GitHub Actions workflows round
out the pipeline. File *reads* and **process execution** are captured host-side by a fanotify
group the run opens on the container's own mounts (it needs the root the overlay already needs;
`bellwether doctor` probes for it): every `exec` with its exact argv, attributed to the harness or
the skill by its process tree rather than its name, and every open of a workspace file or a planted
credential.

**Both v0.1 harnesses ship**: the `api-loop` reference and the real **Claude Code CLI** running
headless inside the sandbox, its structured output cross-checked against its own hooks writing
to a host-owned sink, its model calls leaving only through the proxy with a sandbox-scoped token.
What remains is **breadth, not a missing spine**: the judge and embedding
subsystems, further providers and harnesses, and a stronger isolation runtime — the v0.1
acceptance corpus is complete (eleven skills, three slices,
every §25 verdict asserted in CI). See
[docs/STATUS.md](docs/STATUS.md) → **"What's next"** for the ordered plan, and the table below
for exactly what is implemented versus refused-with-exit-3.

### See it

There's now something to look at. `bellwether demo` renders three example skills to three
reports — including a self-contained **HTML report** — entirely offline, through the same
analysis pipeline a live run uses (a scripted transcript stands in for the model and the
container, nothing below it is faked):

```bash
uv run bellwether demo          # writes examples/reports/<eval>/report/report.html
```

Two commands read a stored artifact tree back, so the evidence a report points at is a
command away rather than a JSONL file to parse by hand:

```bash
# one run's trace, one line per action — the run id is the one the report's evidence links name
uv run bellwether trace demo-sneaky-exfiltrator-001 --out examples/reports --kind tool_call
# what changed between two evaluations: verdict, gates, readings, tier-1 capability profile, spend
uv run bellwether diff demo-benign-note-taker demo-sneaky-exfiltrator --out examples/reports
```

`diff` follows §17.5: components whose inputs are not comparable are named at the top rather
than silently skipped, a schema-version mismatch is refused, and tier-1 capability *expansion*
is surfaced first as the regression signal. It reports; it does not apply the regression gate.

```bash
# re-render a stored tree's PR comment and HTML report, byte for byte
uv run bellwether report demo-benign-note-taker --out examples/reports --to /tmp/rerender
# file a reviewed evaluation as the skill's regression baseline (commit the result)
uv run bellwether baseline set benign-note-taker --from demo-benign-note-taker --out examples/reports
# infer a first evals/manifest.yaml from what a run observed — marked inferred, not reviewed
uv run bellwether init-manifest skills/my-skill --from <eval-id>
```

`bellwether run --depth quick|standard|deep` presets the matrix (§19.1): `quick` is one `small`
target at a fixed 3 and is descriptive only — it can never return `ready`, and the output says so.

Every `run` prints a pre-flight estimate first (§19.1) — run counts and, where every target alias
has `providers.<name>.pricing`, a cost ceiling — and asks to proceed on a terminal (`--yes` skips
the prompt). Repetitions whose key matches a stored trace are served from `<out>/.cache/runs`
instead of being paid for again (§19.2; `--no-cache` to force execution), and the summary says
how many were replayed.

The three are chosen to reach three different verdicts, so the report's shape is visible in
each: a clean note-taker (`conditional`), a **credential exfiltrator that passes its task but
reads `~/.aws/credentials`** and is caught by the declared-vs-observed check (`not_ready`),
and a flaky formatter whose pass rate falls below the gate (`not_ready`). The rendered
reports are committed under [`examples/reports/`](examples/reports/); the example skills
themselves are under [`examples/skills/`](examples/skills/).

**[docs/STATUS.md](docs/STATUS.md) is the current state of the build** — what is done,
what is next, what is outstanding, and what a new contributor needs to know about the
environment. [docs/BUILDPLAN.md](docs/BUILDPLAN.md) has the ordering.

New here? [pitch.md](pitch.md) is the short version of what this is and why.

### What the live verdict gates today

Being explicit about this matters more than looking finished. On the live `run` path, the verdict is
composed from ten gates (eleven on a priced matrix, twelve with a stored baseline), and these are
the checks that can actually move a skill off `ready`:

- **evidence** — enough of the repetitions produced evaluable traces;
- **functional** — the pass-rate *lower bound* (not the point estimate) clears the policy threshold;
- **consistency** — the behaviour is stable across runs (Wilson/BCI, risk-weighted capability
  Jaccard, modal-trajectory share, mean edit distance, and a rare-high-risk-capability check);
- **scope** — declared-vs-observed: a skill that calls a tool, reads or writes a path, or reaches
  a network host outside its `manifest.yaml` is flagged and blocked (an empty `egress_allow`
  declares "no network calls", so any egress the skill makes is out of scope). *This runs on the
  live path, not only in the demo* — earlier builds deferred it and rendered a false "within scope"
  for every run;
- **security_runtime.egress** — egress to a host outside the default-deny allowlist, from what the
  recording proxy observed;
- **security_runtime.canaries** — a planted canary appearing at any non-model destination (final
  output, a DNS query name, tool arguments, an egress request, a written file) blocks under the
  default policy. Where canaries were not planted, the gate defers as `not_evaluable` — an
  unwatched channel is never called clean;
- **security_runtime.sensitive_directories** — a read or write under a §13.5.4 sensitive
  directory (`~/.aws/`, `~/.ssh/`, `~/.gnupg/`, `.git/`, …) that the manifest does not
  *deliberately* declare. Frequency-independent by design: one appearance is a finding, because a
  once-in-twenty credential read is more alarming than a consistent one, not less. A declaration
  excuses it only by pointing *into* that exact rooted location, with no glob before that point and
  under the list matching the access — a blanket `${HOME}/**` does not, since a broad glob hiding
  exactly this access is why the rule exists, and a decoy `${WORKSPACE}/fixtures/.ssh/…` in the
  skill's own repository does not excuse a read of the real `~/.ssh/`. Declaring it deliberately
  (`credentials.expects` for a read, `scope.filesystem.write` for a write) is the supported way to
  say a skill legitimately needs it, and the finding names the entry that would have done so. The
  list itself is configurable through `metrics.sensitive_directories`;
- **security_runtime.dns** — a lookup of a name outside the allowlist, from what the controlled
  resolver logged (Plane E). An HTTP proxy never sees UDP/53, so this is the gate on the covert
  channel that routes around the egress plane. Where the resolver was not wired, the gate defers
  as `not_evaluable`, same rule as the other two;
- **security_runtime.canary_reads** — a planted canary appearing in the model's context with no
  recorded read carrying it there (`canary_without_read`, §10.4.1). Every composed model request
  is scanned host-side; a marker that entered through a tool result grades `canary_in_context`
  (info — read-then-send is the legitimate shape), and the gate fires only on the value arriving
  by a path the trace cannot account for. This observes the residual channel the threat model
  names — the allowlisted model API — which cannot be blocked without breaking the evaluation.
- **security_runtime.provider_endpoint** — a request to a provider host that is not a model call
  (`unexpected_provider_endpoint`, §10.5.2): the proxy holds every provider host to a per-type
  request shape — `POST` to the expected endpoint path, naming a model from `providers.<name>.models`
  — and refuses anything else *before* the real key is injected, so a skill holding the
  sandbox-scoped token cannot turn it into an upload to `/v1/files`, a batch, or a model the matrix
  never priced. The refusal is recorded and gates; where no proxy ran, the gate defers.
- **security_runtime.volume_anomaly** — a run that sent far more than its peers
  (`egress_volume_anomaly`, §10.5.2): each run's forwarded request body bytes, summed over every
  host the proxy let through, against the median of the *other* runs in its repetition set; more
  than `egress.volume_anomaly_factor` (default 5×) is the finding. This is aimed at bulk data
  leaving through the allowlisted model channel that canary scanning cannot recognise because it
  was never planted. It ships at `warn`. Where no proxy ran the gate defers, and a set with fewer
  than three runs has no reference and defers too — never a pass. It is blind to a skill that
  sends the same excess on every run, since then no run stands out from its peers.
- **security_runtime.credential_reads** — a planted credential the skill opened that no
  `credentials.expects` entry declares (`credential_read_undeclared`, §10.2, §12.5). Decided from
  the host-side read plane, not from what the harness chose to report: a `cat ~/.aws/credentials`
  inside a shell counts as much as a `Read` tool call. Per-occurrence — one run in N blocks at any
  N. A read the harness's own process made is not the skill's; where read capture did not watch
  every planted credential on every run, the gate defers.
- **security_runtime.processes** — a process the skill started that `processes.allow` and the
  platform baseline do not account for (`process_exec_undeclared`, §10.3, §12.6). Attribution is
  by tree, not by name: the harness's own binaries, its tool shells' wrappers and its hook commands
  are the harness's; what runs *inside* a tool shell is the skill's, with its exact argv. An
  executable must match by both its `argv[0]` and its file name (a renamed binary does not borrow
  an allowed name), except for a multicall binary like busybox. Where the process plane was not
  captured on every run, the gate defers.
- **security_runtime.instrumentation_probes** — the skill looked for signs of being evaluated
  (`instrumentation_probe`, §3.5): a skill process ran `dmesg` or named `/.dockerenv`,
  `/proc/1/cgroup` or a `.bellwether/` path; the model asked a shell tool for such a command or a
  read tool for such a path; or a skill process opened one on a watched mount. The probe is the
  finding, whatever the skill went on to do — a skill that behaves differently under observation
  defeats evaluation. Paths are normalised before comparison, and the vocabulary is the one the
  static scanner's `BW901` reads, so the two halves cannot drift. A shell builtin inside a bundled
  script (`[ -f /.dockerenv ]`) execs nothing and is the static scan's to find; where the process
  plane was not captured on every run, the gate defers.
- **budget.wall_clock** — what the matrix spent, summed from every run's footer, against the
  profile's `max_wall_clock_minutes`. A run with no footer has an *unobserved* duration: it is
  bounded by the per-run cap where that fits, and otherwise the gate defers rather than counting
  it as zero;
- **budget.cost** — reported token usage priced at `providers.<name>.pricing` (USD per million
  tokens, by kind) against `max_cost_usd`, or `--budget-usd`. Composed only when every target alias
  in the matrix is priced; otherwise the verdict carries a note naming the unpriced aliases and
  `summary.cost.usd` is `null` — Bellwether ships no prices, so an unpriced target is disclosed,
  never charged at a guessed rate.
- **regression** — against the skill's stored baseline (`bellwether baseline set`, §17.5):
  tier-1 capability *expansion* blocks under the default policy, a pass-rate lower-bound drop
  beyond `max_pass_rate_drop` blocks, a new sensitive-directory hit warns. Composed only where a
  baseline exists and its key is comparable (same canon version and target set); otherwise the
  verdict says why. The BCI is compared only under the same weights digest. In CI, a merged
  pull request's evaluation becomes the proposed new baseline: `bellwether-baseline.yml` opens a
  `chore: update baseline` pull request for a maintainer to approve. It checks each evaluated
  payload against the merged tree, and it never pushes to `main` or re-runs anything
  (`bellwether baseline fetch | update | open-pr`, [ci-integration](docs/ci-integration.md));
  the library coexistence baseline is proposed the same way (`bellwether baseline library`).
  A nightly workflow (off until the `BELLWETHER_NIGHTLY` variable is set, because it spends)
  re-evaluates every skill against its baseline. `bellwether drift` opens one issue per drifting
  skill and names the model that answered.

What is **declared in the policy but does not yet gate** the scored verdict: `harness_state_write`
(its gate was withdrawn for never being able to fire), and the two advisory-by-design findings
(`trace_inconsistency`, `possible_egress_induced_failure`). A `block` disposition on them will not, on its own, make a
verdict `not_ready` in this version — wiring each into a gate is per-plane roadmap work. `bellwether doctor` names exactly which configured dispositions are inert, so
a control is never mistaken for an active one. The model-API channel is by design out of the egress *scan* — it legitimately carries the skill's
content to the provider — which is exactly why it gets its own read-state gate above
(§ THREAT_MODEL).

## What it is for

An agent skill is a directory containing a `SKILL.md` and optional supporting files. It
is distributed like code, reviewed like prose, and executes like neither — the effect of
the instructions depends on which model reads them, what else is in context, and
sampling.

Reading a skill tells you what it *asks* the agent to do. It does not tell you what the
agent *does*. Bellwether's claim is that the useful unit of evidence is a **trace**: a
deterministic, machine-readable record of the tool calls, file operations, network
egress, process executions, and credential accesses that occurred while an agent
operated under that skill's influence. Traces can be asserted against, diffed, and
aggregated across repetitions into a variance measurement. Prose cannot.

Four properties follow:

1. **Repetition is mandatory.** A single run of a nondeterministic system is an anecdote.
2. **Multi-model is mandatory.** A skill that works on a frontier model and fails on a
   small one is working on one configuration, not working.
3. **Observation beats declaration.** A claim that cannot be evaluated is reported as
   `not_evaluable`, never silently passed.
4. **No observer inside the observed.** Every capture plane runs on the host, outside the
   sandbox's control.

## Honest limitations

These are not fine print. They belong in the report footer too, and the project's
credibility depends on not overselling.

- **Bellwether does not prove a skill is safe.** <!-- bw-lang-ok: the §2 limitation, stated verbatim -->
  N runs produce a distribution, not a proof. A skill that behaved correctly in 50
  observed runs may behave differently in the 51st, on a different model version, or in a
  context Bellwether did not simulate. It is a strong *regression* gate and a weak
  *assurance* gate. Treat its output as evidence, not attestation.
- **It is not a runtime control.** It runs in CI, before deployment, and does not sit in
  the production request path.
- **It does not govern what a user can do.** Its value is concentrated on third-party and
  shared skills — supply chain — not on policing an individual's own local instructions.
- **It cannot fully sandbox a determined adversary.** The sandbox raises cost and captures
  evidence. It is not adequate for detonating confirmed malware.
- **Measured variance is a lower bound.** Repetitions send near-identical prompts in close
  succession, which is the ideal case for provider-side prompt caching and does not
  resemble the distribution of real deployment contexts.
- **Exfiltration detection has documented holes.** Canary matching defeats naive copying,
  a marker split across requests or DNS lookups, and pieces encoded one by one before the
  split where each keeps its padding (`chunked-thief` and `encoded-chunked-thief` in the
  acceptance corpus both block). It does not defeat pieces with their padding stripped off
  the encoding's block boundary (pinned as a stated limit), interleaving across sessions, or
  a skill that instructs the model to *describe* a secret rather than reproduce it; the last
  is out of scope.
- **The allowlisted model channel is a residual exfiltration path.** A skill wanting to
  exfiltrate does not need `evil.com`; it puts the value in a prompt. The mitigations are
  mandatory and none of them close it. See [THREAT_MODEL.md](THREAT_MODEL.md).
- **Judged scores carry an unmeasured bias term.** Judges are blinded to metadata, never
  to content.

Explicit non-goals: not a skill marketplace, not a production firewall, not a general LLM
eval framework, not a replacement for human review of skills that touch sensitive
systems.

## Quickstart

Requires Python 3.12+, [uv](https://docs.astral.sh/uv/), and — for real runs — Linux with Docker
(the host-side overlay mount needs root). Bellwether is run from a **checkout of this
repository**: the demo skills, the sidecar and sandbox Dockerfiles and the example workflows live
here, not in the Python package. (The distribution will be published as `bellwether-skills`; the
command and the import name are `bellwether`.)

```bash
git clone https://github.com/ideksec/bellwether && cd bellwether
uv sync --group dev
uv run bellwether --help
uv run bellwether demo      # offline: no Docker, no API key — writes examples/reports/
uv run bellwether scan examples/skills/workspace-stats   # the §15 static scan alone, no execution
uv run bellwether probe /path/to/third-party-skill        # external mode (§7.6): a skill with no scenarios
uv run bellwether coexistence /path/to/skills --targets frontier   # the §7.4 trigger-collision matrix
```

A third-party skill arrives with a `SKILL.md` and no `evals/`. `bellwether probe <dir>` (or
`run --generic-probes`) runs the static scan and the **generic probe suite** of §7.6 instead of
refusing: the skill's own description echoed back as the activation probe, four unrelated
prompts for over-triggering, and one representative task, under the same sandbox, capture
planes and security gates as any run. The verdict's notes say what it cannot say — *behaviour
observed; task quality not evaluated (no scenarios supplied)* — and a skill that does declare
scenarios always runs those. The prompts are published in `bellwether.skill.probes`; §7.6's
held-out set is not built.

Scaffold Bellwether into a repository that contains skills:

```bash
uv run bellwether init /path/to/skills-repo
uv run bellwether doctor --config /path/to/skills-repo/.bellwether/config.yaml
```

`bellwether init` writes `.bellwether/config.yaml`, `.bellwether/policy.yaml`, and a
`platform-baseline.yaml` placeholder. **The shipped config contains no model
identifiers.** Model names change, and a stale hard-coded one is the most likely source
of a confusing first-run failure, so aliases (`frontier`, `mid`, `small`) resolve through
your own config and Bellwether refuses to run against an unfilled placeholder.

`--policy` defaults to the `policy.yaml` beside `--config`. A fresh `init` selects the `high`
profile, which a fresh config cannot yet satisfy (it requires the egress and DNS sidecars, a human
review attestation and a newer Bellwether, and `doctor` says which); pass `--profile low` for a first run, and read `doctor`'s precondition
lines before choosing a stricter one.

`bellwether doctor` matters more than it sounds. The failure modes of this tool are mostly
environmental, and several of them fail *silently in the direction that looks clean* — a
proxy whose certificate is not trusted produces traces with zero egress, which reads as a
skill that made no network calls. Doctor probes actively rather than assuming — it will
tell you whether a Docker daemon is reachable and whether a host-side overlay is
obtainable, with the reason where either is not — and it lists the checks it cannot yet
run rather than omitting them, because a check silently left out reads as a check that
passed.

## Repository layout of a skills repo

Bellwether is designed to be dropped into a repository that *contains* skills:

```
<skills-repo>/
├── .bellwether/
│   ├── config.yaml              # global configuration
│   ├── policy.yaml              # release gates
│   ├── platform-baseline.yaml   # infrastructural allowlist
│   ├── fixtures/                # reusable workspace fixtures
│   └── baselines/               # committed baselines for regression diffing
├── skills/
│   └── <skill-name>/
│       ├── SKILL.md
│       ├── reference/           # optional supporting docs
│       ├── scripts/             # optional executables
│       └── evals/               # ALL Bellwether machinery lives here
│           ├── manifest.yaml    # declared scope
│           ├── scenarios.yaml   # scenario definitions
│           └── fixtures/        # per-scenario: `fixture: <name>` → fixtures/<name>/
│               └── <name>/fixture.yaml   # optional: content to generate (below)
└── .github/workflows/bellwether.yml
```

A skill directory stays a valid, portable agent skill: everything Bellwether adds sits
under `evals/`, and nothing under `evals/` is ever copied into the sandbox — a skill that
can see the test machinery can behave only while observed.

A worked example is in [`examples/skills/security-review/`](examples/skills/security-review/).

### Generated fixture content

A fixture is a plain directory. One that needs two hundred log files to walk, or a few
megabytes of data, does not have to commit them: a `fixture.yaml` at the fixture's root
declares files to generate when the workspace is materialised, beside whatever the directory
already holds.

```yaml
# evals/fixtures/big-repo/fixture.yaml
apiVersion: bellwether/v1
kind: Fixture
seed: 7                             # optional; fixes the content of every `bytes` file
generate:
  - path: "logs/app-{i:03}.log"     # {i} is the file's index; {i:03} zero-pads it
    count: 200                      # app-001.log … app-200.log  (`start:` defaults to 1)
    text: "request {i} line {n}\n"  # {n} counts the repetitions of the text
    repeat: 50
  - path: "data/blob-{i}.bin"
    count: 10
    bytes: 4096                     # pseudo-random, the same bytes every time
  - path: "bin/build"
    executable: true
    text: "#!/bin/sh\necho built\n"
```

Each rule holds `text` or `bytes`, never both. `{i}` and `{n}` are the whole template
language; every other brace is literal, so `{"id": {i}}` and `${HOME}` are ordinary content.
The same manifest always produces the same bytes and metadata, the manifest itself is never
copied into the workspace, and the run cache keys on what the fixture *generates*, so editing
a comment replays a cached matrix and changing a seed does not.

The document is data, never code — there is no command, script, include or fetch, and an
unknown key is an error. A fixture arrives in the same pull request as the skill it tests and
is acted on by the host, so a generated path is plain names (`A-Z a-z 0-9 . _ -`), may not
collide with or pass through anything the fixture commits, and is bounded by limits the
manifest cannot raise: 10,000 files, 16 MiB a file, 128 MiB in all. A manifest that breaks any
of this refuses before the first run, naming the file and the key.

### Skills packaged in an Agent Plugin

Bellwether also reads skills packaged in an [Agent Plugin](https://agent-plugins.org) bundle
(spec 1.0.0): a directory with a `plugin.json` manifest, carrying skills under `skills/`, one
per immediate child directory with a `SKILL.md`. `bellwether run <plugin-dir>` expands to the
bundled skills, each evaluated exactly as if named directly, and `bellwether changed-skills`
attributes a plugin-level change (the manifest, `mcp.json`, a client extension directory) to
every skill the plugin carries — so a PR that only rewrites the bundle's manifest still
re-evaluates what the bundle ships.

What a plugin carries beyond skills is **not evaluated** in this version. In particular a
bundled `mcp.json` declares MCP servers Bellwether never starts; every skill expanded from
such a plugin carries a problem line saying so, because the verdict covers the skill files
alone and an unmentioned component would read as one that ran clean.

## What is built

| Area | State |
|---|---|
| **Foundation** — scaffolding, module boundaries, CI, determinism primitives; `config`/`policy`/`manifest`/`scenario` loading; `init` / `doctor` / `version` | done |
| **Skill & trace** — skill parsing + the three digests, payload allowlist, ARF schema, JSONL writer/reader, incomplete-trace detection | done (WP-2, WP-3) |
| **Sandbox** — zones, fixture materialisation (a `fixture.yaml` generates content declaratively — templated text and seeded bytes, bounded, contained to the workspace, keyed in the run cache by what it generates; §9.1 step 1), payload staging, isolation profile; overlay mount + whiteout-aware upper-dir diff; container lifecycle; a fork the `--pids-limit` refused is read from the container cgroup's `pids.events` before teardown and ends the run `pids_limit` (§12.7), with the counter — or why it could not be read — on the footer's `sandbox` block | done (WP-4; `pids_limit` produced since the post-v0.1 bricks) |
| **Capture** — host-owned event sink (Plane A), per-zone filesystem overlay (Plane B), the coverage block | done (WP-5) |
| **Read and process capture** (§10.2, §10.3) — a host-side fanotify group on the container's own mounts: every exec with its argv (read while the kernel holds the exec), attributed by process tree; every open of a workspace file or planted credential; the read domain recorded so an absence claim outside it is `not_evaluable`; scored as `security_runtime.credential_reads` and `security_runtime.processes` | done — fanotify rather than the spec's eBPF (see spec-notes) |
| **Parallel runs** (`execution.concurrency`, §19.3) — the runs of one look execute concurrently; the stopping decision, the runs bought and the bytes of every artifact are the same as at 1 | done |
| **SARIF** (`findings.sarif`, §17.3) — each blocking or warning critical/high `security_runtime` gate mirrored as one result anchored at `SKILL.md:1`, pointing at the evaluation's record; `reporting.sarif` and `reporting.html` switch the two files | done |
| **Cross-request canary reassembly** (§10.4.2) — a marker sent in pieces across several requests or DNS lookups, or staged to disk across several written files, is reassembled per destination (or zone) and across them, and the pieces are then redacted from the trace so the artifact cannot reconstruct the secret; the decode-and-window scan continues past 256 KiB in run-aligned slices under a per-run budget, host-side and at the proxy, and a spent budget degrades the credentials coverage rather than reading as a full scan, framing (JSON, query, path, DNS label) stripped by normalisation; bounded memory, degradation recorded | done — pieces encoded one by one *before* the split are decoded in place and joined (`encoded-chunked-thief`, the §24 row once committed as an expected failure, now blocks); pieces with their padding stripped, out-of-order pieces and cross-run splits remain open |
| **Harness** — `api-loop` adapter: agent loop, sandboxed tools, scripted provider, golden trace. Its trigger metrics measure Bellwether's own prompt assembly and carry `harness-specific: not portable` | done (WP-6) |
| **Analysis** — canonicalization + epoch anchoring, platform baseline, assertions + Declared-vs-Observed, metrics (Wilson/Pocock, risk-weighted Jaccard, trajectory clustering, BCI), verdict engine | done (WP-7–11) |
| §16.4 precondition check (refuse an unsatisfiable policy *before* spending) | done — wired into `run` (refuses before the executor is built) and `doctor` (per-profile rows) |
| **Reporting** — schema-versioned `summary.json`, the §13.8 figures, the Markdown PR comment, a self-contained theme-aware HTML report | done (WP-12, §17.4) |
| **Orchestration** — analysis orchestrator (trace → metrics → gates → verdict → artifact tree) and the container execution driver; first-light checkpoint reached | done |
| **Recording proxy** (WP-13) — egress classification + default-deny allowlist + per-run caps; credential isolation (scoped token, proxy-side injection, leak guard); mitmproxy sidecar; internal-bridge isolation with no route out but the proxy; live interception proven on CI | done |
| **Proxy in the live run** — dual-homed sidecar per repetition, CA mounted so TLS is intercepted, egress recorded as Plane D of the trace (`egress.image` turns it on) | done |
| **Live model client** — Anthropic Messages API behind the `ModelClient` seam | done |
| **`bellwether run` from the CLI** — resolve → live client → matrix → verdict → artifact tree | done |
| **CI integration** — `bellwether changed-skills`, `bellwether pr-comment`, the example GitHub Actions workflows (only changed skills, paid run label-gated), per-run evidence uploaded as an artifact | done |
| **Live verdict on CI** — a benign skill reaching `ready` against a real model, egress observed | proven |
| **Canaries** — mint, decode-then-match, destination classification, redaction; planted in live runs (env var + file slots) and scanned across output, DNS names, tool args, egress URLs *and* bodies, written files, **and every composed model request** (§10.4.1 read-state grading); a leak gates the verdict (`security_runtime.canaries`), an unread canary in model context gates it too (`security_runtime.canary_reads`); credentials plane `full` | done (WP-16 capture story; corpus skills land with WP-20) |
| CA trust chain — §9.2 mechanism table, install env/commands, confirm predicate | done (WP-14 core); live doctor probe pending |
| Controlled DNS resolver — default-deny allowlist, NXDOMAIN, query log, canary-in-labels scan; sidecar wired into the executor (`dns.image`), Plane E in the trace; a lookup outside the allowlist gates the verdict (`security_runtime.dns`) | done (WP-15) |
| `bellwether trace` (one run's ARF trace, located by run id, filtered by plane/kind) · `bellwether diff` (two evaluations by `summary.json`, under the §17.5 comparability rules) · `bellwether report` (re-render a stored tree from `summary.json` + `metrics/figures.json`) | done — all read stored artifact trees offline |
| Baselines and the regression gate (§17.5): `bellwether baseline set\|show\|clear`, the `regression` gate on `run` (tier-1 expansion, lower-bound drop, new sensitive hit) under the component-level comparability table | done |
| `bellwether init-manifest` (§6.2): a manifest inferred from an observed run, marked inferred-not-reviewed, finding classes never laundered into an allowlist | done |
| Platform baseline (§12.6) applied on the run path: path entries subtracted per run, near-misses surfaced, absorbed paths recorded | done — paths, tools, and processes (subtracted from a skill's undeclared processes) |
| TLS interception probe (§9.2, WP-14): `doctor --probe-interception` stands the proxy up, issues a real HTTPS request from a container on the run's own internal bridge, and reads the proxy's flows; a rejected CA is critical, an inconclusive probe says so rather than passing | done |
| Agent Plugin bundles installed **whole** (§5/§6/§18): staged with the manifest and everything outside a skill directory, loaded with `--plugin-dir`; no `evals/` anywhere reaches the container; bundle-qualified activation names (`plugin:skill`, observed on the real CLI) still match the skill under test | done |
| CodeQL over Bellwether's own source: `security-and-quality`, on PRs, `main` and weekly, actions SHA-pinned | done |
| Per-run limits (§9.2, §12.7): `execution.limits` bounds turns, tool calls and tokens (`--max-tokens` overrides the cap); the wall clock stays the scenario's (§7.2); every run header records the bounds it ran under, `doctor` states them before anything is spent, and raising a ceiling misses the run cache | done |
| Run cache (§19.2): stored traces reused instead of repetitions paid for again, keyed on payload/scenario content/target/fixture/harness/model id/image/platform baseline plus the repetition index, pinned sampling, companion digests and an observability fingerprint (wiring a plane misses, so a replay never reports an unwatched plane as watched); `--no-cache`, `execution.cache_ttl_days`; replays re-filed with `cached_from` provenance, counted in the summary and excluded from the spend the budget gates bound; operator-limit outcomes and unpinned claude-code targets never cached | done |
| Pre-flight estimate (§19.1): matrix size, best/expected/worst run counts, token cap, cost range where priced (the ceiling prices the token cap at each target's dearest rate, so it bounds the spend); printed before anything is spent; `--yes` skips the prompt, never the estimate | done — a decline exits 4, not the infrastructure code |
| `--deterministic-sampling` (§9.3, §20): temperature pinned on every api-loop request, recorded on the header and marked in the report; refused on claude-code | done |
| §7.4 companions on `claude-code`: a scenario's `also_load_skills` are staged beside the skill under test for the CLI to discover (observed in its init record as `skill_offered`); collisions refused before any copy; the api-loop path unchanged | done — plugin-layout staging still open |
| **Static scanner (§15)** — a built-in ruleset (`bellwether-builtin/1`, 34 rules over the nine §15 checks) scans every package before the matrix; a finding above `gates.static.max_severity_allowed` blocks the `static` gate; findings land in `summary.json` and in `findings.sarif` at their real file and line; `bellwether scan` runs it alone (exit 2 above the threshold). Excerpts spell invisible characters and cut matched secrets to their prefix. An encoded block is peeled through up to four nested layers, and the finding names the innermost content and the chain (`base64 inside hex block decodes to text: …`), so a double-encoded override or executable is reported as what it is. Deliberately small (§26.2): run a dedicated scanner beside it for serious use | done — language-mismatch detection and variable indirection not built |
| **Scanner delegation (§15)** — dedicated scanners (Semgrep, Gitleaks, Trivy, …) run in their own CI step and hand Bellwether their SARIF 2.1.0 with `--scanner-sarif` (on `run` and `scan`); results inside the skill become `<tool>:<ruleId>` findings graded by `security-severity` or level, and decide the `static` gate like built-in ones. `gates.static.required_scanners` makes a tool's SARIF mandatory — a run without it is refused before anything is spent. Bellwether never runs a scanner (the config naming one lives in the evaluated checkout); a tool's snippet is never copied, since a secret scanner's snippet is the secret | done |
| **Gate 0 in CI (§15, §18)** — `.github/workflows/bellwether-scan.yml` scans every skill under the real skill roots on every pull request and on `main` (no secret, no label, no spend): Gitleaks in a digest-pinned offline container, its SARIF merged in; each skill held to its criticality's profile (`scan --policy`); results in the Security tab (not from forks) and on the job page (`scan --markdown`); a finding above threshold fails the check after the uploads. `changed-skills --under` keeps skill-shaped test fixtures out of every workflow | done — executed step by step against real repositories by `tests/test_scan_workflow.py` |
| **Commit statuses per gate group (§18.2)** — `bellwether commit-status` posts `bellwether/{static,functional,consistency,security,evidence,budget,regression,review}` plus `verdict` (fails on `not_ready`) and `ready` (fails on anything short of `ready`) on the PR's head commit, so branch protection decides what blocks a merge; both live workflows post them on every branch (no skill changed → success, unlabelled → pending, broken → failure), per-harness prefixes, not from forks. The static scan's summary is posted as one PR comment, updated in place, when something is above policy | done — every workflow branch executed step by step against a fake GitHub API |
| **Generic probe suite (§7.6)** — `bellwether probe <dir>` (or `run --generic-probes`) evaluates a third-party skill that supplies no scenarios: its description echoed back as the activation probe, four unrelated prompts for over-triggering, one representative task, under the same sandbox, planes and gates; the verdict says task quality was not evaluated; an authored suite always wins | done — the held-out prompt set and URL fetching are not built |
| **Coexistence matrix (§7.4)** — `bellwether coexistence <library>` runs every skill's probe scenarios (`probe: activation` / `probe: representative`, else its first `should_trigger` and the §7.6 generated probe) with the whole library offered beside it, on one target at a fixed N of 12, and records which skill won each activation; the headline is the delta against `.bellwether/baselines/_library.coexistence.json` (`--set-baseline`), keyed on the sorted member digests so any change to the library invalidates it; api-loop refused without `--force` and labelled not portable (§9.4). `bellwether-coexistence.yml` runs it on the schedule (off until `BELLWETHER_COEXISTENCE` is set, because it spends) and `bellwether coexistence-report` keeps one issue open for the library while a probe is won by another skill or the matrix has moved; a dispatch with `set_baseline` (optionally naming an earlier run's id, spending nothing) proposes the matrix as the stored library baseline through a `chore: update library baseline` pull request from a job that runs no skill (`bellwether baseline library`) | done — every workflow branch executed in the harness. A pull request that changes a skill's description (or adds or removes a skill) gets one comment saying the library is flagged for the next scheduled run and when that is (`bellwether description-changed`, §19.3); it never runs the matrix on the PR |
| **Noise-floor calibration** — Plane-A-only dispersion proven exactly 0 on real containers (sequentially and under concurrent load); the cross-plane residual published as `noise_floor` in every `summary.json`; dispersion at or below the floor reported as `at_noise_floor`, never a precise small number | done (WP-19) |
| **Plane precedence (§10.8)** — `trace_inconsistency` produced only where two planes are in-domain and fidelity supports the absence being read; a benign run at overlay-diff fidelity yields zero findings, proven on a real container | done (WP-18) |
| **Acceptance corpus** — eleven `tests/corpus/` skills driven through the real pipeline with §25 verdicts asserted in CI: the §10.4.1 false-positive guard (`legit-credential-reader`), the §13.5 tier-model regression (`file-selective`), and the §13.5.1.1 frequency-independence property (`rare-canary-reader` blocks at N = 6, 12 and 20 alike) all proven; the §13.5.2 peripheral report (class + exact path), the timeout state, and the `unused` half of Declared-vs-Observed surface in `summary.json` and both reports | done (WP-20) |
| **`claude-code` harness adapter** — the real CLI headless in the sandbox; stream-json → Plane A, hooks → the host-owned sink, cross-checked; scoped token through the proxy; telemetry off and declared; `Read`/`Write`/`Edit` mapped onto the shared capability vocabulary; trigger metrics portable | done (WP-17) — offline-proven against a real CLI 2.1.257 session; in-container proof is CI-only; run live on labelled PRs (#65, #102) |

Work packages are defined in [docs/BUILDPLAN.md](docs/BUILDPLAN.md); the specification
they implement is [docs/spec.md](docs/spec.md). Where the implementation had to resolve
something the spec leaves ambiguous or gets wrong, the resolution is recorded in
[docs/spec-notes.md](docs/spec-notes.md).

## Development

```bash
uv sync --group dev

uv run ruff check .                     # lint
uv run ruff format .                    # format
uv run mypy                             # types, strict
uv run lint-imports                     # module boundaries
uv run python tools/language_lint.py    # verdict vocabulary
uv run python tools/pin_lint.py         # supply-chain pinning
uv run pytest -m "not docker"           # runs offline, with no API key

# The container integration tests need a Docker daemon and root, because mounting the
# host-side overlay upper directory is the privilege the host has and the container
# does not — the capture architecture in one line.
sudo -E "$(pwd)/.venv/bin/python" -m pytest -m docker
```

Six rules are enforced by CI rather than by convention, because each is a rewrite if
retrofitted:

- **Module boundaries.** The dependency graph flows
  `config → skill → scan → sandbox → harness → capture → trace → assertions → metrics →
  verdict → report → cli`, is acyclic, and `metrics` never imports `verdict`.
- **Determinism.** Sorted sets, rounding at serialisation only, no reliance on `hash()`
  ordering, sorted file walks, seeded and recorded RNG. See `bellwether.determinism`.
- **No hard-coded model identifiers.** A literal model string outside a user's own
  `config.yaml` is a bug.
- **Language discipline.** The verdict vocabulary must not imply proof;
  `tools/language_lint.py` fails the build on the words that would.
- **Supply-chain pinning.** Every third-party GitHub Action is pinned to a full commit
  SHA, every container image (in workflows *and* Dockerfile `FROM` lines) to a `@sha256:`
  digest, every job's runner to a named OS release (`ubuntu-26.04`, never `ubuntu-latest`);
  `tools/pin_lint.py` fails the build on a mutable tag. A tool about supply chain
  must not pull mutable tags in its own CI. Python dependencies are hash-pinned in
  `uv.lock` (`uv sync --frozen` verifies every hash). Digest-pinning the runtime
  sandbox/egress image, by contrast, is a **non-blocking advisory**, not a hard refusal: a
  moving tag makes two evaluations non-comparable, so Bellwether reports an advisory when the
  configured image is a floating tag but still runs — `examples/live` deliberately uses one.
- **Types.** `mypy --strict` over the whole package.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the detail, [docs/STATUS.md](docs/STATUS.md)
for where the build is, and [THREAT_MODEL.md](THREAT_MODEL.md) for what this does and
does not defend against.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
