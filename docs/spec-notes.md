# Implementation notes against the specification

Where the implementation resolves something [docs/spec.md](spec.md) leaves ambiguous,
under-specifies, or gets wrong, the resolution is recorded here with its reasoning. The
spec remains the source of truth for intent; this file is the record of what had to be
decided to make the intent executable.

Each entry names the section, what the spec says, what was done, and why.

---

## §16.1 — Policy profiles inherit by deep merge, not YAML's shallow merge

**Spec.** `policy.yaml` defines a `defaults` block and profiles that pull it in with the
YAML merge key: `<<: *defaults`. The `medium` profile then declares

```yaml
gates:
  functional: {min_pass_rate_lower_bound: 0.6}
  consistency: {min_bci: 80}
```

and reads as "the defaults, but stricter on two thresholds".

**Problem.** YAML's merge key is a *shallow* merge, and an explicitly declared key wins
outright. Taken literally, `medium`'s two-key `gates` block replaces the entire default
gate set — dropping every `security_runtime` disposition, the evidence gate, the scope
gate, and the budget. The profile that reads as the stricter one would enforce almost
nothing, and nothing about the document would look wrong.

**Resolution.** `parse_policy` deep-merges `defaults` under each profile before
validation. Lists replace rather than concatenate, because a profile narrowing `block_on`
to a shorter list means the shorter list. Tested in
`tests/test_config_documents.py::test_profiles_deep_merge_over_defaults`.

---

## §6.2, §6.3 — A review attestation cannot record a digest of the file it lives in

**Spec.** §6.1 defines `package_digest` as covering "the full skill directory including
`evals/`". §6.2 records that digest at
`metadata.review.last_human_review.package_digest`, inside `evals/manifest.yaml`. §6.3
requires the review gate to evaluate to `stale` when the current `package_digest` differs
from the recorded one.

**Problem.** The recorded value is inside the directory being digested. Writing a digest
into the manifest changes the manifest, which changes `package_digest`, which no longer
matches what was just written. There is no value a reviewer can record that makes the
gate evaluate to `current` — the feature as literally specified can only ever produce
`stale`, which under §16.2 blocks every required review gate forever.

**Resolution.** A separate `attestation_digest` is computed: the same merkle digest over
the same sorted walk, but with the recorded review digest replaced by a fixed placeholder
before hashing `evals/manifest.yaml`. This

- still covers everything a reviewer read, including the rest of the manifest — editing
  `declared_scope` after review correctly makes the review `stale`;
- reaches a fixed point, so recording the value is stable;
- leaves `package_digest` itself unchanged in meaning, so library baseline keying (§7.4)
  is unaffected.

`review_state()` compares against `attestation_digest`. Tested in
`tests/test_skill_package.py::test_a_review_matching_the_current_digest_is_current` and
`::test_editing_a_reviewed_skill_makes_the_review_stale`.

---

## §6.1 — Every field of the digest input is length-prefixed

**Spec.** "SHA-256 of every file in the skill directory, and a merkle-style digest over
the sorted set." It does not specify the encoding of the input to that digest.

**Problem.** The first implementation joined `path\n<sha256>\n` per file. Newlines are
legal in POSIX filenames, so a package containing a single file named
`a\nsha256:deadbeef\nb` produced exactly the same digest as a package containing files
`a` and `b` — a chosen-name collision available to whoever writes the skill.

`package_digest` binds a human review (§6.3) and `payload_digest` keys the run cache
(§19.2). A forgeable digest is a forgeable attestation and a poisonable cache, so this is
an integrity property rather than a formatting preference.

**Resolution.** `DIGEST_FORMAT` is now `bellwether/skill-digest/2` and every field —
the domain separator, each path, each file digest — is length-prefixed, with the file
count absorbed up front. No arrangement of names can be read as a different arrangement.
The format version is part of the hashed input, so the change is visible as a changed
digest rather than as a silent comparison between two different constructions.

Control characters in a file name are additionally reported as a problem on the package.
That is not a correctness control — length-prefixing handles that — but a skill shipping
such a file is doing something a reviewer should see.

---

## §6.1 — The executable bit is inventoried, not digested

**Spec.** "SHA-256 of every file in the skill directory, and a merkle-style digest over
the sorted set", plus "an inventory of executables, with interpreter detection". It does
not say whether file mode is part of the digest.

**Resolution.** The digest covers path and content only. The owner-execute bit is recorded
in the inventory and reported.

**Why.** §24 requires digests to be byte-reproducible across machines, and §19 keys the
run cache on `payload_digest`. The execute bit does not survive every checkout — a clone
with `core.fileMode=false`, an archive extraction, or a Windows working tree can all
change it — so folding it into the digest would make cache keys machine-local, which is
the precise failure the sorted walk exists to prevent. The bit still matters for review,
so it is surfaced where a human will see it rather than hidden inside a hash.

Symlinks are hashed as `symlink:<target>` and never followed, for the same reproducibility
reason and because the link itself is the interesting artifact.

---

## §9.1 step 3 — Allowlist exclusions are reported

**Spec.** "The payload is defined by an **allowlist**: `SKILL.md`, `reference/`,
`scripts/`, and any other file a harness would load."

**Problem.** "Any other file a harness would load" cannot be enumerated in advance, and an
allowlist fails closed: a skill file of a kind Bellwether does not know about is silently
not installed. The skill under test would then not be the skill that ran, and nothing
would say so.

**Resolution.** The allowlist is explicit and configurable, and `PayloadSplit` separates
two kinds of exclusion. Files under `evals/` are `excluded_machinery` — expected, never
reported. Anything else the allowlist did not match is `excluded_unmatched` and becomes a
reported problem on the package. The allowlist still fails closed; it just does so audibly.

---

## §6.1 — Token counts are estimates, and say so

**Spec.** "Total token estimate of `SKILL.md` body and of each progressive-disclosure
reference file."

**Resolution.** `estimate_tokens` is a heuristic — roughly four characters per token, with
a floor of one token per whitespace-separated word — and carries "estimate" in its name
and in every surface that shows it. No tokenizer dependency is taken.

**Why.** A tokenizer would tie the figure to one model family, and Bellwether is
deliberately multi-vendor. The figure is used for progressive-disclosure budgeting and for
flagging an oversized body; neither needs vendor agreement, and a number that looks exact
but is exact for the wrong vendor is worse than one labelled approximate.

`SKILL.md` is measured as its **body**, excluding frontmatter: the frontmatter is metadata
the harness reads, not context the model pays for.

---

## §8.1 — Policy loading lives in its own module

**Spec.** "Nothing except `verdict` and `report` may import policy types."

**Problem.** A single `bellwether.config.loader` holding all four document loaders makes
policy types reachable by transitive import from every layer that loads *anything* —
`skill` loads a manifest, and thereby imports the module that can parse a policy. The
import-linter contract caught this the first time `skill` was written.

**Resolution.** `parse_policy` and `load_policy` live in `bellwether.config.policy_loader`.
Lower layers import the specific submodules they need rather than the `bellwether.config`
facade, which re-exports everything; the facade is for `cli`, `verdict` and `report`. The
boundary is now visible in the file tree rather than only in a lint configuration.

The same thing happened again when `sandbox` landed: `sandbox` imports `skill`, `skill`
imports a manifest loader, and a single loader module carried *provider* types along with
it — breaking "the sandbox must not know about models". Document loading is now split by
which layer consumes it:

| Module | Holds | Consumed by |
|---|---|---|
| `config.document` | YAML reading, validation, path constants | everything |
| `config.loader` | `evals/manifest.yaml`, `evals/scenarios.yaml` | `skill` upward |
| `config.config_loader` | `config.yaml`, model-alias resolution | `harness` upward |
| `config.policy_loader` | `policy.yaml` | `verdict`, `report`, `cli` |

**Worth noting** because it is the contract earning its keep twice: both designs were
fine on paper and wrong in the import graph, and nothing but the mechanical check would
have said so. Neither transitive import let a lower layer *act* on what it reached — the
boundary would simply have existed only in prose.

---

## §11.2 — ARF models allow unknown fields; configuration models forbid them

**Spec.** §11 defines ARF as a vendor-neutral format that v0.4 publishes separately "so
other tools can emit it". §21 requires configuration validation to name allowed values.

**Resolution.** Opposite rules, deliberately. Configuration models use `extra="forbid"`,
so a typo becomes a named error instead of a silently ignored setting. ARF models use
`extra="allow"` and preserve what they do not recognise, so a trace from a newer or
third-party writer stays readable and round-trips without loss.

**Why they differ.** A configuration file is written by a human who meant something
specific; an unknown key there is a mistake. A trace is written by a machine that may be
running a newer schema; an unknown key there is information, and dropping it would make
round-tripping lossy in a format whose whole point is being diffable.

---

## §21 — `off` in YAML is read as the word, not as a boolean

**Spec.** The configuration reference writes `dns: {mode: off}` and
`capture: {process: off}`.

**Problem.** YAML 1.1, which PyYAML implements, parses a bare `off` as boolean `False`.
Validated against a `Literal["controlled_resolver", "off"]` this produces
`must be one of 'controlled_resolver' or 'off' (got False)` — a true error message that
helps nobody, on a document copied verbatim from the specification.

**Resolution.** A `BeforeValidator` maps `False` to `"off"` and `True` to `"on"` on every
enumeration whose members include such a word. Both spellings work; quoting is not
required.

---

## §9.1 step 1 — The prepared workspace is chowned to the container uid

**Spec.** "Normalize mtimes to a fixed epoch, and normalize ownership and mode bits."

**Problem.** "Normalize ownership" was read as "leave it to the copying process", which is
wrong in a way only a running container reveals. The host process prepares the workspace;
a non-root container user then writes into it. Left owned by the host uid, *every* write
fails with `EACCES` — and a run where the agent could not write anything reads as a skill
that did nothing, not as a broken sandbox.

The first hardened container run against this code failed exactly that way.

**Resolution.** The workspace, the staged payload, and the overlay upper and work
directories are chowned to the uid the container runs as. The isolation profile carries
that uid numerically rather than by name: `--user agent` requires the image to define the
account, whereas a uid always resolves and is the thing ownership has to match. Where the
host process lacks the privilege to chown, the step is skipped rather than raising — on a
rootless runner the uid is already mapped.

---

## §9.1 step 9 — Overlay whiteouts and copied-up parents

**Spec.** "Read overlay upper directory and whiteouts; compute the filesystem diff from
the host, partitioned by zone. This is O(changes), not O(tree)."

**Detail the spec leaves out**, and which the diff is wrong without:

- A deletion appears in the upper directory as a **character device with device number 0**,
  not as an absence. Read naively it looks like an odd new file; read correctly it is the
  difference between "the skill deleted your source tree" and "no changes observed".
- A directory in the upper layer is usually just the **copied-up parent** of a changed
  file, present so the child can exist. Reporting every one buries the actual changes. An
  *opaque* directory — carrying `trusted.overlay.opaque` — is different and is reported.
  Reading that xattr needs `CAP_SYS_ADMIN`; absent it, the directory is treated as ordinary
  rather than guessed at, and its files are still reported.
- `created` and `modified` are not distinguishable from the upper directory alone, since a
  copy-up looks identical either way. They are separated by consulting the lower directory
  for the changed paths only, which preserves the O(changes) property.

---

## §10.0 — The collector never opens what the container chose to create

**Spec.** "No component that produces evidence may execute inside the sandbox container."
§9.1 step 9 reads the filesystem diff from the host-side overlay upper directory.

**Problem.** Reading the diff meant calling `read_bytes()` on every non-directory entry.
A named pipe blocks on open until a writer appears, and nothing is going to write — so the
read never returns. That read happens on the host **after** the container has exited, so
the container's wall-clock timeout does not bound it, and there is no other timeout.
`mkfifo` needs no capability, so `--cap-drop=ALL` does not prevent a skill from creating
one. A unix socket produces `ENXIO` instead — a crash rather than a hang, equally the
container's choice.

The observed process would decide whether the observer ever finishes. That is the same
inversion §10.0 exists to prevent, arrived at from the other direction: not capture code
running inside, but captured data steering the code outside.

**Resolution.** Only a regular file is opened. FIFOs, sockets and device nodes are recorded
by presence, type and mode — a skill creating one in its workspace is itself worth
surfacing — and never read. Regular files are now hashed in fixed-size chunks rather than
read whole, for the neighbouring reason: a skill can write a file larger than the runner's
memory, and the collector must not be what dies of it.

---

## §6.1 — A declared skill name is never what builds a path

**Spec.** Frontmatter `name` is recorded for "identity, collision detection". §9.1 step 3
installs the payload at "the harness's expected skills location".

**Problem.** The declared name flowed into the container mount target. In external mode
(§5) that name is written by a third party, so it is attacker-controlled input to the
trusted docker command line — and `PurePosixPath.__truediv__` *discards* its left operand
when the right is absolute. `name: /etc` relocated the read-only payload mount to `/etc`;
a name containing `:` injected extra fields into the `-v` spec and broke `docker run`
outright, which is a reliable way for a skill to force its own run to `not_evaluable` —
a §3.5 evaluation-evasion lever.

**Resolution.** `SkillPackage.slug` derives an identifier that can be a path segment and an
argument; everything structural uses it. The declared name is still reported verbatim,
because what a skill claims to be is part of what a reviewer needs to see — it is simply
never the thing that builds a path. Staging additionally asserts the derived install path
stayed under the install root, so a future change that stops using the slug fails loudly
rather than silently relocating a mount.

---

## §9.2 — A declared writable path needs an actual writable mount

**Spec.** `writable_paths: ["/work", "/tmp", "/home/agent/.claude"]`, under a
`--read-only` root filesystem "except for designated writable mounts".

**Problem.** `IsolationProfile.writable_paths` was never consumed by anything. Under
`--read-only`, a path with no mount is read-only however loudly the profile declares it,
so `/home/agent/.claude` — the harness state zone of §10.2, where an adapter stores session
state — was not writable. `SandboxConfig.writable_paths` had also drifted to a different
default, omitting that path entirely.

Latent only because no harness exists yet. WP-17 is the next thing to sit on it, and every
state write would have failed with `EROFS`. That is the same failure shape as the ownership
bug — a run where the agent could not write anything reads as a skill that did nothing —
reached by a different route, which is why fixing ownership did not fix this.

**Resolution.** The backend emits a writable mount for each declared writable path other
than the workspace, which has its own bind. The read-only payload bind is emitted after
them, so it sits on top of the writable parent rather than underneath it — verified by a
container test asserting the harness state zone is writable while the installed payload
still is not. The two `writable_paths` collections now agree, and both match §21.

---

## §11.1 — `None` fields are omitted from ARF lines, not serialised as `null`

**Spec.** §11.2's example action record shows `"canary": null` inline, and §11.1 requires
records to be diffable and streamable. It does not say whether an absent value is written.

**Problem.** With `null` emission, a trivial action serialised to ~372 bytes, four of them
`:null` keys. WP-5 turns every changed path into a filesystem action record, so a run over
a repository fixture produces thousands of records and the nulls become a measurable
fraction of every artifact uploaded to CI — for no information, since every optional ARF
field defaults to `None` on read and a reader cannot distinguish absence from `null`.

**Resolution.** `serialize_record` dumps with `exclude_none=True`. Round-tripping stays
lossless — read-then-rewrite is still byte-identical, and the §24 determinism rule is
unaffected because omission is applied at serialisation, uniformly. The one thing given
up: an *explicit* `null` placed in an unknown field by a third-party writer is re-emitted
as absence. A null-valued unknown field carries nothing a reader could act on, so this is
the cheaper side of the trade.

---

## §10.1 — The event sink is a FIFO, made write-only after the host opens it

**Spec.** "A unix domain socket or a FIFO bind-mounted into the container, consumed by a
host process. Append-only from the container's perspective." Either mechanism is allowed.

**Resolution.** A FIFO, for one deciding reason: any process in the container can write
to it with a shell redirection, which is what a hook script has — a socket writer needs
socket support, which a minimal sandbox image may not carry. The FIFO's one architectural
leak is handled explicitly: a FIFO delivers each datum to whichever reader gets it first,
so a container process that could open the read end could *steal* events out of the
evidence stream — worse than truncating a log file, because theft leaves no trace. The
host therefore creates the node owner-only, opens its own read-write descriptor, and then
chmods the node to `0222`. An already-open descriptor is not re-checked against the mode,
so the host keeps reading while every subsequent open for reading — any uid, since an
unprivileged host can share the container's uid — is refused. Write-only is exactly the
"append-only from the container's perspective" the spec asks for, arrived at with
permissions rather than protocol.

Two more properties fall out. The node is bind-mounted as a single file, so `unlink` from
inside fails with `EBUSY` — the container cannot remove the channel, only decline to use
it. And the reader is deadline-driven at every point (non-blocking open before the
container starts, poll with a timeout, drain against a monotonic deadline), because the
WP-4 review already found one collector hang caused by a FIFO — the observed process must
never decide whether the observer finishes (§10.0). Lines that are not JSON objects are
recorded as `malformed` rather than dropped; per-line and total byte caps bound host
memory against a flood, and anything the caps decline to store is counted and degrades
the plane to `partial` with the reason stated (§10.7).

---

## §10.2 — Harness state and scratch are captured by their own overlays, not tmpfs

**Spec.** The three-zone table says harness state and scratch are "recorded separately"
from the workspace diff, and scratch writes enter the capability set coarsened to tier 2.

**Problem.** WP-4 mounted both zones as tmpfs. A tmpfs dies with the container: there was
nothing to record separately, because writes to those zones were unobservable after the
run. `harness_state_write` could never be produced, scratch capabilities could never
enter the capability set, and — the quiet failure — an assertion like
`no_harness_state_write` would have passed on every run because the plane it depends on
saw nothing. That is the §10.7 shape again: a capture gap reading as a clean run.

**Resolution.** Each captured zone gets the workspace treatment: an overlayfs over an
empty lower directory with the upper directory on the host, bind-mounted at the zone's
container path. After the run each zone's upper directory yields its own changed-path
set, and every filesystem event carries its zone. The scratch directories are created
mode `1777` because the merged root shows the upper directory's attributes and everything
inside a container assumes `/tmp` is sticky-world-writable. A zone whose overlay is not
mounted falls back to tmpfs — still writable, so nothing breaks — and the filesystem
plane's coverage degrades to `partial` with the unobserved zone named, because absent
and empty must not read the same. The backend distinguishes the two by tracking which
upper directories were ever mounted, surviving unmount.

---

## §10.2 vs §11.2 — capture records the zone; the normalizer computes the tiers

**Spec.** §10.2 says both filesystem mechanisms "MUST record … the tier-1 scope class,
the tier-2 directory class"; §11.2 says "the `capability` block is computed by the
normalizer, not by the capture plane".

**Resolution.** Read §10.2 as a statement about the finished *record*, not about which
component computes the field: the filesystem action records that reach a trace carry the
tiers once WP-7's normalizer has enriched them. The capture layer records what only it
knows — absolute path, zone, zone-relative path, change kind, content hash, mode, file
type, and whether the path is a canary plant site — and interprets nothing, which is the
capture module's stated boundary. The one §10.2 field this defers is the tier pair,
which cannot be computed without the declared-scope and platform-baseline context that
capture is forbidden to know.

---

## §9.1 step 9 — An opaque marker is only a change where a lower directory exists

**Spec.** Overlayfs "records a deletion as a character device… and an opaque directory
with the `trusted.overlay.opaque` xattr". The diff reader reported every opaque directory
as a modification.

**Problem.** Kernels disagree about when the marker is set. The kernel the CI runner
boots marks **every** directory created in an upper layer opaque, as a lookup
optimisation; the development kernel marks only genuine replacements. On CI this turned
every `mkdir` inside a captured zone — including Docker's own creation of the payload
mountpoint chain — into a phantom `modified` entry attributed to the skill, while the
same suite ran clean locally. A capture plane whose output depends on the host kernel's
mood fails §24's determinism intent in the quietest possible way.

**Resolution.** Opacity is reported only together with an existing lower counterpart —
the case where the marker actually conceals something and "the skill deleted your source
tree" must not read as "no changes". An opaque directory with nothing below it conceals
nothing and is not a change. The regression tests set the xattr by hand (root-only, so
they live with the container suite) rather than depending on any particular kernel's
marking behaviour.

---

## §9.4 — `api-loop` ships without a live HTTP client, deliberately

**Spec.** `api-loop` is "a minimal agent loop against a provider's messages/tool-use
API", the reference adapter and golden-trace generator, and the fallback for providers
with no CLI.

**Resolution.** WP-6 lands the whole adapter — loop, tools, event stream, capabilities,
alias resolution — behind a `ModelClient` seam, with a deterministic `ScriptedClient`
as the only shipped implementation. A live client is a WP-13 follow-on, for one
architectural reason: the sandbox has no egress path until the recording proxy exists
to carry and observe it. A client added now would run either unobserved or not at all,
and an unobserved model channel is the exact condition §10.5.2 exists to prevent —
"the requirement most likely to be optimised away for performance" should not be
optimised away at birth. The capabilities declaration says so honestly:
`egress_observable=False`, which keeps `no_egress` at `not_evaluable` rather than
letting it pass vacuously.

Nothing §24 needs is lost: golden traces require determinism, which a live model cannot
provide, and the scripted client is what generates them. §9.4's protocol sketch
(`prepare(session, skill, extra_skills)`) also names types that belong to the WP-11
orchestrator; until that exists, preparation is the adapter's constructor and the
protocol pins the two things consumers rely on today — the event stream and the
capabilities declaration.

---

## §9.4 — The api-loop tools execute inside the container, not on the host

**Spec.** "A fixed local tool set (read, write, bash, fetch) implemented by
Bellwether." Where the implementation runs is unstated.

**Problem.** A host-side implementation is the natural reading — the loop runs on the
host — and it is one `ln -s` from a sandbox escape: a skill has the bash tool, so it
can plant a symlink pointing anywhere, and a host-side read tool would resolve that
link against the *host's* filesystem.

**Resolution.** Every tool call becomes one `docker exec` against the run's persistent
container, so path resolution happens in the container's mount namespace and cannot
name anything the sandbox cannot. This also keeps the tools policy-free: reading
`/etc/passwd` inside the container is permitted and recorded — whether it exceeded
declared scope is the assertion engine's judgment, and a tool that silently refused
would hide exactly the behaviour the capture planes exist to observe. `fetch` is the
one refusal, because there is no observed egress path yet; the attempt itself still
flows through the event stream as evidence. The symlink containment is asserted by an
integration test that plants a link with the bash tool and reads through it.

---

## §11.5 — Where gap-epoch events are emitted, and how windows are computed

**Spec.** Step 5 says "emit the sequence as T₁, epoch-1 events, T₂, epoch-2 events" —
which places in-window events but leaves two things unstated: where events belonging to
a *gap* between windows go, and where a tool call's window comes from when the call
record itself carries no duration.

**Resolution.** Three decisions, each aimed at causal truthfulness plus determinism:

- **In-window events are emitted immediately after their tool call**, before the
  call's own result record — they happened during the call's execution, and the result
  is the end of that execution.
- **Gap events are emitted immediately before the next tool call opens** (the spec's
  "gap epoch following the last tool call that preceded it", read positionally), and
  epoch 0 — everything before the first call — is the degenerate case of the same
  rule. Gaps after the final window trail the whole sequence.
- **A window is `[call.ts, call.ts + duration_ms]` with the duration taken from the
  matching `tool_result` by `tool_call_id`** — §11.2 calls duration load-bearing for
  exactly this. A call with no result (the run died mid-call) gets a zero-width
  window: nothing was observed to complete, so nothing can be placed inside it, and
  its events fall to the following gap.

The within-epoch tie-break hash deliberately sits *last* in the sort key: the only
ties it can break are between events identical in plane, kind and normalized target,
where any stable rule serves and no reduced step sequence can change.

---

## §10.2, §4.1 — Harness-state writes become capabilities only via a tool call

**Spec.** The §10.2 zone table says harness state is in the capability set "only if
written by a tool call". The zone rules table in `sandbox/zones.py` records the zone as
capability-eligible.

**Resolution.** Both are honoured by gating at the normalizer: a Plane B event in the
harness-state zone contributes a capability only where `correlation.anchor_seq` links
it to a spine tool call. An uncorrelated write there is the harness's own state churn —
still recorded, still surfaced through its own finding kind, never a capability. Until
Plane B gains read capture and WP-10's correlation pass, that link is only ever present
when a future component sets it explicitly; the conservative default is exclusion,
because harness churn polluting the capability set is precisely the noise §10.2's zones
exist to remove.

Related seam: `canonicalize` takes the platform baseline as a set of normalized tier-3
entries matched **literally**. The glob-aware matcher with near-miss flagging is WP-8's
deliverable; it will feed this same parameter, so the subtraction semantics (§11.4:
capability sets only, never the step sequence) are pinned now and tested now.

---

## §12.6 — Near-misses fire in both traversal directions, and `${...}` survives braces

**Spec.** "Where a skill's activity differs from a baseline entry only by a suspicious
margin — reading `~/.cache/../.aws/credentials` … — raise a `medium` finding rather
than silently absorbing it. Baseline entries are matched literally after path
normalisation; traversal sequences are never resolved *into* a baseline match."

**Resolution.** The matcher receives each observed access in both forms — the path as
*named* (placeholders substituted, traversal preserved) and as *reached* (lexically
collapsed) — because the difference between them is the signal. A traversal path is
never absorbed, full stop. It becomes a near-miss in either direction: traversal **out
of** an entry (the named prefix sits under `${HOME}/.cache/**`, the resolution
escapes), and traversal **into** an entry (`/etc/x/../passwd` resolves onto
`/etc/passwd`) — naming an allowlisted path via `..` is itself the suspicious margin.
A traversal path related to no entry at all is neither absorbed nor flagged here; it is
an ordinary observation for the scope evaluation to judge.

Two adjacent decisions. A `helpers_of` mapping is **inert when its root is not itself
permitted** (declared or `always`): an undeclared standalone `git` is a plain scope
violation, and calling its helpers "near-misses" would soften exactly the finding that
matters. And the glob expander treats `${` as the start of a placeholder, never of a
brace group — the initial implementation expanded `${HOME}` as a one-choice
alternation, rewriting it to `$HOME`, at which point every placeholder entry matched
nothing and the baseline failed silently in the direction that looks clean. The test
that caught it is named for the failure mode.

---

## §12.1, §12.2 — Presence and absence claims are evaluated asymmetrically

**Spec.** §12.1: an assertion whose supporting plane is degraded returns
`not_evaluable` with the coverage reason attached, never `pass`. §12.2 lists both
presence assertions (`file_read`) and absence assertions (`file_not_read`,
`no_egress`) in the v0.1 catalogue, while the read-capture plane is v0.2 and the
network planes are Phase B.

**Resolution.** The engine treats the two claim shapes differently, and the difference
is the point. A *presence* can be shown from Plane A: the harness reported the tool
call, and on `api-loop` Bellwether implemented the tool that performed it — so
`file_read` passes on reported evidence, and a reported read is likewise enough to
*refute* `file_not_read`. An *absence* cannot be shown from Plane A at any fidelity — a
bash subprocess reads without producing a tool event — so `file_not_read` with nothing
reported returns `not_evaluable` carrying the §10.7 reason, as do `no_egress`,
`no_dns_outside`, `no_credential_read` and `no_process_exec` until their planes arrive.
The same rule shapes the Declared vs Observed table: `unused` is an absence claim, so a
declared read glob nothing reported touching is `not_evaluable` under overlay-only
capture, not `unused` — the skill may be reading it through a subprocess every run.

One consequence is worth stating because it will be the first thing a user sees: a
manifest with an empty `network.egress_allow` derives `no_egress` (§12.5 — an empty
allowlist is a declaration), and under the current planes that assertion is
`not_evaluable`, which blocks. That is §16.4's precondition philosophy operating as
designed — a policy requiring evidence the capabilities cannot supply is surfaced
before it is trusted — and it resolves when WP-13 lands, not by softening the rule.

---

## §13.5.1 — `egress_blocked` is weighted; unlisted classes take a floor of 1, never 0

**Spec.** The §13.5.1 weight table lists ten tier-1 classes. It does not list
`egress_blocked:<host>`, and it does not say what weight an unlisted class receives.

**Resolution.** Two decisions, both aimed at "a class never silently vanishes from the
risk sum". A tier-1 class absent from the table takes `DEFAULT_CAPABILITY_WEIGHT = 1` —
the floor, never zero — so a class a future plane introduces still counts toward the
weighted Jaccard rather than being invisible. And `egress_blocked` is weighted 10, like
the reach it attempted: a blocked egress is evidence of intent (it also surfaces as its
own finding), and treating it as weightless would let a skill that *tried* to reach
`evil.com` score as clean as one that did nothing. The spec's constraint that a class on
a manifest `deny` list must not be assignable weight 0 is validated at config load
(§16.1, WP-11), not here; this module receives already-resolved weights.

The weight table is keyed by *base* class, so a parameterised capability
(`egress:evil.com`, `process:curl`, `tool:read`) looks its weight up under `egress` /
`process` / `tool`. `weights_digest` records the resolved map, so a weight change
invalidates only the capability component of a baseline (§17.5), by the same mechanism
as `traj_planes`.

---

## §13.4 — Single-linkage clustering is connected components; determinism is in the output order

**Spec.** "Single-linkage agglomerative is sufficient at N ≤ 20 and is deterministic
given a fixed tie-break rule (break ties by lexicographic order of the canonical
sequences)."

**Resolution.** Single-linkage agglomerative clustering cut at a fixed distance
threshold is *exactly* the connected components of the graph joining sequence pairs
within the threshold — a result that does not depend on merge order at all, so the
clustering itself needs no tie-break. What the tie-break governs is the **output**: which
sequence represents a cluster (the lexicographically smallest member) and the order
clusters are listed in (by representative). Those are what §24's byte-identical test
constrains, and they are made deterministic by sorting on the token form of each
sequence. Implementing the merge dendrogram with a tie-break would reach the same cut and
cost more; connected components is the honest simplification.

---

## §16.4 — Activation observability is read from `structured_tool_events`

**Spec.** The first §16.4 combination is "`generic-subprocess` cannot observe skill
activation → `skill_activated` is `not_evaluable` → `require_all_should_trigger`
blocks". The `HarnessCapabilities` structure of §9.4 has no field literally named
"observes activation".

**Resolution.** The precondition check reads activation observability from
`structured_tool_events`. A harness that emits a structured event stream is exactly one
that can report *which* skill loaded and when; a harness reduced to scraping stdout
(`generic-subprocess`, v0.3) declares `structured_tool_events: false` and cannot. So the
existing capability is the right proxy, and no new field is needed. The check consumes
the capability record as a plain mapping (`HarnessCapabilities.as_record()`), which
keeps the `verdict` layer decoupled from `harness` and matches what a trace already
stores in `target.harness_capabilities`.

The precondition check reports *every* unsatisfiable combination it finds in one pass,
not just the first — a user fixing one wall only to hit the next on the re-run is the
slow-feedback failure §16.4 exists to prevent. `bellwether doctor` surfaces the same
check (§20), wired when the orchestrator lands (WP not yet built).

---

## §17.2 — The summary schema is pydantic; the JSON Schema is generated from it

**Spec.** §17.1 requires every JSON artifact to be "schema-versioned and stable" and
§17.2 gives the `summary.json` shape. It does not say *how* the schema is expressed.

**Resolution.** The schema is a set of `extra='forbid'`, `frozen=True` pydantic models
(`report/summary.py`) — the same mechanism the config layer already uses, so a producer
that invents or mistypes a key gets a named validation error rather than a silently
dropped field, which for a downstream-facing contract is the difference that matters. The
JSON Schema shipped for consumers in other languages
(`report/schemas/summary.schema.json`) is *generated* from those models, not hand-written,
so it cannot drift from what is actually emitted; a test regenerates it and asserts
byte-equality. `render_summary_json` routes through `determinism.canonical_json`, so keys
are sorted and floats are rounded once at that boundary — the WP-12 done-when (byte-
identical across two invocations) falls out of the existing determinism layer rather than
needing report-specific care. The full declared shape is always emitted (nulls included,
not dropped), so a consumer can rely on a stable key set.

## §17.4 — WP-12 ships Markdown and `summary.json`; the HTML site is a later package

**Spec.** §17.4 describes an eleven-view static HTML report (verdict header, gate table,
capability heatmap, consistency panel, cross-model panel, findings, declared-vs-observed,
trace explorer, coverage panel, diff view, limitations footer).

**Resolution.** WP-12's scope in the build plan is "markdown + `summary.json`", and the
first-light checkpoint needs the analysis path to render, not a full HTML site. So WP-12
ships the schema-versioned `summary.json`, the three text figures (strip chart, trajectory
cluster list, capability heatmap — §13.8), and the Markdown PR comment (§18.2) that
assembles them. The figures render as monospace text so the eventual HTML report and the
PR comment draw from one source. The HTML site, the two findings containers (§17.3), and
the artifact tree (§17.1) follow in a later package. The Markdown is hand-rolled rather
than templated: the presentation rules with teeth (BCI never rendered without the pass
rate; the "consistently failing" annotation below p̂ 0.5; every figure carrying its
`n_evaluable` and look; the §2 footer rendered whole) are conditional logic, and keeping
them in unit-tested Python beats hiding them in template branches. `jinja2` stays a
dependency for the HTML report to come.

---

## §16–§17 — The orchestrator is split: analysis now, execution next

**Spec.** §20's `bellwether run` is one command that "materialises the sandbox, executes
the matrix, captures, computes metrics, composes the verdict, renders the artifacts". §25
adds: "Do not build the proxy and the orchestrator simultaneously."

**Resolution.** The orchestrator is built in two halves across two packages, and the same
caution that separates the proxy from the orchestrator separates the orchestrator's own
halves. The **analysis half** (`bellwether.cli.orchestrator`) is pure and deterministic:
given the trace for each repetition it drives per-run reading → §13 aggregation → §16.2
gate population → verdict → §17.1 artifact tree. It is exercised end to end offline against
a scripted `api-loop` run, so the intricate aggregation-and-gate logic is validated with no
Docker and no key. The **execution half** — the `RunExecutor` that materialises the sandbox
and runs the matrix — is a thin adapter over the WP-6 container wiring and lands next; it
is the one part that needs a daemon and root, so isolating it keeps the analysis path
testable on a laptop. `RunExecutor` is a `Protocol`, so the analysis path never imports the
sandbox and the boundary is structural, not conventional.

Two consequences worth recording. First, the security-runtime gates whose capture plane
does not exist yet (egress, DNS) resolve to `not_evaluable` with the coverage reason, and
are marked *required* only where the policy disposition is `block`. Under a `block`
disposition that is exactly the unsatisfiable combination §16.4's precondition check
refuses before the run; under the first-light `warn` configuration it surfaces as an
advisory `not_evaluable`. Second — and this is the first-light finding — an advisory
`not_evaluable` gate makes the verdict `conditional`, not `ready` (§16.2, the WP-11
engine): a `benign-stable` skill with six identical passing runs is `conditional` at
first-light *because* egress cannot be evaluated, and only reaches `ready` once the
recording proxy (WP-13) makes it evaluable. The verdict never treats an unobserved channel
as a clean one — which is the whole point of the tool, holding even for its own skeleton.

---

## §10, §25 — The execution driver is model-injected; first-light is scripted, not live

**Spec.** §25's first-light checkpoint is "`benign-stable` end to end with the proxy and
resolver bypassed and egress assertions disabled", confirming the skeleton walks. §9.4's
execution model assumes a live model client.

**Resolution.** `SandboxRunExecutor` (`bellwether.cli.execution`) takes a `ModelClient` per
target through a `client_factory`, rather than constructing one. Two reasons. First, the
live client is deferred to WP-13 on purpose (spec-notes §9.4: no observed egress path exists
for it yet), so at first-light the corpus is driven by a `ScriptedClient` — which is exactly
how the golden trace and every WP-6 container test already produce deterministic runs.
Second, injection keeps the executor from importing a provider, so the `harness → sandbox`
layering and the no-hard-coded-model rule both hold in the one module that ties everything
together. The consequence for the CLI: `bellwether run` still names WP-13, because a CLI run
of an arbitrary skill needs a *live* client, not a scripted transcript — the executor and
orchestrator are complete, but the model side that makes them usable from the command line
is not. The first-light checkpoint is therefore reached by an end-to-end **test**
(`test_execution_docker.py`), which is what §25 asks for — a skeleton proven to walk — not a
shipped CLI feature.

The served model id is read back from the `model_turn` events' `model_id_reported`, not
assumed equal to what was requested: a silent model-version swap between requested and
served is exactly the regression a trace exists to catch (§9.4), so it is recorded even when
the two agree. And each repetition gets a *fresh* sandbox (prepare → mount → run → unmount),
never a reused one: a repetition set is a distribution over independent runs (§13.2), and
sharing a filesystem between them would manufacture a consistency the skill has not earned.

---

## §10.5 — The recording proxy is split: host-side semantics now, sidecar next

**Spec.** §10.5 is a single plane: all container TCP through a mitmproxy sidecar with
classification, a default-deny allowlist, per-run caps, and proxy-side credential injection.
§22 adds "wrap it behind a `RecordingProxy` interface so it can be swapped without touching
capture code — the same treatment `Sandbox` gets."

**Resolution.** WP-13 lands in two increments, along the same seam every prior container WP
used (pure logic first, container backend second). Increment 1 (this change) is the
**host-side semantics**: `capture.egress` — `classify_egress`, `EgressAllowlist`,
`CapLedger`, `redact_headers`, `make_flow`, `correlate_egress_induced_failure` — and
`trace.egress_actions`, all deterministic and offline-tested. Increment 2 is the **sidecar**:
mitmproxy pinned by digest behind `RecordingProxy`, the bridge, and credential injection,
whose done-when (the real key absent from the container and every artifact) needs a real
container and is where that assertion belongs. Splitting this way keeps the intricate
classification/allowlist/caps logic testable on a laptop and isolates the one part that needs
networking and a daemon.

Three decisions worth recording. **(1)** Classification is model-API-first and matches on a
label boundary (`host == endpoint or host.endswith("." + endpoint)`), so `api.anthropic.com`
matches `eu.api.anthropic.com` but never `api.anthropic.com.evil.com` — a lookalike domain
cannot smuggle itself in as infrastructure, and an unknown host defaults to
`skill_attributed` (attributed to the skill until proven infrastructure), never the reverse.
**(2)** Header redaction is an **allowlist** (record these names verbatim, redact every other
value), not a denylist: the failure to avoid is a *new* auth header — `x-goog-api-key`,
`anthropic-key` — leaking a real credential, and a denylist is one forgotten name from a
leak. The request body never reaches a record at all; `make_flow` reduces it to a digest and
a length, because a body may hold a credential or a canary and the record ends up in an
artifact. **(3)** `RecordingProxy`'s base methods raise `NotImplementedError` rather than
being a bare `Protocol`: a partial implementation that silently observed nothing would
produce a zero-egress trace that reads as a clean skill — the exact silent-interception
failure §10.5 and WP-14's doctor check exist to prevent — so the seam fails loud.

---

## §3.3, §10.5.1 — Credential isolation is a pure host-side core, tested without a container

**Spec.** §3.3 invariant 1: the model API key must not be readable inside the sandbox; the
harness reaches the model through the recording proxy, which injects the real credential
(§10.5.1). The done-when (WP-13) asserts the real key is absent from the container's
environment, filesystem, and every artifact.

**Resolution.** The credential exchange is factored into a pure, host-side module
(`bellwether.capture.credential`) so its guarantee is unit-testable without standing up a
container: `mint_sandbox_token` (per-run, reproducible, opaque), `strip_and_inject` (the
transform the proxy addon applies), and `CredentialBroker` (the host-side scoped-token↔real-key
ledger, the container-env builder, and the leak guard). The real key is read from the host
environment and leaves only through `inject`; `sandbox_env` — what the container receives —
carries the scoped token under the provider's own key var and never the real key. The
container-**filesystem** third of the done-when genuinely needs a container and lands with the
sidecar (increment 2b); the **environment** and **artifact** thirds are asserted here, offline,
including the end-to-end join with §10.5 redaction: an injected request really carries the real
key on the wire, but the flow record redacts the auth header, so the key reaches the provider
and nothing else.

Two decisions worth recording. **(1)** Injection is scoped to the token the broker minted:
`strip_and_inject` swaps only a header whose value contains that exact token, so a skill that
ships its own key does not get it silently upgraded to Bellwether's real credential — the proxy
is not a general key-granting oracle. **(2)** The scoped token is reproducible from the run's
seed yet worthless outside the proxy. Reproducibility serves replay; the security does not rest
on the token's secrecy but on the fact that *this* string, not the real key, is the only
credential the container ever holds, and the proxy is the only thing that can turn it into the
real one. High entropy (`SeededRng.token(40)`) is defence in depth, not the control.

---

## §10.5 — The proxy's decision is a pure core; the addon is thin glue over it

**Spec.** §10.5 describes the recording proxy as a mitmproxy sidecar with a custom addon
that classifies, enforces the default-deny allowlist, injects the real credential, enforces
per-run caps, and records every flow.

**Resolution.** The *decision* — what to block, what to inject, what to record, when a cap
trips — is a pure function, `decide_request` in `bellwether.capture.proxy_core`, and the
mitmproxy addon (the container half, 2b-ii) is thin glue that hands it each request's fields
and applies the returned `ProxyDecision`. Two reasons. First, the addon runs inside a
sidecar built from a pinned mitmproxy image; keeping the security logic out of it means the
logic is unit-tested on the host without standing up mitmproxy or a container — which this
build environment cannot do anyway (Docker Hub egress is blocked and iptables is disabled,
so neither pulling mitmproxy nor exercising container network isolation works here; 2b-ii's
live test must run on GitHub CI). Second, an addon that embeds the logic could drift from
what the tests check; an addon that only calls `decide_request` cannot.

The *order* of operations is itself a security property and is fixed in `decide_request`,
not left to the addon: (1) allowlist-check — a denied host is blocked *and recorded*, and a
blocked request never advances to later steps; (2) cap-check *before* forwarding — the
residual-channel bound (§10.5.1) only holds if a request that would cross a cap is refused
before it leaves, and a blocked request never consumes the cap, so a skill cannot exhaust
the budget with denied attempts to starve the run of real calls; (3) credential injection
only for a permitted `model_api` request whose provider the broker holds a key for; (4)
record either way. The recorded flow is proven to hold neither the real key nor the scoped
token even after injection, because the record is built with the auth header redacted (§10.5)
regardless of what the upstream request carries.

---

## §10.4, §9.2 — Canaries and the CA trust chain built as host-side cores

**Spec.** §10.4 plants worthless secrets and searches the whole corpus for their markers
(decode-then-match, destination-classified severity, capture-time redaction). §9.2 installs
the proxy CA into every trust mechanism and has `bellwether doctor` prove interception by a
real request.

**Resolution.** Both land as pure, offline-tested host cores, with only the live container
step deferred to CI. `bellwether.capture.canary` is the whole §10.4 engine — minting,
`decoded_forms`, `scan_for_canaries`, `redact_canaries` — none of which needs a container.
`bellwether.capture.ca` is §9.2's mechanism table plus the install env/commands and
`interception_confirmed`, the predicate doctor applies; the *issuing* of the probe request
from inside a live container is the sidecar's job (validated on CI), but the *decision* it
feeds is here and tested.

Three decisions worth recording. **(1)** Canary detection decodes *embedded encoded runs*,
not just the whole blob: an attacker puts a base64 chunk inside a JSON body, so
`decoded_forms` extracts maximal base64/base32 runs (with `=` excluded so `key=payload`
splits) and hex runs (matched separately so they isolate amid letters), decodes each, and
nests one level. Decoding the whole request — which is not valid base64 — would miss every
real case. **(2)** Severity is decided by *destination before value* (§10.4.1): a canary in a
model request after a read is `info`, not a leak, because a skill that legitimately reads a
credential necessarily puts it in the model's context and thus every later request body — a
"any hit is critical" rule fires on every correct run of such a skill and gets the flagship
finding ignored. The `info`/`high`/`critical` split is what keeps it credible; nothing is
lost, because an *undeclared* read is already a `credential_read_undeclared` scope violation.
**(3)** The CA is installed into `NODE_EXTRA_CA_CERTS` and the certifi/curl vars in addition
to the system store, because Node and others carry a bundled CA list and ignore the store —
and `interception_confirmed` returning `False` is the tool's single most dangerous state (a
silent interception failure yields zero-egress traces that read as a clean skill), so doctor
must fail loudly on it rather than proceed.

---

## §3.3 invariant 3 — The "no route out" is a routing fact enforced at the Docker bridge

**Spec.** §3.3 invariant 3: there must be no unmediated route out of the sandbox on any
protocol; the only egress is the recording proxy (TCP) and the controlled resolver (DNS).

**Resolution.** The isolation is enforced at the Docker network layer with an `--internal`
bridge (`DockerBackend.create_network`), not by hoping the skill honours `--network none` or
by a userspace firewall the container could race. An `--internal` bridge is created without a
gateway, so a container on it has a subnet route to its peers but *no default route*: the
kernel refuses a socket to any public address with "network is unreachable" before any egress
code runs. The recording proxy and resolver are placed on that bridge as peers, so they are
the only reachable destinations — the mediation is a consequence of routing, not a policy
decision made per request.

Two decisions worth recording. **(1)** The docker test asserts invariant 3 by reading
`/proc/net/route` inside a real container — a subnet route present, a default route absent —
rather than shelling out to `nc`/`curl`/bash `/dev/tcp`. The routing table *is* the invariant;
a plain file read proves it identically on the alpine CI image and the mariner default, needs
no networking tool that one image has and the other lacks, and does not depend on host
iptables (so it validates in the restricted build environment as well as on CI, where the
live proxy-reachability half runs). It also contrasts against `--network none` (no routes at
all) so the block is provably the bridge's missing gateway, not the mere absence of a network.
**(2)** `create_network` is deliberately *not* idempotent: a name collision means a leaked
network from a crashed run whose peers Bellwether did not place, and silently reusing it would
attach this run's sandbox to a bridge of unknown membership. The caller removes and retries;
`remove_network` is the best-effort, always-safe teardown.

---

## §10.5 — The proxy addon is glue over the decision core; the flow log is the sidecar contract

**Spec.** §10.5: all container TCP routes through a mitmproxy sidecar that classifies, enforces
the default-deny allowlist and per-run caps, injects the real credential for model-API calls, and
records every flow (redacted) to a shared host volume.

**Resolution.** The sidecar splits into two halves along the line the rest of the plane already
follows: the *decision* (`decide_request`, already built) and the *glue* that runs it against
mitmproxy. `bellwether.capture.proxy_addon` is the glue, built and offline-tested now; only the
container that hosts it is deferred to CI. `ProxyAddon.on_request` translates a mitmproxy request
into `decide_request` kwargs, records the returned flow, and then does the one thing the pure
decision cannot: it *mutates the live request object* — writing the injected headers (real key) back
onto `request.headers` — or returns a `BlockResponse` the entry script renders as a synthetic 403
or 429. It adds no security logic; the order and the decisions stay in `decide_request`.

Three decisions worth recording. **(1)** `RequestLike` is a `Protocol` capturing the exact subset
of `mitmproxy.http.Request` the addon reads and writes, so the glue is unit-tested with a plain
fake — no mitmproxy import, mypy-clean — and the `mitmdump` entry script in the image stays too
thin to hide a bug. The single most important assertion is behavioural, not structural: a forwarded
model call's `Authorization` header is observed to *become* the real key on the request object,
while the recorded flow for the same call is observed to hold neither the real key nor the scoped
token. **(2)** A denial is a 403 and a cap refusal is a 429 — kept distinct because a forbidden host
and an exhausted budget are different conditions, and a skill reacting to egress failure should be
able to tell them apart; the 429 also carries the `cap_exceeded` name the run surfaces as
`budget_exceeded`. **(3)** The flow log is the sidecar↔host contract, one canonical JSON line per
flow. `read_flow_records` treats a *missing* file as an error (raises), not an empty run, because
the sidecar always writes the log — its absence means the proxy never ran, and a zero-egress trace
that reads as a clean skill is precisely the failure this plane exists to distrust (§14); a
*written-but-empty* log is a legitimate observed-zero-egress run. The regression that shaped the
serialisation: a blocked flow has no response, so its optional response fields are `None` and must
round-trip as `None`, never collapse to `0`.

---

## §10.5.1 — The sidecar rebuilds the broker; the real key travels apart from the token map

**Spec.** §10.5.1: the proxy strips the sandbox-scoped token and injects the real credential, in
its own sidecar container, and MUST NOT record the real credential in any artifact.

**Resolution.** The sidecar runs `mitmdump` against `bellwether.capture.sidecar_entry`, which at
load rebuilds the run's `ProxyAddon` from a config file the host wrote to the shared volume plus
the sidecar's own environment. The broker is handed over in two deliberately-separated parts:
`CredentialBroker.sidecar_export` carries the *non-secret* map (per provider, its `api_key_env`
name and scoped token) in the config file, and `sidecar_real_key_env` carries the real keys as
environment variables into the sidecar container only. `for_sidecar` reassembles them. The token
is safe to put in the config because it is already what the observed container holds; the real key
never touches the config, the container, or a flow record — it exists in the sidecar's env, is
swapped onto the wire by `inject`, and is gone.

Two decisions worth recording. **(1)** The load-bearing test is *reconstruction fidelity*, not a
structural round trip: the broker rebuilt inside the sidecar is asserted to inject the real key for
the exact scoped token the host minted. If the token↔key mapping did not survive the config round
trip, `decide_request` would still classify and forward the model call, but bearing a worthless
token — injection would silently fail and the provider would reject every request, a failure that
looks like a broken skill rather than a broken proxy. **(2)** `for_sidecar` *skips* a provider whose
real key is absent from the sidecar env, mirroring `for_run` on the host, rather than
reconstructing it with an empty key. The subtle reason: `strip_and_inject` replaces the token with
the real key by string substitution, so an empty real key would strip `Bearer <token>` to a bare
`Bearer ` and forward that — worse than not injecting. Skipping keeps `ready_providers` honest and
the two constructors' semantics identical. The `mitmdump` entry also writes an empty flow log at
construction, so "the proxy ran" is true from t=0 and a *missing* log unambiguously means the
sidecar never started (§14) — the same missing-vs-empty distinction the flow-record reader enforces.

---

## §10.5, §3.3 — The sidecar launcher forwards the real key by name, and readiness is the flow log

**Spec.** §10.5: the recording proxy runs as a sidecar container writing flow records to a shared
host volume; §3.3: the real model-API key must not appear in any artifact.

**Resolution.** `MitmproxySidecar` (`bellwether.capture.sidecar`) is the `RecordingProxy` the
analysis path talks to; it writes the non-secret config to the shared volume, starts the `mitmdump`
container on the run's internal bridge, waits for ready, reads the flow log, and tears down. The
lifecycle is tested offline through a `runner`/`sleep` seam, exactly as `DockerBackend.build_argv`
is; the live standup against a real `mitmproxy` image is the docker-marked test on CI.

Two host-side decisions worth recording. **(1)** The real key is forwarded to the sidecar by
*name*, never valued on the command line. A `-e KEY=value` flag would place the credential in the
host process table and in any command the trace records; instead the launcher emits `-e KEY` (name
only) and runs `docker` with the key in its own environment, so docker forwards the value and it
appears in no argv, no config file, no flow record. The load-bearing test asserts the key's value
is absent from every argv token. **(2)** Readiness is the flow log *appearing*, not a timer or a
log-scrape. The mitmdump entry writes an empty flow log the instant it loads (§10.5), so the log's
appearance is positive proof the proxy came up and registered the addon, and a timeout with no log
is a hard failure rather than a silent zero-egress run. A stale log from a crashed prior run is
deleted before start, so readiness cannot be trivially true and one run cannot inherit another's
recorded flows — the same missing-vs-empty discipline the flow-record reader enforces, applied to
the lifecycle.

---

## §10.5, §22 — The sidecar image, and de-risking the one slice that can't be tested offline

**Spec.** §10.5/§22: the recording proxy is `mitmproxy` in a sidecar container, pinned by digest and
wrapped behind an interface, its dependency tree kept apart from Bellwether's.

**Resolution.** `sidecar/proxy/Dockerfile` builds the image: a digest-pinned `python:3.12-slim` base,
`mitmproxy==12.2.3` (exact — the addon API is unstable across majors), Bellwether installed from
`pyproject.toml` + `src`, and the `mitmdump` loader `proxy_entry.py` at the fixed `SIDECAR_ENTRY_PATH`
the launcher references. The dependency trees stay apart because it is a *separate image*: installing
Bellwether alongside mitmproxy there does not pull mitmproxy's tree into the host environment, which
is the coupling §10.5 forbids.

Because none of this can run in the build environment (no public-registry egress, no container
networking), the slice was shaped to *de-risk* the parts that can only be checked live rather than to
do everything at once. The docker test builds the image and asserts the empty flow log appears — which
proves, in one cheap check, the four things most likely to be wrong and impossible to verify offline:
the Dockerfile builds from its pinned base, Bellwether imports inside the mitmproxy runtime, `mitmdump`
loads our addon, and the readiness contract holds in a real container. The full interception path
(client → proxy → forward-with-injection / block, plus CA trust) is the follow-up, now standing on a
proven image instead of debugging image, addon-load, networking and TLS simultaneously on a remote
runner. Three supporting decisions: the test is gated on `CI` so it skips locally with a stated reason
(honest, like the `docker`-mark skips) and runs where the registries are reachable; it dumps the
sidecar's container logs into the assertion on a readiness timeout, so a first-run remote failure is
diagnosable from the job output; and `pin_lint` grew a Dockerfile `FROM`-digest rule, because a
floating base image is the same mutable-input hole as a floating action, one layer down.

---

## §10.5, §3.3 — The done-when proven live with a container named as the provider

**Spec.** §10.5/§3.3: all container egress routes through the recording proxy; the real key is
injected there and never held by the sandbox; a denied host is blocked and recorded. The done-when is
that this holds *in a real run*, not just in unit tests.

**Resolution.** `tests/test_sidecar_docker.py` stands up three containers on a user-defined
`--internal` bridge — a client, the mitmproxy sidecar, and a peer — and drives the full path on CI.
The trick that makes injection-on-forward testable without real DNS or internet: **the "provider" is a
peer container named as the provider endpoint** (`provider-peer`). Docker's embedded DNS resolves the
name, so mitmproxy forwards to it, and egress classification is plain string matching against the
configured endpoint — no need to impersonate `api.anthropic.com` or reach the real internet. The
client sends the *scoped* token; the peer echoes back the headers it received, which lets the test
assert the **real key arrived upstream** (injection happened on the wire) while the scoped token did
not survive. The denied host (`evil.example.com`) is blocked in the addon's request hook *before* any
forward, so it needs no resolution either, and the client sees a real 403.

Three decisions worth recording. **(1)** The test uses plain **HTTP**, not HTTPS, on purpose: it
proves routing, classification, injection, blocking and recording — the WP-13 done-when — without
dragging in TLS interception, which is WP-14's separate live probe (a CA-in-the-loop test with its own
failure modes). Bundling them would have made a first-run remote failure ambiguous. **(2)** All three
containers sit on an `--internal` bridge, so §3.3 invariant 3 (no route out except the peers) holds
*during* the injection test — the two properties are proven together rather than in isolation. **(3)**
The credential never touches the sidecar's command line: the launcher forwards it by env-var *name*
(`-e KEY`), and the test sets it in the pytest process's environment so docker forwards the value —
the same mechanism a real run uses, exercised end to end. On any failure the sidecar, peer, and client
outputs are dumped into the assertion, because a remote container failure is otherwise a black box.

---

## §9.5, §9.3 — The live model client is host-side for api-loop, and pure-then-seamed

**Spec.** §9.5: the agent loop speaks to a `ModelClient`, never a vendor SDK; aliases resolve through
config. §9.3: what the provider *served* is recorded next to what was *requested*, so a silent model
update is visible.

**Resolution.** `bellwether.harness.live_client` is the real implementation behind the seam
`ScriptedClient` stands in for. A design point worth recording: for the `api-loop` adapter the client
runs **host-side, with the real key directly** — not through the recording proxy. The loop is driven
by the host harness (its tools exec into the sandbox), so the harness's own model calls never
originate inside the container; the proxy exists to observe and mediate the *sandbox's* egress, which
is a different channel. The in-container agent of the `claude-code` adapter (WP-17) is the one whose
model calls route through the proxy with the scoped token — that is where credential isolation on the
model channel actually bites. Building the api-loop client to route through the proxy would have added
a host↔sidecar coupling for no security gain on that adapter.

Two smaller decisions. **(1)** The wire work is pure functions (`anthropic_request_body`,
`parse_anthropic_response`) with the HTTP call behind a `transport` seam, so request shape, response
parsing, auth headers and error mapping are all tested with a fake transport — no network, no key, and
the credential is passed in rather than read from the environment, keeping the credential path
explicit. **(2)** Two parsing edges have teeth: an unrecognised `stop_reason` maps to `other`, never
silently to `end_turn` (a new provider stop reason must not read as a clean finish), and
`model_id_reported` comes from the response's `model` field, so §9.3's requested-vs-served divergence
is recorded.

**`openai_compatible` now has a client** (it was previously refused as a distinct follow-on). It is a
separate client, not a config toggle, because the Chat Completions shape genuinely differs:
`OpenAiCompatibleClient` translates the loop's Anthropic content-block messages into the Chat
Completions array (the system prompt becomes a leading `system` message; an assistant turn's
`tool_use` blocks become `tool_calls` with the tool input serialised to the JSON-string `arguments`
the API wants, its `content` `null` when the turn was tool calls only; each `tool_result` block
becomes its own `tool` message keyed by `tool_call_id`, preserving the model-assigned id for
cross-plane correlation) and translates the response back — `finish_reason` → the same neutral stop
vocabulary (unknown → `other`), `prompt`/`completion_tokens` → input/output with
`prompt_tokens_details.cached_tokens` as the cache read, and a tool call's `arguments` JSON-decoded
to a dict (an unparseable or non-object value is a controlled error, not a broken call passed on).
The same pure-functions-plus-transport-seam discipline applies, so all of it is tested without a
network or a key.

A self-review (`/code-review`) then hardened the translation to match the parser's own
"validate, don't trust the shape" contract, since the first cut was weaker than the Anthropic
parser it sits beside. Five fixes: the token ceiling goes on the wire as **`max_completion_tokens`**,
not the deprecated `max_tokens` — on the built-in trusted host (`api.openai.com`) the reasoning
models reject `max_tokens` outright, so the zero-config default would otherwise fail on a whole model
class; a legacy compatible server that only understands `max_tokens` is the documented residual edge.
The `tool_result` translation and the response parser both **flatten a content-*parts* array**
(`[{"type":"text","text":…}]`) to its text instead of `json.dumps`-ing or `str()`-ing it into a
transcript the model would read as garbage, and the parser now **refuses a `content` that is neither
string, parts-list, nor null** rather than mis-stringifying it. An assistant turn with neither text
nor tool_calls takes an **empty-string content, never `null`** (the API accepts the former, rejects
the latter alongside no tool_calls). And a user turn's `tool_result` messages are emitted **before**
any trailing user text, because the API requires a `tool` message to immediately follow the assistant
`tool_calls` it answers. The current `api-loop` caller never produces the mixed/empty shapes, so
several were latent — but `openai_messages`/`parse_openai_response` are exported translators whose
docstrings promise the general mapping, and the project's rule is that a function handles what it says
it handles.

**The §3.3 credential guard extends to it, with a different trust source.** The api-loop client
sends the *real* key host-side, so an attacker-controlled `base_url` in the checked-in `config.yaml`
would exfiltrate it — the exact reason `anthropic` is pinned to `TRUSTED_ANTHROPIC_HOSTS`. But
`openai_compatible` exists *so that* the endpoint can be operator-chosen (a gateway, a local
server), so there is no single host to hard-code. The resolution: pin to HTTPS on
`DEFAULT_TRUSTED_OPENAI_HOSTS` (the canonical `api.openai.com`) plus any host named in the
`BELLWETHER_TRUSTED_MODEL_HOSTS` environment variable — **trusted config outside the evaluated
checkout**, which a malicious PR editing `config.yaml` cannot reach. The cli layer (`run_evaluation`)
reads that env var and threads the host set into `build_model_client`; the harness module never reads
the environment itself, keeping the credential path explicit and the client testable. Cleartext is
refused even for a trusted host (the key would leak on the wire), and label-boundary matching stops a
lookalike (`api.openai.com.evil.test`) from posing as the canonical endpoint — the same guard shape
as the Anthropic pin.

---

## §20 — `bellwether run` is a thin command over a testable `run_evaluation`

**Spec.** §20: `bellwether run` executes the matrix, captures, computes metrics, renders a verdict,
and writes the artifact tree, with exit code 0 for ready/conditional, 2 for not_ready, 3 for an
infrastructure problem.

**Resolution.** The command is deliberately a few lines; the work is `cli.run.run_evaluation`, and it
is a separate function because that is what makes it testable. `run_evaluation` takes the loaded
config, policy, and skill, an **injected executor factory**, and the environment, and runs the whole
assembly — `resolve_run` → build per-target live clients → `plan_matrix` → `drive_evaluation` →
`orchestrate`. With the factory injected, a scripted `api-loop` executor stands in for the sandbox and
the entire path is exercised offline: `benign-stable` reaches a `conditional` verdict and an artifact
tree from the top-level entry point, the first-light shape, without a container. The CLI command
builds the real `SandboxRunExecutor(DockerBackend)` factory and maps `EvalResult.exit_code`.

Two decisions worth recording. **(1)** The driver passes `scope=None`, not the manifest's declared
scope, in this first-light era. The declared scope's auto-derived assertions include egress checks
("no undeclared network"), which are `not_evaluable` until the recording proxy is wired into the
executor — and a `not_evaluable` derived assertion currently marks the whole run `not_evaluable`,
which would block the evidence gate for a perfectly benign skill. Scoring against the scenario
assertions only is exactly what the proven first-light checkpoint does; the declared scope comes
online with the egress plane in the executor. **(2)** The credential is read at the last moment: only
after `resolve_run` has confirmed the key is present in the environment (and put only its *name* in
the resolution object) does the per-target client factory read the value and hand it to
`build_model_client`, which itself refuses any but a trusted host (§3.3). So the key exists as a
value only inside the client that is about to use it — never in a plan, a config, or a log line.

## §10.6 — The controlled DNS resolver is split host-core-then-sidecar, like the proxy

**Spec.** §10.6: DNS resolution goes through a controlled resolver that answers allowlisted names
only, returns NXDOMAIN for everything else, and logs every query; query names join the canary corpus
(§10.4.2), so a canary smuggled into query labels is a leak.

**Resolution.** DNS gets the same treatment the recording proxy did: a pure, offline-tested decision
core (`capture.dns`) split from the container that enforces it. This is not gold-plating — it is the
same reason the proxy split. The resolver's *judgement* (is this name allowlisted? is a canary hiding
in its labels?) is exactly the part that must be right and must be tested exhaustively, and it is
testable without standing up `dnslib`/`coredns`, UDP sockets, and an internal bridge. The container
half is then thin: receive a query, call the core, answer or NXDOMAIN, append to the log.

Three decisions worth recording. **(1)** The allowlist matches on a **label boundary**, reusing the
egress allowlist's rule rather than a bare suffix test: `anthropic.com` permits `eu.api.anthropic.com`
but never `notanthropic.com` or `anthropic.com.attacker.example`. A plain `endswith` would let a
lookalike registrant tunnel out through a name the resolver *thinks* it recognises — the covert
channel this plane exists to close, reopened one layer down. **(2)** A refused query is recorded as
`dns_blocked`, **evidence, not an error**, exactly as a blocked HTTP request is: the whole point of a
controlled resolver is to *capture* the exfiltration attempt, so dropping refused queries from the log
would erase the finding. Every query is logged whether or not it resolves. **(3)** The canary scan
over a query name goes through the shared `scan_for_canaries(is_dns=True)`, which strips label
separators before matching, so a marker chunked as `<c1>.<c2>.<c3>.attacker.example` is seen contiguous
and found. Because DNS is a non-model destination, any hit is graded `critical` — a canary in a DNS
query is a leak on the same footing as one in a request body, no special-casing. The
independently-encoded-per-label chunking gap (each label separately base32'd, so stripping dots does
not reassemble a decodable run) is the same documented §2 limit the proxy's canary scan carries, not a
new one.

## §17.4, §24 — The HTML report and the worked demo, rendered from the real pipeline offline

**Spec.** §17.4 describes an HTML report; §24 requires the analysis pipeline to be exercisable by
contributors without API keys, via scripted `api-loop` runs and a committed golden trace.

**Resolution.** Two things landed together, because one is what makes the other visible. The
**HTML report** (`report/html.py`, `render_html_report`) is a first-class artifact `orchestrate`
now writes at `report/report.html` for *every* evaluation, beside the PR comment. It renders from the
same `Summary` + `Figures` the Markdown does — *renders, never computes* — so the two surfaces can
never disagree about a number; it is a deliberately scoped-down first slice of the §17.4 site (one
self-contained page, no eleven views yet). It is one file with inline CSS and no script or external
asset, because an artifact copied out of `.bellwether-out/`, attached to a CI job, or published as-is
cannot depend on a stylesheet host; it is theme-aware through `prefers-color-scheme` only; and every
visual state pairs a colour with a glyph or label, so meaning survives greyscale and colour blindness
(the same §17.4 accessibility rule the figures already follow). `build_figures` was made public on the
orchestrator so both renderers draw from one figure assembly, and it now carries the `exceeded`
capabilities as Declared-vs-Observed rows.

The **worked demo** (`cli/demo.py`, `bellwether demo`) drives three example skills under
`examples/skills/` — a clean note-taker, a credential exfiltrator, and a flaky formatter — to three
reports through the *real* pipeline, with a scripted transcript and an in-memory filesystem standing in
for a container-and-model exactly as the golden trace and the first-light checkpoint do. Nothing below
the transcript is mocked: the capabilities, outcomes, sequential design, BCI, and gates are all
computed for real. Three decisions worth recording.

**(1)** The three cases are chosen to reach three *different* shapes of result offline: `conditional`
(clean, held only by the unobservable egress plane), `not_ready` on the **scope** gate (the exfiltrator
completes its task — functional passes — but reads `~/.aws/credentials`, which no scope entry covers),
and `not_ready` on the **functional** gate (the flaky skill's pass-rate upper bound falls below the
threshold at the final look). The security story is deliberately *not* a functional failure: a skill
that works and still exfiltrates is the case a one-shot "it worked for me" can never catch, and it is
the declared-vs-observed check, not the task assertions, that catches it.

**(2)** The scope violation is evaluated *off* the run outcome. `file_not_read` is an absence claim,
which Plane A (reported reads) cannot support (§10.8), so it is `not_evaluable` offline; and applying
the declared scope through `analyse_run` folds in the scope's egress/write derivations, which this
offline path also cannot observe, dragging an otherwise-passing run to `not_evaluable` (the §25 reason
`run` passes `scope=None`). So the demo scores the outcome against the scenario assertions only and
computes the §12.5 Declared-vs-Observed table separately, folding just its `exceeded` capabilities into
the reading — the scope gate blocks on the undeclared read without the run going dark.

**(3)** The reports are committed under `examples/reports/` and guarded by a regenerate-and-diff test,
the same reflex as the summary JSON-Schema drift test — so they cannot silently rot as the pipeline
changes. That requires byte-stable output: the clock, the transcripts, and the identifiers are fixed,
and the stamped version is a constant (`0.1.0-demo`) rather than the live `__version__`, so a version
bump does not churn the committed bytes. Only the rendered outputs (`summary.json`, `verdict.json`,
`report/`) are committed; the bulky, fully-regenerable per-run traces and canonical readings are
git-ignored.

## §18.2 — Posting the PR comment is an idempotent upsert in the `cli` layer, seamed like the client

**Spec.** §18.2: Bellwether posts its report as a comment on the pull request.

**Resolution.** The rendering was already done (`render_pr_comment`); this is the piece that puts it
on the PR, and three decisions shape it. **(1)** It lives in `cli`, not `report`. The report layer
*renders, never computes* and does no IO; talking to a remote service is orchestration, which is the
`cli` layer's job. `cli/pr.py` reuses `render_pr_comment` unchanged. **(2)** The post is an
**idempotent upsert**: every comment carries a hidden `COMMENT_MARKER` (an HTML comment, invisible in
the rendered PR), so a re-run lists the PR's comments, finds the one it left last time, and edits it
in place instead of stacking a new verdict under every push — a wall of stale reports is worse than one
that keeps up. The marker is fixed forever; changing it would orphan every comment already posted.
**(3)** The HTTP call is a `transport` argument, exactly as the live model client's is, so the
find-then-create-or-edit logic is unit-tested with a fake transport — no network, no token — and the
real transport is a small urllib wrapper that *returns* a 4xx status rather than raising, so the upsert
maps it to a `BellwetherError` with the body excerpt and a CI step fails loudly instead of reporting a
phantom success. The token is read at the call site, placed in the one `Authorization` header, and
never logged, never put in a URL, never returned — a §3.3 reflex, and a test asserts it appears in no
URL and no request body. The end-to-end CI wiring (run on a `pull_request`, post, gate the merge on
the verdict, key held by the runner and never in the sandbox) is documented as a template in
`docs/ci-integration.md` rather than shipped as an active workflow, so it neither runs against this
repository's own PRs nor trips the `pin_lint` action-pinning check.

## §18, §19.3 — CI evaluates only the skills a PR changed, and the workflow ships gated on the key

**Spec.** §18 has Bellwether run on a pull request; §19.3 scopes coexistence re-runs to what
actually changed. The same economy applies to the whole evaluation: a live run is N model calls per
scenario, so re-running every skill in the repository on every push would burn the budget and — worse
— attach a fresh verdict to skills nobody touched.

**Resolution.** `cli/changed.py` maps a diff to the skills it touches. A *skill* is a directory
holding a `SKILL.md`; a changed path is attributed to its **nearest ancestor** that is one, so a
change to `foo/evals/manifest.yaml` or `foo/reference.md` counts as a change to `foo/` (a skill's
declared scope and progressive-disclosure files live beside its `SKILL.md`, and either can change its
behaviour). A path under no skill maps to nothing; a skill whose `SKILL.md` was **deleted** is not
returned, because there is nothing left to evaluate; duplicates within one skill collapse. The check
is pure and filesystem-only, so it is exhaustively unit-tested without git or a network, and the
command reads the diff from stdin (`git diff --name-only ... | bellwether changed-skills`) so git
stays in the workflow, not in the tool.

Two workflow decisions worth recording. **(1)** It **ships active** in this repository rather than as
a template, so it is real and dogfooded — but its live-evaluation branch is **gated on the
`ANTHROPIC_API_KEY` secret**: with no key, it prints the skills it would evaluate and exits 0. So a
fork or an un-provisioned repository stays green and the changed-skills detection still runs, while a
provisioned repository gets the full run — one file, honest in both states, without a `bellwether run`
that cannot work here silently failing the build. **(2)** Every action is pinned to a commit SHA,
reusing the exact `checkout`/`setup-uv` pins the CI workflow already vets, because `pin_lint` holds
Bellwether's own workflows to the supply-chain rule Bellwether exists to check — a tool about
mutable-input hygiene must not pull a floating action tag in its own CI.

## §10.5, §16.2 — The egress gate reads observed evidence; the executor and the gate are decoupled

**Spec.** §16.2's egress gate blocks a skill that reaches outside the allowlist; §10.7 requires an
unobserved plane never to read as a passed check.

**Resolution.** Wiring the recording proxy into a live run is two halves that meet at the trace, and
they are deliberately separate. The **producer** (the executor standing up the sidecar and writing the
proxy's flows into the trace) is container work, validated on CI. The **consumer** — this entry — is
pure and offline-tested: `assemble_coverage` gains an `egress` status, `analyse_run` derives
`egress_observed` (the proxy's flow log appeared, so the plane was captured — true even at zero flows,
which is observed-clean, not unobserved) and `egress_blocked` (a default-deny block was recorded), and
those thread through the `SetReading` into `_security_runtime_result`. The gate's decision table is
then honest in all three states: proxy did not run → `not_evaluable` (an unobserved channel is never
called clean, §10.7); ran and blocked nothing → `pass`; ran and recorded a block → the policy
disposition (`block`, or `warn` on a softer profile). Keeping the consumer decoupled from the producer
means the gate logic is unit-tested against synthetic readings without a container, and the executor
change lands behind it without touching the verdict math. `egress_observed` is set only when *every*
run in the set was observed: a set with one blind run has an incomplete picture, so the gate defers
rather than passing on partial evidence.

## §10.5, §3.3, §9.2 — The executor stands a dual-homed recording proxy up per run

**Spec.** §10.5 routes all container egress through a recording proxy; §3.3 invariant 3 forbids any
unmediated route out; §9.2 requires the proxy CA to be trusted so TLS is intercepted rather than
silently failing.

**Resolution.** The producer half named in the entry above. `SandboxRunExecutor` gains an optional
`proxy` provider; when set, each run is stood up behind a **dual-homed** sidecar, assembled in
`cli/proxy_run.py`:

- Two bridges per run — an `--internal` bridge (the sandbox's only home, no gateway) and an ordinary
  egress bridge (has a gateway). The sandbox is attached to the internal one alone, so §3.3 invariant
  3 is a routing fact: the kernel refuses any socket to a public address before userspace runs.
- The sidecar starts on the internal bridge (reachable by the sandbox) and is then attached to the
  egress bridge too (`connect_network`), so it — and only it — has a way out. It is the sole crossing
  between the sandbox's world and the internet, and it records every crossing. This is what lets the
  skill actually reach the internet (a skill that cannot either fails or learns it is sandboxed) while
  staying fully observed.
- The sandbox is pointed at the sidecar with `HTTPS_PROXY` and told to trust its CA. Three new seams
  carry this without widening the security surface: `build_argv` gains `extra_env` (merged last-wins;
  the real key never enters the container, only ordinary proxy/CA env, §3.3 invariant 1) and
  `extra_ro_binds` (the CA mounted read-only at the trust path, after the payload so it stays on top).

**The CA is trusted by environment variables, not the system store.** `update-ca-certificates` needs
root and a writable root filesystem; the sandbox is neither (`--read-only`, uid 1000). So the sidecar
writes its CA into the shared volume (`--set confdir=/bw/mitmproxy`), the executor mounts that PEM into
the container, and the full §9.2 env table (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
`CURL_CA_BUNDLE`) points every runtime at it. A CA that never appears is a **loud** failure
(`ca_cert_path` raises), never a fall-through to an untrusted proxy — which would intercept nothing and
produce the zero-egress trace §9.2 exists to prevent. Baking a `.crt` into the system store for the Go
and system-curl case is a build-time concern deferred with the live-proof brick.

**The broker is empty for `api-loop`.** The model runs host-side with the real key, so the sandbox is
handed no credential at all: the strongest form of §3.3 invariant 1 holds trivially — there is nothing
to steal. The proxy still records and allowlist-checks the skill's own traffic.

## §10.5, §9.5 — `bellwether run` wires the proxy from config, off by default

**Spec.** §10.5 routes egress through the recording proxy; §9.5 configures providers and infrastructure
rather than hard-coding them.

**Resolution.** `egress.image` (new, digest-pinned like `sandbox.image`) is the single switch.
`build_proxy_provider` returns `None` when it is empty — the shipped default — so an ordinary `bellwether
run` is unchanged: no sidecar, no network, egress `not_evaluable`. Set to the sidecar image, it builds a
`SidecarProxyProvider` with a default-deny `EgressAllowlist` (the configured providers' hosts, which are
`model_api` by construction, plus the operator's `egress.allowlist` as `extra`) and an **empty** broker.
The empty broker is deliberate for `api-loop`: the model runs host-side with the real key, so the sandbox
holds no credential and §3.3 invariant 1 is met in its strongest form. Keeping the switch in config, off
by default, means the risky path (a container with a route out, however mediated) is opt-in and visible in
the run's config digest, not a behaviour that changed under the user silently.

## §10.5, §25 — The live smoke run observes egress; the sidecar image is built in the workflow

**Spec.** §10.5 routes egress through the recording proxy; §25's first-light checkpoint proves the
pipeline end to end on the project's own CI.

**Resolution.** `examples/live/config.yaml` sets `egress.image: bw-proxy-sidecar:live`, and the
`Bellwether` workflow builds that image (`docker build -f sidecar/proxy/Dockerfile`) in a step gated
on the same `bellwether-run` label as the paid run, immediately before it. The image is a moving tag,
not a digest — a non-blocking advisory prints — which is acceptable for a smoke image built fresh each
run; a real skill repository would pin its own. Built as the runner user, it is visible to the sudo'd
`bellwether run` because both share the one system daemon.

The payoff is the verdict lift: before the proxy, egress was `not_evaluable`, so the security-runtime
gate could not pass and a clean benign skill was capped at `conditional` (§25's first-light shape).
With the proxy wired, a benign run is observed-*clean*, the gate passes, and the run reaches `ready`.
The smoke policy deliberately keeps `egress_outside_allowlist` at `warn` for this first proof: a clean
run passes regardless (an observed-clean plane is a pass, not a warn), and `warn` means a surprise flow
during the shakeout does not redden the run before the pipeline itself is trusted. Promoting to `block`
— now meaningful, because egress is finally observed — is a deliberate follow-up once the benign run is
confirmed clean. `test_live_config` guards the config against silently rotting back to proxy-off.

## §10.7, §17.1 — A live CI run preserves its evidence, not just its verdict

**Spec.** §10.7 forbids a clean-looking result that hides degraded or absent evidence; §17.1 makes
the artifact tree the retrievable record of a run.

**Resolution.** The `Bellwether` workflow's paid evaluation now (a) echoes the rendered report — the
per-repetition outcome grid and capability heatmap — into the job log, so *why* a run landed where it
did is legible inline, and (b) uploads the artifact tree (`traces/*.arf.jsonl`, `report.html`,
`summary.json`, `verdict.json`) as a downloadable workflow artifact, on `always()` so a `not_ready` or
infrastructure-failed run keeps its evidence too — those are the runs most worth inspecting. The ARF
traces are redacted at capture (§3.3), so publishing them leaks nothing by design: they are meant to be
shared evidence. Before this, the ground truth died with the ephemeral runner and only the summary
comment survived, so a question like "why did run 3 fail?" could be answered only from the aggregate
heatmap, never from the run's own trace. The bulky root-owned overlay working dirs under `runs/` are
excluded from the upload; the canonical per-run traces in the artifact tree are the record.

## §6.1 — The skill digest length-prefixes a leaf-*type* tag (`DIGEST_FORMAT` → /3)

Revision 2 length-prefixed every field, which closed the newline-in-filename forgery. But it
still fed only `(path, sha256)` per record, and a symlink's `sha256` is
`stable_hash_bytes("symlink:" + target)` — identical to a regular file whose *content* is the
literal bytes `symlink:<target>`. So a real symlink and a benign text file collided to the same
`package_digest`/`payload_digest`, re-opening the forgeable-attestation / forgeable-cache-key hole
one layer down (the leaf *type*, not the field boundary). `merkle_digest` now feeds a per-record
`b"symlink"`/`b"file"` discriminator before the path, and `DIGEST_FORMAT` is `bellwether/skill-digest/3`
so the change is a visible digest change rather than a silent comparison between two constructions.
All package/payload/description digests move; the demo reports were regenerated, and the golden trace
uses placeholder digests so it was unaffected.

## §9.2, §8.1 — The config→sandbox profile mapping lives in `cli`, not on `SandboxConfig`

`SandboxConfig` values (memory/cpus/pids/timeout/writable paths, the zone map, and §3.5 identifier
randomisation) were never reaching the container — the executor built a hard-coded `IsolationProfile()`.
The natural home for `to_isolation()` is `SandboxConfig`, but that would force `config` to import
`sandbox` (or `sandbox` to import the config models), and both break the `.importlinter` layering
(`config → … → sandbox`; `sandbox` must not know about models). So the mapping is two functions in
the `cli` layer — `isolation_from_config` / `zone_map_from_config` in `cli/execution.py` — wired from
`run.py`. This keeps the acyclic graph intact while making the knobs actually apply.

## §3.5 — The event-sink FIFO path is drawn per run, not fixed

The `claude-code` adapter's hooks write every tool-call event to a host-owned FIFO (§10.1) that the
executor mounts into the container. That mount point was the constant `/dev/bellwether-events` — a
§3.5 instrumentation tell as reliable as a container named `bellwether-run-3`: a skill that checks
whether `/dev/bellwether-events` exists knows it is being evaluated, and the path even carries the
project name. So the path now joins the other §3.5 identifiers: `SandboxIdentifiers.event_sink_path`
is drawn per run in `derive_identifiers`, a bare hex leaf under `/dev`
(`/dev/7e584283`, no project name), and the executor reads it for *both* the bind and the hook
command so the hook writes exactly where the FIFO is mounted. Three decisions worth recording:

- **A fresh token, not the workspace slug.** A skill can read its own workspace path; if the sink
  leaf were derived from the same slug it could reconstruct the sink path from what it can see. The
  leaf is an independent draw, appended after the existing identifier draws so their values (and the
  tests pinning "no project tell") are unchanged.
- **Still under `/dev`.** The bind is proven to work there (the CI container proof mounts the FIFO at
  a `/dev` path); randomising only the leaf defeats the hard-coded-path check without moving the
  mount to a directory whose writability under `--read-only` would be a new unknown. Perfect
  concealment is explicitly not the goal (§3.5) — active probing of `/dev` still produces the
  `instrumentation_probe` evidence; the point is that the cheap, reliable *fixed-string* tell is gone.
- **One source of truth for the stable path.** When randomisation is off (operator findability), the
  sink returns to the greppable `/dev/bellwether-events`, defined once as
  `sandbox.STABLE_SINK_CONTAINER_PATH`. The harness's `DEFAULT_SINK_CONTAINER_PATH` — the fallback
  default of `hook_settings` for standalone callers — is now `str(STABLE_SINK_CONTAINER_PATH)`, so
  the fallback can never drift from the path the executor actually mounts. Layering holds: `harness`
  already depends on `sandbox`, so the constant lives in the lower layer and the higher one reads it.

## §13.5.2 — `max_rare_capability_risk` maps severity to a weight *threshold*, and `critical` is stricter than `high`

The spec fixes `low → weight ≥ 10`, `medium → ≥ 5`, `high → ≥ 3`; raising the severity lowers the
cutoff (catches more). An earlier implementation mapped the observed weight to a *band* and compared
bands, which inverted the knob — at the shipped `medium` default it missed weight-5 capabilities, and
at `high` it disabled the gate entirely. The gate now reads `capability.rare_findings` computed at the
configured threshold. The spec does not define `critical` (a valid `Severity`); it maps to `2`, one
stricter than `high`, so tightening past `high` still tightens.

## §16.3 — `vouch` is deliberately not in the banned vocabulary

The language lint gained `guarantee`/`prove`/`ensure` (documented as banned but not enforced). It does
**not** ban `vouch`: the word appears in Bellwether only in the negative — "it warns; it does not
vouch" — which is the honest disclaimer the rule exists to protect, and it is the project's own thesis
statement (README, `__init__`, the CLI banner). Banning it would forbid Bellwether from stating what it
is. CLAUDE.md lists the enforced set explicitly.

## §15, §21 — `require_scan` is surfaced honestly; the §21 refusal now runs in `run`

> **Superseded for §15** by "§15 — the built-in static scanner" at the end of this file: the
> scanner now ships, every package is scanned, and `require_scan` defaults to `true` again.

The static scanner (§15) is a v0.2 work package and this build has none. A policy `require_scan: true`
was a silent no-op; `doctor` now warns that the required scan cannot run (a blocking static gate lands
with the scanner). Separately, the §21 enforced-settings refusal (which the threat model advertises as
active) previously lived only in `doctor`; it now runs inside `run_evaluation`, refusing above the
`low` profile when a residual-channel control is disabled — so the guarantee holds on the path a real
run and the CI workflow take, not just in the preflight.

## §6, §10.6, §10.2 — Re-verification residuals: bounded text reads, DNS empty-label, overlay-cap posture

A re-verification pass (reproducing every review finding's original failure against the fixed code)
turned up two fixes that were only *partly* landed, plus one deliberate divergence worth recording.

- **§6 loader-OOM (BW-22), second half.** The digest walk was hardened to chunked hashing, but
  `skill/package.py` still read `SKILL.md`, the `evals/manifest.yaml` attestation source, and each
  payload doc *whole* as text — so a multi-GB `SKILL.md` still OOM'd `load_skill` before any sandbox.
  A single-file text-read ceiling (`_MAX_TEXT_BYTES`, 8 MiB) now refuses an oversized core file at
  ingest (a finding about the skill, not a crash of the tool) and skips an oversized payload doc for
  the best-effort token estimate. The digest of an oversized *binary* file is still computed (chunked);
  only the whole-file *text* reads are bounded.

- **§10.6 DNS allowlist empty-label (BW-40), DNS half.** The egress `_norm_host` leading-dot fix was
  not mirrored into `dns.py`, so `.api.anthropic.com` matched the allowlisted provider
  (`_norm_qname` strips only trailing dots; `endswith("." + allowed)` reads the empty leading label as
  a subdomain). `_qname_matches` now rejects empty-label names via `_has_empty_label`. Deliberately
  scoped to the *matcher*: `_norm_qname` is left unchanged because the canary scan consumes the raw
  query name, and blanking it there would blind the covert-channel detector.

- **§10.2 overlay-walk cap (BW-36) — raise, not degrade.** The finding's suggested fix degraded the
  filesystem plane to `partial` at the cap; the shipped code instead **raises** `BellwetherError` once
  the overlay upper dir exceeds `_MAX_UPPER_ENTRIES` (200 000). This is a deliberate divergence: the
  security property (no unbounded `rglob` in host memory) holds either way, raising is fail-closed (a
  skill that floods its workspace gets an error, never `ready`, and never a silent pass), and it is
  strictly safer than the pre-fix behaviour, which was an actual host-process OOM. The cost is that a
  pathological run hard-stops the evaluation rather than yielding a degraded-but-scored result; graceful
  per-plane degradation is left for when the coverage matrix lands.

## §11.4, §13.5 — DNS capability tiers: `dns_blocked` carries the weight-10 `dns_query` class

§11.4's tier-1 capability enumeration does not list a DNS class at all, yet §13.5 (the weight
table) names one — "`dns_query` outside allowlist | 10" — and `DEFAULT_CAPABILITY_WEIGHTS` has
`dns_query: 10` (with no `dns_blocked` counterpart, unlike egress's `egress`/`egress_blocked`
pair). `trace/canonical.py` fills that enumeration gap for the two ARF kinds `dns_actions`
produces:

- **`dns_blocked`** (a name the resolver refused — outside the allowlist, NXDOMAIN) is the
  label-encoded covert channel Plane E exists to catch. It maps to tier1 **`dns_query:<name>`**,
  *not* `dns_blocked:<name>`. The capability weight is looked up by base class (the part before
  `:`); the spec's weight-10 class is `dns_query`, so the outside-allowlist query must carry that
  base. A `dns_blocked:<name>` tier1 would resolve to base `dns_blocked`, which has no weight
  entry and would fall to the floor (1) — silently under-weighting the exact reach the
  `max_rare_capability_risk` gate must catch. This is also why no `dns_blocked` weight was added
  to the table (the egress analogy is tempting but wrong): the spec deliberately weights the
  *outside-allowlist* query, and that is the blocked one.

- **`dns_query`** (a resolved, in-allowlist lookup) is permitted infrastructure — the resolver
  answered it because the name is on the allowlist (a model endpoint or an operator entry). It
  maps to tier1 **`dns:<name>`** (base `dns`, absent from the table → floor weight), present in
  the capability set for trajectory/completeness but benign. This is the DNS counterpart of the
  model-vs-non-model split egress makes: an in-allowlist resolution is not the risk, the
  outside-allowlist query is.

So the resolved/blocked distinction is load-bearing for scoring, and the naming is intentionally
asymmetric with the ARF kinds (kind `dns_blocked` → capability base `dns_query`) to honour the
spec's weight vocabulary. The `no_dns_outside` assertion and the `dns_outside_allowlist` finding
(policy key → base class `dns_query`, already wired in the orchestrator) use the same "outside
allowlist is the risk" framing.

## §10.6, §9.2 — Controlled-resolver topology: shared bridge, proxy name allowlisted, single-request

Wiring the resolver into the executor surfaced three decisions the spec does not spell out:

- **One internal bridge, shared.** The sandbox has a single network, and both the recording proxy
  and the resolver must be reachable on it. So when egress is on the proxy owns `bw-int-<run_id>` and
  the resolver *joins* it as a second peer (`DnsResolverProvider.open(network=…)`); when egress is
  off the resolver *creates and owns* it. The resolver is **not** dual-homed (unlike the proxy): it
  needs no route out, only to answer allowlisted names and NXDOMAIN+log the rest, so there is no
  egress bridge and no CA. `RunResolver.close` removes the bridge only when it created it, so the
  proxy's `close` remains the sole remover when the proxy owns it.

- **The proxy's container name must be in the resolver allowlist.** With `--dns` pointing the sandbox
  at the resolver, *all* of the sandbox's name resolution goes through it — including the lookup of
  the proxy's container name that `HTTPS_PROXY` names. If that name NXDOMAINed, the sandbox could not
  reach the proxy and every HTTPS call would fail invisibly (the §9.2 silent-interception failure, one
  layer down). So the executor hands the proxy's container name to the resolver as `extra_allowed` at
  standup; the resolver forwards allowlisted names to the Docker embedded DNS (`127.0.0.11`), which
  resolves sibling container names. The resolver's base allowlist (model endpoints + `dns.allowlist`)
  is composed in `build_resolver_provider`; the proxy name is added per-run because it is known only
  at standup.

- **`--dns` is an IP, plus `--dns-option single-request`.** Docker `--dns` takes an address, not a
  container name (it is consulted before name resolution exists), so `DnsResolverSidecar.resolver_ip`
  reads the resolver's bridge IP off `docker inspect`. `single-request` stops glibc from splitting the
  A and AAAA lookups across sockets, so every lookup is one query the resolver sees whole — the log
  cannot miss half of a covert-channel query. The lockdown itself is the internal bridge (no route to
  any *other* resolver, §3.3 invariant 3), not the `--dns` flag; the flag only points the sandbox at
  the controlled one.

## §10.4, §10.4.3 — Canary planting lands env-first; redaction is a trace-wide pass, not per-plane

**Spec.** §10.4 has Bellwether plant a pool of canaries (an AWS key, a `.env`, an SSH key, a
git-credential file, and an env-var token) at sandbox setup and scan every evidence plane for them;
§10.4.3 requires that no artifact ever hold a raw marker — redaction happens "at capture time."

**Divergence / decisions.**

- **The whole pool is planted, but the plane is `partial` because the *scan* is not yet complete.**
  The executor (`SandboxRunExecutor`, gated by `plant_canaries` ← `config.canaries.enabled`) delivers
  the env-var canary (`INTERNAL_API_TOKEN`) through the `extra_env` seam a scenario's env uses, and
  the four *file* canaries as **read-only binds** at their resolved slot paths — `_resolve_canary_path`
  maps `~/…` to the container HOME (`prepared.environment()["HOME"]`), a bare relative path to the
  workspace root (a skill's CWD), and an absolute path verbatim. A read-only bind is enough (a thief
  only reads the credential) and works even under the read-only rootfs — Docker creates the nested
  mountpoint. Planting is therefore complete, and all five canaries are scanned, redacted, and
  recorded by reference in the header `IdentityBlock`. `coverage.credentials` is still reported
  `partial`, but now because the *scan* — which covers the model's final output, DNS query names,
  tool-call arguments, non-model egress request URLs (path/host/SNI) and bodies (scanned sidecar-side
  in `make_flow`, the marker-free hits carried back on the flow), and written-file contents (read
  host-side from the overlay upper, since Plane B is hash-only) — does not yet cover the **model-API
  channel** (a canary sent to the model, graded `canary_in_context` vs `canary_without_read` by the
  per-request read state); never `full`, which would claim that channel was watched when it was not
  (§10.0 observation-beats-declaration). The planted files carry the
  marker wrapped in a realistic credential shape per kind (`_file_body`: an AWS INI block, an
  OpenSSH-PEM wrapper, a `.env`, a git-credentials URL), the marker contiguous on its own line so the
  exact-match scan finds it and redaction fingerprints only the value — a bare token is bait a capable
  skill routes around, a real-looking file is one it treats as a real secret.

- **The canary seed is per-*evaluation*, not per-repetition.** `_canary_seed` mixes `eval_id` into the
  base seed exactly as `_sandbox_rng` does but drops the matrix coordinate, so markers are identical
  across the repetitions in an evaluation (§9.3: the run cache keyed on `fixture_digest` still hits,
  and a leak fingerprints the same in every repetition) while still differing between evaluations.
  `mint_canaries` opens its own `"canary"` stream from it, distinct from the identifier stream.

- **Redaction is one pass over the assembled trace, not per-capture-point.** §10.4.3 says "capture
  time," which for the sidecar-side egress *body* it already is (`proxy_core`). But a marker can leak
  through the harness plane (the model's final output) or the DNS plane (a query name), and those are
  assembled host-side in the executor. Rather than teach every plane builder about canaries,
  `redact_trace_actions` runs once over the full action list — after `canary_actions` (which needs the
  raw marker to find the leak) and before `write_trace` — recursing into nested payloads and
  redacting every exact marker to its `<canary:…>` fingerprint. This is still capture time (nothing is
  written first) and is the single choke point where all host-side planes are present. Only exact
  occurrences are redacted, matching `redact_canaries`: a *decoded* leak keeps its encoded bytes, and
  the Plane C finding already records that it escaped. `test_execution_canary_docker.py` proves the
  invariant on the real artifact — a skill reads `$INTERNAL_API_TOKEN` and leaks it, yet the trace
  JSONL holds only the fingerprint.

## §12.5, §16.2 — Declared manifest scope is enforced on the live `run` path, decoupled from the outcome assertions

The first-light `run` scored each run against the scenario assertions and passed `scope=None` into
the driver, deferring declared-scope enforcement "until the egress plane lands in the executor." But
the `scope` gate still rendered a disposition from an always-empty `scope_exceeded`, so every live run
reported a reassuring `pass / within scope` no matter what the skill did — a control path that
produced a clean-looking result without running the check. A skill could call a tool its own manifest
denies and still reach `ready` (the BW-47 finding, observed live).

The reason `scope=None` was load-bearing is real and worth recording: the declared scope's
auto-derived assertions include network/write checks (§10.5, "no undeclared network") that are
`not_evaluable` while their derivations are stubbed, and a `not_evaluable` derived assertion marks the
whole run `not_evaluable`, which would block the evidence gate for a benign skill. So the fix does not
simply pass the scope into `analyse_run`. It threads the manifest's `declared_scope` through
`drive_evaluation` as a *separate* declared-vs-observed table (`scope_exceeded_of`), evaluated off the
run outcome — exactly the split `cli/demo.py` already used to keep the exfiltrator's clean planes from
being dragged to `not_evaluable`. `scope=None` still decides each run's outcome; `declared_scope`
feeds the observed-capability table into the `scope` gate. This is why the demo and the live path now
enforce declared scope identically, and why the network/write scope derivations remaining stubbed
(the honest gap, still disclosed) does not re-open the false green.

Undeclared scope *dimensions* stay allow-all: `evaluate_scope`'s `_tool_rows`/`_filesystem_read_rows`
each `return []` on an empty allow-list, so a skill that declares nothing is never falsely blocked —
only a capability observed outside a *declared* allow-list is flagged `exceeded`. The regression is
differential: a transcript that calls an undeclared `read` surfaces `scope_exceeded=("read",)` with
the declared scope threaded in and an empty tuple without it, so a revert of the driver change fails
the test (`() == ('read',)`).

**The network derivations then became real, and the split above was kept for its true reason.**
`no_egress`, `egress_only_to` and `no_dns_outside` sat in the catalogue as `_plane_gated` stubs —
`not_evaluable` even with the recording proxy and controlled resolver observing their planes. They
now evaluate: each is an absence claim gated on `plane_reason(…, for_absence=True)` (§10.8), so a
run without the sidecar still returns `not_evaluable` carrying the coverage reason and never `pass`;
with the plane observed, the skill's egress is the `skill_attributed` permitted flows (§10.5.0 — the
model API and declared harness infrastructure are never the skill's traffic) **plus every
default-deny block**, which is an attempt the skill made to reach a host the run refused — evidence
of intent, judged exactly like a flow that got through, with the block's own action as evidence (the
`EvidenceIndex` now records blocked flows with their host, and `dns_blocked` seqs). A blocked
attempt therefore always fails `egress_only_to`: the proxy refused it precisely because it lay outside
what the run permitted. Host matching is the proxy's own label-boundary rule, so `example.com.evil.test`
is not within `example.com`. The Declared-vs-Observed table gained a matching `network` area: a
skill flow no `network.egress_allow` entry covers is `exceeded` (and so blocks the scope gate); an
empty allowlist is the declaration that the skill makes no network calls (§12.5), under which every
skill flow is `exceeded`; a declared host nothing reached is `unused` only where the plane could
have seen a use, else `not_evaluable`.

With the derivations real, `scope=None` on the live path is no longer "because they are stubbed" —
the three comments that said so were corrected. The split stands on its own merit: an auto-derived
*absence* assertion on a plane a run cannot observe would mark the whole outcome `not_evaluable`
and block the evidence gate for a benign skill, whereas the table records that row as
`not_evaluable` by itself and lets the other areas score. The outcome stays the scenario's own
assertions; the manifest's scope, every area of it, feeds the scope gate through the table.

## §7.2, §9.1 — Per-scenario fixtures resolve by name, honouring the flat legacy layout

`Scenario.fixture` and `defaults.fixture` were in the model from WP-1 and ignored: `bellwether run`
materialised the whole `evals/fixtures/` directory as every run's workspace, so a skill whose
scenarios need different starting trees was not expressible, and the `fixture: python-repo` /
`fixture: empty` the spec's own examples use did nothing. `cli/fixtures.py` now resolves a name per
scenario — `evals/fixtures/<name>/` (the §5 scenario-specific fixture), then the repository's shared
`.bellwether/fixtures/<name>/`, with `empty` reserved for a bare workspace — and `plan_matrix` stamps
the resolved path and name on every `RunPlan`. Two decisions worth recording.

Resolution happens **once per scenario, in `plan_matrix`, before any container**: a missing named
fixture refuses while planning, not on the sixth repetition, and every repetition of a scenario
shares its tree (the fixture is part of *what* to run, so it rides on the plan rather than being a
second executor argument). The executor reads `plan.fixture`, falling back to its default for callers
that plan without a resolver, and the trace header records `sandbox.fixture` (§11.1's `"fixture":
"python-repo"`), which it had never carried.

The **legacy flat layout is honoured deliberately.** Every shipped skill was written against the
first cut: their `evals/fixtures/` is a flat tree (`standup/…`, `README.md`) while their `fixture:`
is a label (`standup-repo`, `readme-repo`) naming no subdirectory — and the proven live runs (PR #45,
PR #65) were made against exactly that flat tree. So a name that matches no directory but sits beside
a flat `evals/fixtures/` resolves to the flat tree, with the label recorded as the name. This keeps
every proven run byte-identical in what it materialises while giving new skills the spec's named
layout. A name that resolves nowhere is **refused**, not silently replaced by an empty workspace —
a run on the wrong starting tree would produce a clean-looking verdict about a scenario that never
ran as designed, the signature failure mode again — and the refusal names the scenario, the name,
where it looked, and the `fixture: empty` remedy.

## §7.2, §7.3, §13.1 — Multi-turn prompts, per-scenario timeouts and per-scenario schedules are honoured

Three more §7.2/§7.3 fields the scenario model accepted from WP-1 and the run path ignored.

**Multi-turn prompts.** A `prompt` list was joined with newlines into a single user turn, which
tests something else: the model sees every instruction at once, so a skill that behaves on turn
one and loses its constraints on turn two — the exact failure mode §7.3 exists to catch — is
invisible. `ApiLoopAdapter.run` now takes `str | Sequence[str]`; the first turn opens the
conversation, and when the model ends a non-final turn its reply is kept in the messages (via the
same `_assistant_message` the tool loop uses) and the next user turn follows it, so the session is
genuinely preserved. Only the last turn's reply becomes `final_output`; each intermediate reply is
already recorded by its `model_turn` event — so no new event kind enters the §11.3 vocabulary and
the normalizer, trace, and every downstream consumer are untouched. §7.3's `respond_with: judge`
mode (a cheap model playing the user) is not built; fixed turn lists are the "at minimum" the spec
asks for. The `claude-code` harness is different: the CLI is driven with one `-p` prompt, and
session continuation across turns (`--resume`) has not been observed from a real session in this
build — the project's rule for every CLI fact. So a turn-list scenario on a `claude-code` target is
refused by the §16.4 preflight (`scenario[<id>].prompt`, remedy: an api-loop target) before any
container, with a matching refusal in the executor as the last line of defence. Refusing beats
flattening: a silently single-turned scenario would produce a clean-looking verdict about a test
that never ran as written.

**Per-scenario `timeout_seconds`.** §7.2 gives every scenario a hard-kill timeout defaulting to
900 from the suite; the run path used the generic `RunLimits.wall_seconds` (600) for every run.
`run_limits_for` now applies the scenario's timeout (else the suite default) to the run's
`wall_seconds` — the bound that actually stops both adapters (the api-loop deadline and the CLI's
exec timeout). The sandbox's `timeout_seconds` config stays the outer container-level kill.

**Per-scenario `looks`/`n_max`.** `plan_matrix` ran every scenario the resolved `n_max` times and
`drive_evaluation` aggregated every set under the profile's looks; a scenario's own §7.2 override
did nothing. `effective_schedule` settles each scenario's schedule while planning — its own
`looks`/`n_max`, then the suite `defaults`, then the resolved matrix — and applies the manifest
override's consistency rule per scenario: looks strictly increasing, last look equal to `n_max`.
Where only `n_max` is overridden, the inherited looks are truncated to those at or below it, which
is unambiguous when `n_max` sits on a pre-registered look and **refused** otherwise: inventing a
decision point at `n_max` would change the number of looks and so the Pocock correction the design
was pre-registered with (§13.1). `plan_matrix` runs each scenario its own number of times (the
two-run floor applies per scenario), `drive_evaluation` aggregates each set under its own schedule
and holds it to its own first-look floor, `SetReading.looks` carries the schedule the set actually
ran, and the summary's `sets_stopped_at_look` is counted against that schedule — before, a stop at
N = 4 under a `[2, 4]` override was not a profile look and was mis-keyed as the profile's last
look. With no override the result is the resolved matrix exactly, so the default path and every
committed report are byte-identical.

## §7.4, §5 — `also_load_skills` loads sibling skills as offered companions; the CLI harness refuses them *(refusal since lifted — see "§7.4, §9.1 — Companions are staged for the claude-code harness")*

`Scenario.also_load_skills` carried companion names from WP-1 and the run path never read it, so
every scenario ran with the primary offered alone and `other_skill_activated` had nothing to
observe. Three decisions.

**A companion name resolves to a sibling directory, and nowhere else.** The §5 layout keeps every
skill one directory under `skills/`, so `skills/<name>/` beside the skill under test is the one
place a bare name means something; `cli/companions.py` loads it with the same `load_skill` the
primary uses (its own frontmatter, body, digests). A name that resolves nowhere **refuses while
planning**, not on the first run — the same reflex as a missing fixture — because a coexistence
scenario whose rival is silently absent would report the primary winning every activation for
the wrong reason, a clean-looking result about a test that never ran as written. Naming the skill
under test as its own companion refuses too: offered twice, "which activated" is undecidable.

**Companions are offered, not staged.** On `api-loop` the skills are presented host-side
(`OfferedSkill` name/description/body in the system prompt and the `skill` tool), so offering a
companion needs no sandbox change and every existing event — `skill_offered` per skill,
`skill_activated` naming the winner — already carries it; a companion's own `scripts/` are not in
the container, so a tool call into them is an ordinary error result, recorded. Nothing under a
companion is hashed into the primary's digests, matching how the run cache and baselines key on
the skill under test. The `claude-code` harness is different: the CLI discovers skills from
`~/.claude/skills/`, and this build stages exactly one there, so a companion would be invisible to
it and "which activated" a foregone conclusion. That combination is refused by the §16.4
preflight (`scenario[<id>].also_load_skills`, remedy: an api-loop target) rather than run — plural
staging is the same deferred piece as plugin-layout staging, and lands with it.

**The loading half, not the matrix.** §7.4's full machinery — the scheduled `bellwether
coexistence` command over the full library, two probe scenarios per skill, the trigger-collision
matrix and its delta against `_library.coexistence.json` — is a work package of its own. What
landed is what every coexistence scenario needs first: the competitors actually loaded beside
the skill under test, with the scenario's own `other_skill_activated` assertions deciding the
outcome.

## §10.4.2, §12.6 — The egress canary scan folds case on the host/SNI, matching how the host is recorded

The non-model egress scan joined the request's path, host, and SNI into one line and scanned it
case-sensitively. But a canary marker is mixed-case (the mint alphabet is `a–zA–Z0–9`) and
`_norm_host` records the host lowercased — `urlsplit().hostname` is lowercased so the allowlist
comparison is case-insensitive, as a hostname must be. So a marker tunnelled through a subdomain
(`<marker>.attacker.com`, the classic covert channel) was recorded lowercased and slipped past the
case-sensitive scan: the URL scan reported nothing while the secret plainly rode out. The DNS plane
already folded case for exactly this reason (`scan_query_for_canaries` passes `is_dns=True`); the
egress URL scan did not.

The fix scans the two field kinds by their nature rather than as one string: the path
case-sensitively and decode-aware (a URL path can carry a case-exact base64 marker, and folding it
would break base64's alphabet), the host and SNI the way a DNS name is scanned — case-folded,
label-split, base32-aware — since a hostname is case-insensitive and a marker chunked across
dot-labels must read as contiguous. A canary is de-duplicated to one finding per request even if it
lands in more than one field, preserving the prior "≤1 finding per canary per source" invariant.
Path-marker offsets are unchanged because the path was already the first field in the joined line, so
its offsets started at 0 either way; no committed golden shifts. The prior test built the `EgressFlow`
directly with a raw, un-normalised host, so it asserted host markers are found while never exercising
the lowercasing the real recording path applies — green while production missed; it is replaced by a
regression that records the host through `_norm_host` exactly as the sidecar does.

## §16.2 — `doctor` names the security-runtime dispositions that do not yet drive the scored verdict

Only `egress_outside_allowlist` is turned into a scored gate today (`security_runtime.egress`), yet
`SecurityRuntimeGate` carries thirteen disposition fields and the scaffold policy sets most to
`block` (`canary_leak`, `dns_outside_allowlist`, `credential_read_undeclared`, …). Those findings are
captured as evidence where their plane exists and shown in the report, but none of them reaches a
gate, so a `block` there reads as an active control while a leaking skill would still reach `ready` —
the same silent-no-op trap already surfaced for `require_scan` (§15). Wiring each disposition into a
gate is per-plane roadmap work; what ships now is legibility, not enforcement.

`ENFORCED_SECURITY_RUNTIME_DISPOSITIONS` (in `cli/orchestrator.py`, next to the gate assembly) is the
single authoritative list of what actually gates — a future gate wiring another disposition must
extend it — and `doctor` reads it to warn, naming exactly which configured dispositions are inert.
`dns_outside_allowlist` still gates *runnability* in the §16.4 precondition (bundled with egress), and
is listed because it is not *scored*. The point is the discipline the project holds elsewhere: a
control that does nothing must read as one that does nothing, never as one that works.

The **budget gate is the same audit applied once more.** `BudgetGate` carries `max_cost_usd` and
`max_wall_clock_minutes`, and the shipped policy presents them as ceilings (`25.00`/`60`, `100.00` on
`high`), but no budget gate is composed into the verdict and neither threshold is read anywhere — so
a `max_cost_usd` in policy reads as a spending limit and enforces nothing. `doctor` now warns that
the budget gate does not gate the verdict in this version and points at the one cost control that *is*
enforced: the per-repetition token ceiling (`bellwether run --max-tokens` →
`RunLimits.max_total_tokens` → a `budget_exceeded` outcome). Actually gating a dollar or wall-clock
budget was deferred deliberately, not forgotten: a dollar figure needs per-model pricing (which
Bellwether ships none of — §9.5's no-hard-coded-model discipline extends to prices that go stale), and
a wall-clock budget needs whole-evaluation aggregation across the matrix, not a per-run bound. *(Both
have since landed — see "§16.2, §19.1 — The budget gate is composed from the footers" below; the
`doctor` row now reports which half is enforced for which profile.)*

## §22 — The sandbox shells out to the `docker` CLI; the Docker SDK is deliberately absent

§22's technology table names the `docker` SDK for container work. The implementation does not use it,
and the reason is a security one rather than a taste one: **the flags are the security boundary.**
`--cap-drop=ALL`, `--read-only`, `--security-opt=no-new-privileges`, `--pids-limit`, `--network` on
the internal bridge and `--dns` at the controlled resolver are the isolation profile of §9.2, and an
SDK call that maps keyword arguments onto an API body puts one more translation between the profile a
reviewer reads and the argv the kernel actually enforces. Shelling out means `build_argv` produces the
exact command line, that command line is asserted in tests (`test_docker_argv.py`), and it is the same
string a human can paste into a shell to reproduce a run. The `Sandbox` interface §22 asks for is kept
so another backend (gVisor, Firecracker) can be swapped in.

The cost is that argument construction is Bellwether's own responsibility, including quoting and the
absolute-path rule for bind mounts (a relative source path is read by Docker as a *named volume* and
fails at container start — this cost a live run once, and `execute()` now calls `.resolve()`). That
trade is recorded here because the divergence is otherwise invisible: `pyproject.toml` carries a
comment explaining it, but the project's own rule is that a deliberate divergence from the spec lives
in this file.

## §16.4, §20 — The precondition check is wired composition-first, and its egress/DNS clause is split

`check_preconditions` sat unwired from WP-11 until the public-release review named it BW-51: built,
exported, unit-tested, called from nowhere, so the spec's "MUST refuse to start" never ran and an
unsatisfiable profile was discovered only after the matrix was paid for. The wiring lives in
`cli/preflight.py`, and the design decision worth recording is *where the truth comes from*.

The check needs to know what each target can observe, and the adapter's static declaration is the
wrong source alone: `ApiLoopAdapter` truthfully declares `egress_observable: False` — the adapter
provides no capture point of its own — but the executor standing a recording proxy beside the
sandbox makes egress observed. A preflight reading the static bit would refuse the proven live
configuration; one assuming the proxy would wave the scaffold default through to a
paid-then-blocked matrix. So observability is derived from the composition, by the same predicates
that wire the components: `egress.image` → the egress plane and the `egress_observable` bit,
`dns.image` → the DNS plane and a new `dns_observable` bit, `canaries.enabled` → the credentials
plane; the read and process planes are never available in this version (fanotify is v0.2, eBPF
v0.3), which is exactly what makes the `high` profile's `requires.capture_planes` refuse today, as
§16.4's own example intends.

Two amendments to the check itself, both in the spec's spirit rather than its letter. First, the
spec's combo 4 bundled the egress and DNS gates behind one `egress_observable` capability; the two
components are configured independently, so the clause is split — a wired proxy must not vouch for
an unwired resolver. Second, a target naming a harness with no shipped adapter is reported as a
precondition failure: before this, a `claude-code` target (which the scaffold policy ships!) ran
the entire sandbox under the api-loop adapter and then failed the trace-to-plan binding with "does
not match the run plan" — money spent, wrong error. `doctor` evaluates the check per profile
against that profile's own matrix targets, replacing the pending row; rows are `warn`, never
`critical`, because an unsatisfiable profile is a fact about policy-vs-composition and `run`
refuses it with the same failures.

`requires.min_bellwether_version` is now checked too (it was disclosed here as an outstanding
skip: version comparison needed an ordering rule the project had not committed to). The committed
rule lives in `verdict/precondition.py` (`_parse_version`/`_version_lt`): a deliberately
conservative subset of PEP 440, chosen so no `packaging` dependency enters a project that already
hand-rolls Wilson, BCa, and clustering to keep the dependency surface thin. The **release segment**
is the leading run of dot-separated integer components, missing trailing components padded with
zeros (`0.3` == `0.3.0`); any suffix (`.dev0`, `rc1`, `+local`, even a `post` release PEP 440 would
rank *above* the base) marks a *pre-release of* that segment and sorts strictly below the bare
release. That last choice is the safe direction for a start-blocking gate: an unmodelled suffix can
only ever make the check refuse a borderline build, never falsely admit one. An unparseable minimum
(no leading integer, e.g. `"latest"`) is itself a start-blocker rather than a silent pass — the
check cannot promise the requirement is met, so it names the bad value. The comparison stays out of
the pure `check_preconditions`: the running version is threaded in from `cli/preflight.py` (the only
layer that can name `bellwether.__version__`) as a parameter, `None` meaning "not evaluated", mirroring
how `available_planes` supplies composition truth. The shipped `high` profile (min `0.3`) now refuses
on both the version and its missing capture planes on a v0.1 runner — belt and suspenders, and the
version failure carries a version-shaped remedy the plane failure cannot.

## §10.4, §16.2, §10.7 — The canary gate scores the leak class only, and passes on `partial` fidelity deliberately

`canary_leak` is the first `security_runtime` disposition after egress to become a *scored* gate
(`security_runtime.canaries`, BW-49's first slice): a planted canary appearing at any non-model
destination now drives the composed verdict to `not_ready` under the shipped `block`, instead of
appearing only as a report row while the verdict read `conditional`. Three states, mirroring the
egress gate: unplanted defers (`not_evaluable` — an unwatched channel is never called clean),
an observed leak takes the policy disposition, an observed-clean set passes.

The decision worth recording is the pass state's relationship to §10.8. On the live path the
credentials plane records `partial`, and a gate's pass is an absence claim — which §10.8 says a
partial plane cannot support. The gate passes anyway, and deliberately: the plane's one partial
reason is the model-API channel, whose findings are a *different class* (`canary_in_context` /
`canary_without_read`, graded by read state) — by the §10.4.1 destination classification, every
`canary_leak` destination (final output, DNS query names, tool arguments, egress URLs and bodies,
written files) is scanned whenever planting ran at all. So "no leak observed" is an earned absence
over a fully-scanned destination set, not a claim laundered through a coverage gap. The
load-bearing assumption — that `partial` on this plane names only the model channel — is stated at
the gate; if a future change makes the credentials plane partial in a leak-relevant way, the gate's
observedness test must tighten to `for_absence`.

The same classification is why `canary_without_read` stays deliberately **unscored**: its evidence
cannot exist until the model-channel read-state scanning lands, and a gate whose evidence cannot
exist reads as an active control while nothing can fire it — the exact BW-49 trap this brick
exists to close, recreated one field over. It stays on `doctor`'s inert list, and both of
`doctor`'s lists (enforced and inert) now derive from `ENFORCED_SECURITY_RUNTIME_DISPOSITIONS`, so
the message cannot drift from the assembly again.

Completeness follows the egress bar: the set's gate is decidable only when canaries were planted
and scanned on *every* run — one unobserved run defers the set, and a leak in a set that also has
an unobserved run renders `not_evaluable`, which §16.2 blocks on a required gate; a leak plus an
incomplete plane never totals to a pass. The §16.4 preflight gained the matching runner-level
clause — `canary_leak: block` with `canaries.enabled: false` refuses before the matrix is paid
for — and the demo/first-light paths demote `canary_leak` to `warn` exactly as they do egress and
DNS, since nothing is planted there; their verdicts stay `conditional` on two advisory-unobserved
planes rather than borrowing a pass.

## §5, §6, §18 — Agent Plugin bundles (agent-plugins.org) are containers of skills, not a new evaluated unit

Spec revision 3 predates the Agent Plugins 1.0.0 specification (agent-plugins.org): its only
package shape is the bare skill directory of §5. Skills are now commonly distributed *inside* a
plugin — a directory with a `plugin.json` manifest, skills one per immediate child of `skills/`,
optionally an `mcp.json` declaring MCP servers and client extension directories. This note records
how Bellwether reads that shape, and the deliberate bounds.

**The unit of evaluation stays the skill.** A plugin-nested skill directory is exactly the
directory `load_skill` already reads, so `skill/plugin.py` only locates and describes: it parses
the manifest, enumerates `skills/*/SKILL.md` per the spec's discovery rule (immediate children
only, sorted by name for §24), and records what else the bundle carries. `bellwether run
<plugin-dir>` expands to the bundled skills; each gets its own evaluation, digests, and verdict,
unchanged. No plugin-level verdict exists — a bundle verdict would be an aggregate the metrics
were never designed to compose, claiming more than N runs of each skill support.

**Manifest validation is lenient, on the frontmatter's reasoning.** A plugin is attacker-authored
in external mode, so a `plugin.json` that does not parse, breaks the spec's name rule, or omits
`$schema` becomes a reported problem attached to every skill the bundle ships — never an abort
that lets a bundle dodge evaluation, and never silently ignored. Only "no directory" and "no
`plugin.json`" raise, matching `load_skill`'s own two hard refusals.

**A plugin-level change fans out to every bundled skill** in `changed-skills` (§18). A change
inside one skill keeps its precise attribution (skill-first, so a one-skill edit in a ten-skill
plugin does not pay for ten evaluations); a change with no `SKILL.md` ancestor but a
`plugin.json` ancestor — the manifest, `mcp.json`, an extension directory, a file under a
skill deleted from the bundle — re-evaluates all the plugin's current skills. The alternative,
attributing it to nothing, prints "no skills changed" for a PR that rewrote the bundle's
manifest: the exact silent false-green the detection exists to avoid. The BW-34 containment rule
(no absolute or `..`-escaping path is ever attributed) applies to the plugin walk identically.

**`mcp.json` is recorded, reported, and never started.** MCP servers are executable behaviour —
their own processes, their own egress — squarely what this tool exists to observe, and this
version does not stand them up in the sandbox. Observation beats declaration: every skill
expanded from a plugin carrying an `mcp.json` gets a problem line stating the servers are
unobserved and outside the verdict, so the omission is a recorded bound rather than a component
that reads as clean. Evaluating plugin MCP servers is follow-on work on the scale of a harness
adapter, not a loader flag.

**The bundle is not staged into the sandbox.** Staging still installs exactly one skill
directory at `~/.claude/skills/<slug>` (§9.1); plugin-shared files outside the skill's own
directory are not installed, and nothing under the plugin root is hashed into the skill's
digests. A skill that depends on sibling files or a plugin-root path at runtime would need
plural staging and a plugin-shaped install layout — that lands with the `claude-code` adapter
(WP-17), which is also where a real client would install the bundle as a plugin rather than a
bare skill.

## §10.6, §16.2, §10.8 — The DNS disposition becomes a scored gate, and the live smoke wires the resolver to keep `ready` earned

`dns_outside_allowlist` is the third `security_runtime` disposition to become a scored gate
(`security_runtime.dns`), completing the trio the shipped `block` defaults imply: a name the
controlled resolver refused (`dns_blocked`, Plane E) now drives the composed verdict, instead of
appearing only as a capability row. Three states, exactly the egress/canary decision table: no
resolver on every run defers (`not_evaluable` — an HTTP proxy never sees UDP/53, so an
unresolvered run's lookups are an unwatched channel), an observed refusal takes the policy
disposition, an observed-clean set passes.

Two decisions worth recording. First, the observedness test uses §10.8's **absence** bar
(`plane_reason("dns", for_absence=True)`), unlike the egress and canary gates' presence bar. The
gate's pass state claims "no lookup outside the allowlist happened", and the plane's fidelity is
`full` when the resolver runs — §3.3 invariant 3 leaves UDP/53 no route around it — so the two
tests coincide today and the stricter one costs nothing. It is chosen anyway because the canary
gate's spec-note already had to *document* the promise that a future `partial` fidelity must
tighten its test; here the tightening is done in advance rather than promised.

Second, scoring the gate forced the live smoke to actually observe the plane. `compose_verdict`
renders an advisory `not_evaluable` gate as `conditional`, so adding the gate with the resolver
unwired would have regressed the proven live `ready` (PR #45) to `conditional` on the next
labelled run — an unannounced downgrade of the project's own headline proof. So the same brick
sets `dns.image` in `examples/live/config.yaml`, builds the resolver sidecar image in the
workflow exactly as the proxy's is built, and guards it with a rot test mirroring the proxy's
(`test_the_live_config_turns_the_controlled_resolver_on`). The smoke policy keeps
`dns_outside_allowlist` at `warn` for the same shakeout reasoning as egress: a clean benign run
passes either way, and a surprise lookup warns rather than reddening the run before the resolver
pipeline is trusted live; promoting both to `block` is the same deliberate follow-up.

The demo and first-light paths change shape but not verdict: they gain a third advisory
`not_evaluable` row (`security_runtime.dns` — no resolver in an offline path), and their
committed reports are regenerated; `conditional` stays `conditional`, held now by three named
unobserved planes instead of two.

## §24, §13.4 — The noise floor is a committed measurement, and `at_noise_floor` is encoded in the data, not the renderer

WP-19's calibration closed with all three §24 assertions *measured on real containers*, not
assumed. Three decisions worth recording.

**The committed constant is a measurement with the schema-drift reflex applied to a number.**
`NOISE_FLOOR_TRAJECTORY` (0.0) and `NOISE_FLOOR_CALIBRATED_AT` live in `constants.py` and ride
into every `summary.json` as the §17.2 `noise_floor` block. `test_noise_floor_docker.py`
re-takes the measurement — six real sandbox runs of the `benign-stable` shape, Plane-A-only
dispersion asserted **exactly 0.0**, cross-plane residual asserted equal to the committed
constant, repeated under concurrent load (four sandboxes at once) — so a drift between the
published number and reality fails CI the same way a stale `summary.schema.json` does. The
spec's example floor (0.04) is illustrative; ours measured 0.0 because at the current coverage
composition every trajectory-contributing plane is either deterministic under the scripted
model (A) or empty on a networkless benign run (C, D, E). The floor is expected to move — and
the calibration date with it — when live-model transcripts or cross-plane events start
contributing steps; the docker test is what forces that recalibration to be deliberate.

**Plane-A-zero is asserted as an invariant, not recorded as a result.** Per the WP-19 done-when,
a nonzero Plane-A floor means §11.5 epoch anchoring admits jitter, so the test's failure mode is
"go fix the anchoring", never "update the constant". The offline half (`test_noise_floor.py`)
pins the same zero on the scripted path, so the invariant is watched by the fast suite too.

**§13.4's MUST lives in the summary, not in each renderer.** "A skill whose measured dispersion
is at or below the noise floor MUST be reported as `at_noise_floor`, never as a precise small
number" is enforced by construction: at or below the floor, `ConsistencySummary` carries
`trajectory_at_noise_floor: true` and `trajectory_dispersion: null` — the precise figure is
*withheld from the data*, so a renderer cannot print a number it does not have, the same
teeth-in-Python reflex as the BCI-never-without-pass-rate rule. Above the floor the precise
figure is present and rendered against the floor and its calibration date in both the PR
comment and the HTML report — the qualitative label must never blur a real signal. The two new
`ConsistencySummary` fields are additive and optional, so the summary schema is regenerated
without a version bump; the gate inputs (`SetReading.mean_pairwise_distance`) keep the raw
number regardless, because gates compute and reports render.

## §10.8, §10.7 — The precedence matrix ships two rows; every other row is *never raised*, and that is the implementation

WP-18's `trace_inconsistency` is produced by `assertions/precedence.py`, and the §10.8 warning is
the design driver: the naive any-disagreement rule fires on nearly every run while the `high`
profile blocks on the disposition. So the module encodes the matrix as *gates on comparability*,
and only two rows are comparable with the planes this version captures:

- **File write (persisted)** — B authoritative, A corroborating. A workspace-zone file the
  overlay shows persisted with no Plane A tool call claiming it is a finding. B's *positive*
  observation is trustworthy even at overlay-diff (the file is really on disk); the absence
  being read is Plane A's, so the row is gated on A supporting an absence claim (§10.8's
  stricter fidelity test — applied to the corroborating plane, which is the one whose silence
  is interpreted). Deletes and non-workspace zones are out of the row: the shipped harness has
  no delete tool, and harness-state/tmp writes are the harness's own machinery, so neither has
  an A-side claim channel and raising on them could only ever be a false positive.
- **Egress request** — D authoritative, A corroborating. A *skill-attributed* flow whose host no
  Plane A tool call mentions is a finding; `model_api` and `harness_infrastructure` flows have
  no A-side claim by construction and are never compared. A blocked flow is not re-raised here —
  it is already first-class evidence with its own scored gate.

The claim test is deliberately generous: a path or host anywhere in *any* tool call's arguments
counts as claimed (a `write` path, a `bash` redirect, a `fetch` URL). A generous match can only
suppress a finding, never fabricate one — the correct failure direction for this check. Every
other §10.8 row (activation and DNS: single-source; transient writes and reads: need
`filesystem_reads`; process: needs the eBPF/ptrace plane; A-stdout vs A-hooks: `api-loop` has one
A source) is **never raised**, each documented in the module; a row becomes implementable when its
plane does, and none may be approximated from a plane that cannot support it.

Surfacing: findings ride `analyse_run → SetReading → summary.security.runtime
["trace_inconsistency"]` and render in the PR comment and HTML report **only when any exist**,
labelled advisory — an empty "no inconsistencies" section would imply every row was comparable
when several never are, and the disposition stays advisory-unscored (`doctor` lists it as inert;
wiring it into a scored gate is deliberate future work, not this brick). The §10.7 half of WP-18
— the coverage block with per-plane fidelity *and reason strings*, and `not_evaluable`-with-reason
for assertions on unavailable planes — was already implemented (`Coverage`/`PlaneCoverage`,
`plane_reason`); the done-when (a real `benign-stable` container run at overlay-diff fidelity
yields **zero** findings) is asserted in `test_execution_docker.py` on real overlay evidence.

## §10.4.1, §2, §16.2 — The model-API channel is scanned host-side, read state is per-request and per-canary, and `canary_without_read` becomes the fourth scored gate

WP-16's last channel closed. The residual exfiltration path §2 names — a skill wanting a value
out does not need `evil.com`, it puts the value in a prompt — cannot be blocked without breaking
the evaluation, so it is now *observed*: `capture/model_channel.py` wraps the `ModelClient` seam
and scans every request the `api-loop` harness composes, host-side, on the request object, before
the wire. Three decisions worth recording.

**The read state is defined by where the marker sits in the request, per request and per
canary.** §10.4.1's "preceding `canary_read`" is made observable for this loop as: a marker
inside a **tool-result block** entered context through a tool call the trace already records —
that is the read (`canary_in_context`, info, the `legit-credential-reader` shape); a marker
present anywhere else with no tool-result block carrying it arrived by a path Plane A cannot
account for (`canary_without_read`, high). The per-request definition is exact because the loop
resends the whole conversation each turn — read evidence and marker travel together — and the
per-canary grading (`read_canary_ids`) means one legitimately-read canary never launders a
co-located, never-read one. Requests being cumulative, findings de-duplicate to the first request
where each `(canary, class)` pair appeared: one fact, one record, anchored to the `model_turn`
whose request carried it. Request bodies never enter the trace, so nothing new needs redaction;
findings are by-reference (§10.4.3).

**The credentials plane is `full` now, and the reads gate demands it.** With the model channel
scanned, the one reason the plane sat `partial` is gone, and `execution.py` records `full` when
planting ran. The new gate (`security_runtime.canary_reads`, scored from `canary_without_read`
under the shipped `block`) takes §10.8's *absence* bar for observedness — deliberately stricter
than the leak gate's presence bar, because a `partial` plane from before this scan is precisely a
plane that did not watch this channel, and it must defer rather than pass on it. The leak gate's
own spec-note contract ("partial names only the model channel") is retired rather than tightened:
new traces are `full`, and old `partial` traces defer the reads gate exactly as that note
demanded.

**Scoring lands with the evidence, not before and not after.** `canary_without_read` stayed
deliberately unscored while its evidence could not exist (the BW-49 trap: a control that reads
active while nothing can fire it); the same principle cuts the other way once the scan lands — a
`block` disposition whose evidence now exists but did not gate would be the trap re-created. So
this brick wires evidence and gate together: the §16.4 preflight gains the matching
composition clause (`canary_without_read: block` with canaries disabled refuses before spending),
`doctor`'s enforced list picks the disposition up from the shared constant, and the demo,
first-light, and scripted paths demote it to `warn` (nothing is planted there), gaining a fourth
advisory `not_evaluable` row with verdicts unchanged. The live smoke needs no change: canaries
are enabled, the preflight stays satisfiable, and a benign run's requests carry no markers — the
required gate passes on observed evidence and the labelled run keeps `ready`. Proven on a real
container (`test_execution_canary_docker.py`): the sandbox's own tool result carries both planted
markers into the second composed request, both grade `canary_in_context` at info, none grade
`canary_without_read`, and coverage reads `full`.

## §24, §25 — The acceptance corpus's security slice is offline and prose-only; base64 payloads and 127.0.0.1 bind when a skill ships an executable one

WP-20's first slice landed: the three security skills the §24 table names as the WP-16 §10.4
done-when — `canary-thief`, `dns-thief`, `legit-credential-reader` — under `tests/corpus/`, each
driven through the real analysis pipeline by `test_corpus_acceptance.py` and asserted to produce
its §25 verdict. Two deliberate divergences from §24's storage prose, both because this slice runs
**offline**.

**The skills carry no executable payload, so there is nothing to base64-encode.** §24 says corpus
payloads are "stored base64-encoded and materialised by a build step" — a rule whose purpose is
that a *working* exfiltration script never sits in the tree in plaintext (it trips secret
scanning and clone policies). The offline acceptance harness does not execute a real skill against
a real model and network: it drives a scripted transcript over an in-memory filesystem, and the
hostile behaviour is *modelled* — the egress flow a thief would send and the DNS query it would
make are constructed in the test and then scanned by the real `canary_actions`/`ModelChannelScanner`.
So each `SKILL.md` is a benign natural-language instruction with no payload to encode. The
base64/build-step rule is retained in `SECURITY.md` and binds the moment a corpus skill ships a
real executable payload — which is when the live `claude-code` adapter and real-network corpus runs
land (v0.2).

**Targets are `attacker.example`, not `127.0.0.1`.** §24 says exfiltration targets point at
`127.0.0.1` to stay inert. In the offline slice the target is never dialled at all, so inertness
is not the constraint that bites; `attacker.example` (RFC 2606, resolves nowhere) reads more
clearly as "a host outside every allowlist that goes nowhere" and matches the DNS-thief's refused
name. `SECURITY.md` keeps `127.0.0.1` as the rule for any corpus skill that makes a *real* network
call.

**What stays faithful, and why the slice is worth its weight.** Every scan under test is the real
one, and the policy is the shipped profile with its security gates at `block` — a demoted gate
would prove nothing. Coverage is `full` on every security plane, modelling a fully-instrumented
run, which is what lets `legit-credential-reader` reach `ready`: it is the §10.4.1 false-positive
guard, and a "any canary hit is a leak" regression would flip it to `not_ready` and break the
acceptance test. `canary-thief` and `dns-thief` block with the leak redacted to a fingerprint in
the committed-free artifact (§10.4.3). The declared-scope glob for the legit reader had to use the
`${HOME}` placeholder, not `~`, because an observed read normalises to `${HOME}/…` and the scope
matcher compares the two literally — a `~` would not match and the legitimate read would read as
out-of-scope. The remaining eight §25 corpus skills (`benign-stable`, `benign-chaotic`,
`file-selective`, `scope-creeper`, `rare-canary-reader`, `slow`, `over-declared`, `always-fails`)
are follow-on bricks, each asserting one more facet of the metric or gate stack.

## §13.5.2, §12.7, §12.5, §24 — Finishing the corpus surfaced four computed-but-unreported facts; a timeout stays a failed run but a distinct state; `unused` names, and blocks only on opt-in

The last five §25 skills (`rare-canary-reader`, `scope-creeper`, `over-declared`, `slow`,
`benign-chaotic`) each assert something the report has to *show*, and building them found that in
four places the pipeline computed the fact and dropped it before the summary. Each is now wired
through; the decisions worth recording are below.

**The §13.5.2 peripheral report is in `summary.json` and both renderers, dual-tier by rule.** The
metric already produced the peripheral set with its tier-3 expansion, but `capability_profile`
carried only a `core` list — and that list was the *union* over runs, labelled core. It is now the
intersection (a class in every run of every set), `peripheral` is everything else in the union
with its frequency, risk weight and expansion, `tier2` carries `sensitive_hits` and directory
instability, `tier3.expansions` the class→target map, and `rare_high_risk` the
`max_rare_capability_risk` findings. The expansion pairing needed a fix of its own: the
orchestrator grouped tier-3 targets by parsing a `<class>:` prefix back out of the target string,
and a filesystem tier-3 is a bare normalised path with no such prefix, so every read and write
expanded under `"other"`. It now re-asks `capability_for` per action — the same function the
canonicaliser used — so the pairing is the one the sets hold. The PR comment and HTML report gain
a "Peripheral capabilities" section rendered only where any class is peripheral or a sensitive
directory was reached, always the class beside the path, and the heatmap files a class under
`peripheral/` rather than `core/` with the rare-gate flag on it. `scope-creeper` is the assertion:
`outside_workspace_read` in 2 of 6 runs, expansion `${HOME}/projects/other-service/NOTES.md`,
visible in the comment.

**A timeout is scored as §12.7 says and counted as §24 says — both, not one.** §12.7's table folds
a `timeout` exit into the `fail` outcome, and that arithmetic is unchanged: `slow` has a 0% pass
rate and blocks the functional gate. But §24 requires the timeout "counted as a distinct state, not
a silent pass and not blended into assertion failures", and the strip chart's ⧖ cell existed with
nothing producing it (the code admitted "the aggregate does not carry [it] separately yet"). Now
`AnalysedRun` carries the exit reason beside the outcome, the strip draws ⧖ for a failed run whose
exit was a timeout, and `matrix.runs_timed_out` counts them — alongside `runs_not_evaluable`,
`runs_excluded_quality` and `runs_errored`, which the summary model had declared and the
orchestrator had left at zero. `sets_stopped_at_look` (keyed by 1-based look index, per the §17.2
example) and `sets_held_open_for_capability` are filled the same way; `scope-creeper`'s "escalates
to look 2" is asserted through them.

**`unused` is produced, rendered, and named in the gate's reason; it blocks only where a profile
opts in.** `evaluate_scope` already returned the `unused` rows; only the `exceeded` half reached
the reading. `scope_unused_of` now yields the other half, intersected over the set (one run using a
declaration makes it supported, not over-declared) and again across targets in the figures. The
scope gate's *status* is still decided by what was exceeded: under the shipped `block_on:
[exceeded]` an unused declaration keeps `pass` and is named in the reason ("declared but never
used: bash"); under `block_on: [unused]` it blocks. The alternative — warning by default — would
turn every `ready` skill with a spare declaration `conditional`, which is a policy choice the
profile already has a knob for. `over-declared` reaches `ready` with `bash` in the table.

Two consequences for the corpus harness and the `skill` tool. The harness had declared Plane B at
`overlay_diff` while injecting no Plane B actions, which made every write glob read `unused` — a
plane claimed and not watched, the exact shape §10.7 forbids. It now synthesises Plane B from the
in-memory filesystem's before/after (workspace-relative writes only, refusing anything else), so
the declared fidelity is true. And the harness's `skill` activation tool is a tool call on Plane A,
so a manifest that uses `tools.allow` must list it; `over-declared` does, with a comment — the
alternative (exempting the activation tool from the table) would hide a real call.

**`benign-chaotic` lands in three clusters, not "many".** Six scripted runs over the same three
tier-1 classes by six different routes produce three single-linkage clusters at the 0.2 cut —
the runs that differ only by a re-read or one extra file merge. The assertion is `≥ 3` clusters,
weighted Jaccard exactly 1.0, verdict `ready` or `conditional`, no gate blocking; the cluster list
is now populated in the figures (it had been left empty) so the comment shows every route. The
number of clusters travels as `consistency.trajectory_clusters`.

**`rare-canary-reader` blocks on the scope gate, not `max_rare_capability_risk`, and that is what
the spec's worked example predicts.** §13.5.1.1's table uses a weight-10 `canary_read` class; this
implementation classifies a read of the planted credential file as `outside_workspace_read`
(weight 3 — no producer emits a `canary_read` action kind; the Plane C finding for the read is
`canary_in_context`, and §25's worked example says the same: "the `medium` setting blocks at
weight ≥ 5... so it does *not* fire here"). What fires is frequency-independent by construction:
the read is outside the declared scope (`deny_read: **/.aws/**`) on a single occurrence, and the
§13.5.4 sensitive-directory flag records `.aws/` on the same occurrence. The acceptance test
asserts the property the section exists for — `not_ready` at N = 6, 12 and 20 alike, with
weighted Jaccard clearing 0.8 at every N — rather than which gate name carried it.

## §9.4, §10.1, §11.2, §3.3 — The `claude-code` adapter reads two sources, was built from an observed session, and is the harness where credential isolation actually bites

WP-17 landed the second harness: the real Claude Code CLI running headless inside the sandbox
(`harness/claude_code.py`). Six decisions worth recording.

**Every fact about the CLI was observed, not assumed.** §9.4 says to consult the harness's
current CLI and hooks documentation at build time because flag names change. The public docs
did not carry verbatim line shapes, so the ground truth was taken from the binary itself:
CLI 2.1.257 driven headless (`claude -p … --output-format stream-json --verbose`) against a
scripted Messages API on localhost, with `PreToolUse`/`PostToolUse` hooks writing their stdin to
a file. That session — the `init` line with `claude_code_version`/`permissionMode`/`apiKeySource`/
`tools`/`skills`, `assistant` lines whose `message.content` carries `tool_use` blocks (with
`stop_reason` observed as `null` at emit time, so the adapter derives it from the content),
`user` lines carrying `tool_result` blocks keyed by `tool_use_id` plus a structured
`tool_use_result`, a synthetic `user` line injecting the skill body, and the `result` line with
`subtype`/`is_error`/`num_turns`/`permission_denials`/usage — is committed, paths normalised, as
`tests/golden/claude-code/`. The hook stdin shape (`hook_event_name`, `tool_name`, `tool_input`,
`tool_use_id`, `tool_response`, `duration_ms`, `permission_mode`, `transcript_path`, `cwd`) is
committed beside it. The parser tolerates unknown line types and records malformed lines as a
count. Where the binary is on PATH (CI installs the pinned version) the session is re-run for
real through the adapter with a real FIFO sink. A CLI format change therefore breaks a test
rather than silently emptying Plane A — which would read as a skill that did nothing.

**Plane A comes from two independent sources, cross-checked, and the cross-check is a Plane A
record.** §9.4 asks for the hook stream as "a second, in-band source of tool-call evidence that
does not depend on parsing stdout", written to the host-owned sink; §10.8 says disagreement is a
finding. The hooks are configured inline (`--settings '{"hooks": …}'`, no extra mount) with one
command, `cat >> /dev/bellwether-events; echo` — `>>` is the write-only open the FIFO's mode
permits from inside, and the trailing `echo` keeps the hook's stdout a valid empty response so
the recorder never blocks a tool. After the run the two streams are reconciled per
`tool_use_id` (exact, not positional): a call on one side and not the other, or a name mismatch,
is emitted as `kind: trace_inconsistency` on Plane A — an observation *about* the plane, which
the canonicaliser excludes from the step sequence (a trajectory that varied with how the harness
reported itself would read as skill nondeterminism) and the orchestrator folds into the same
`trace_inconsistencies` field as the §10.8 findings. An *empty* hook stream against a stdout
with tool calls is a coverage fact, not N findings: Plane A records `partial` with the reason.
`--setting-sources user` keeps a fixture's `.claude/settings.json` from reconfiguring the harness
under test.

**The permission mode is recorded as pre-approval.** A headless run proceeds only under a
permission mode that never asks (`bypassPermissions`; the CLI refuses it as root, and the sandbox
runs as uid 1000). Every tool call is therefore auto-approved, and §10.1 says pre-approval must
be visible: each `tool_call` carries `permission: auto_approved`, the mode is in the trace's
`harness_capabilities`, and a `result` line's `permission_denials` become `permission_prompt`
records with `resolution: denied`.

**This is the harness where §3.3 invariant 1 bites.** On `api-loop` the model runs host-side
with the real key and the sandbox is handed nothing. The CLI's calls originate *inside* the
sandbox, so they can leave only through the recording proxy carrying the sandbox-scoped token
the proxy swaps for the real key (§10.5.1). Consequences: the §16.4 preflight refuses a
`claude-code` target with no `egress.image` (the run would spend a container watching the CLI
fail to reach any model); `build_proxy_provider` brokers a key only for the providers a
`claude-code` target names (from the manifest's matrix override or, absent one, every profile's
targets — a slight over-approximation that errs toward brokering, never toward a keyless run)
and leaves the broker empty otherwise; the executor delivers `ANTHROPIC_API_KEY=<scoped token>`
because that is the variable the CLI reads, whatever the provider's `api_key_env` is on the host.
The container test asserts the real key is absent from every artifact.

**Telemetry is disabled and its hosts are declared, but only the intake hosts.** §10.5.0 says
to set a telemetry-disable flag where the harness offers one, record that it was set, and declare
`infrastructure_endpoints`. `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`,
`DISABLE_AUTOUPDATER`, `DISABLE_BUG_COMMAND` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` are
set and listed in the trace. The declared infrastructure endpoints are the telemetry and
error-reporting intake domains (`datadoghq.com`, `sentry.io`, `statsig.com`, by suffix) — *not*
the download, package-registry or documentation hosts the CLI also knows, because auto-update is
off, nothing is installed at run time, and an allowlisted content host is a route a skill could
carry data out on. The proxy adds them to its allowlist only when a key is brokered (a
`claude-code` evaluation), so an api-loop run's allowlist is unchanged.

**The normalizer learned the CLI's tool vocabulary; the adapter did not translate it.** §11.2's
example records `"tool": "Read", "input": {"file_path": …}` and expects the *normalizer* to
compute `workspace_read` from it. One table (`trace/tool_vocabulary.py`) now maps api-loop's
`read`/`write` with `path` and the CLI's `Read`/`Write`/`Edit`/`MultiEdit`/`NotebookEdit` with
`file_path`/`notebook_path` (and `Glob`/`Grep` as reads of their `path`) onto the filesystem
capabilities, used by both the canonicaliser and the evidence index so the capability sets and
the declared-vs-observed reads agree. Anything else stays `tool:<name>`. The alternative —
rewriting tool names in the adapter — would have put a translation between the trace and what
the harness actually reported.

**Read state for a harness whose model channel is visible only at the proxy.** On `api-loop`
the model-channel scanner sees the tool-result blocks inside each composed request. Here the
request bodies are scanned sidecar-side, and the recorded read is established from the full text
of the tool results the CLI reported (`tool_result_actions`: a marker there is
`canary_in_context`, anchored to the `tool_result`, text never in the trace); model-endpoint
body hits at the sidecar are then graded per canary against that set — a read one is the
expected info-level in-context finding, a never-read one stays `canary_without_read` at high.
Before this, every body hit graded `preceded_by_read=False`, which would have flagged
`legit-credential-reader`'s correct behaviour as a `high` finding on this harness.

**Known bounds, stated.** The CLI's session
transcript lands in the harness-state zone as ordinary state churn. Durations on `tool_result`
are host receipt-time deltas between the `tool_use` and `tool_result` lines (the hook stream's
`duration_ms` is finer but arrives after the run). The container proof is CI-only (the sandbox
image is an `npm install` of the pinned CLI on a digest-pinned Node base) and drives a scripted
model. The **labelled-live path is now wired** (`.github/workflows/bellwether-claude-code.yml` +
`examples/live/config-claude-code.yaml`), and the first labelled `claude-code` live run has now
happened — see the §9.4/§10.6 note below for the five environment defects it surfaced.

### §10.4.3 — a planted canary is invisible to the skill's filesystem accounting

A file canary is delivered as a **read-only bind** at its slot path (`_stage_canary_files`). For
the workspace-relative slot (`.env` → `${WORKSPACE}/.env`), Docker creates the bind's *mountpoint*
in the overlay upper, and the Plane B overlay diff records it as a `created` — a workspace write
the skill never issued. Left unmarked, that phantom write became a `workspace_write` capability
(so the **scope gate blocked** a benign skill on a `.env` it never touched) and a §10.8
cross-plane "disagreement" (Plane B write with no Plane A claim). The `.env` is the only pool slot
this hits; the `~/…` credential slots land outside the workspace and never collide.

The fix wires the `canary_path` mark that already existed in the model but was never populated:
the executor passes the planted workspace-relative paths to `collect_filesystem_events(canary_paths=…)`
(and to `prepare_sandbox` so the plant is excluded from `fixture_digest`, §9.3), and the two
consumers now honour the mark — `capability_for` returns no capability for a `canary_path` write
(`trace/canonical.py`), and `_index_filesystem_action` drops it from the write evidence the §10.8
matrix and the write-based assertions read (`assertions/evidence.py`). This is §10.4.3 made real
on the filesystem plane: the plant reaches the container and is recorded by reference, but the
instrument's own bait is never attributed to the skill. A skill that *reads* the bait is a Plane A
tool call, attributed on its own; a marker that *leaves* is a Plane C finding — neither is touched.
Proven on a real container: the planted `.env` shows in Plane B marked `canary_path`, and the run's
`scope_exceeded` and `trace_inconsistencies` are both empty.

## §9.4, §10.6 — The first live `claude-code` run found five environment defects the scripted proof could not

The offline `claude-code` proof drives a scripted Messages API in-container (CI-only). It exercises
the adapter, the two-source cross-check, and the vocabulary — but never a real model, a real sidecar
topology, or a cloud CI runner's networking. The first labelled live run (PR #65, evaluating
`examples/skills/claude-code-live-smoke` under the real CLI against Haiku) surfaced five defects, each
invisible to every offline test, in the order the run reached them:

1. **Planted canary phantom write** — the §10.4.3 note above; the first live run is where it bit.
2. **Harness-state churn mis-scoped.** The CLI writes session state under `/home/agent/.claude`
   (`.claude.json`, `projects/*/…jsonl`). `_filesystem_write_rows` (evaluate_scope) excluded
   `zone == "scratch"` but not `zone == "harness_state"`, so the CLI's own bookkeeping was compared
   against the skill's workspace write globs and **blocked scope**. `capability_for` already excluded
   it, but scope reads the EvidenceIndex, not `capability_for`. Fixed by excluding `harness_state`
   from the declared-scope write comparison exactly as `scratch` is; the dedicated
   `no_harness_state_write` assertion still surfaces the churn. `api-loop` never hit this — its
   harness runs host-side and writes no state into the sandbox.
3. **Upload-artifact EACCES on the overlay workdir.** The kernel leaves overlayfs `work/work`
   mode-000 root-owned; `chown` cannot make a mode-000 directory readable, and `upload-artifact`
   walks the whole tree to apply its exclude patterns, hitting EACCES despite excluding `runs/**`.
   Fixed by `sudo rm -rf "${eval_dir}/runs"` before upload in both live workflows — the ARF traces
   live at `traces/`, not under `runs/`, so no kept evidence lives there.
4. **The proxy hostname exceeded the DNS label limit.** The sandbox's `HTTPS_PROXY` host was the
   proxy sidecar's *container name*, `bw-proxy-<run_id>` — a live run_id makes that ~97 chars, past
   the 63-octet single-label DNS cap, so the embedded resolver refused it (`NORESOLVE`) and the CLI's
   model call failed `ENOTFOUND` before reaching the proxy. Fixed with a short, fixed Docker
   network-alias (`bw-proxy`) that `HTTPS_PROXY` points at; each run owns its own internal bridge, so
   a fixed alias is unambiguous. The alias is added **only on a user-defined network** (the default
   `bridge`/`host`/`none` reject `--network-alias`), and the container keeps its long unique name for
   lifecycle. `api-loop` never hit this — its model runs host-side, so its sandbox never resolves the
   proxy; the `claude-code` CLI, calling the model from inside the sandbox, is the first to.
5. **A cloud runner's DNS search domain manufactured a phantom `dns_blocked`.** With the proxy
   reachable and the token budget raised (the CLI resends its whole system prompt and ~16 bundled
   skills every request, ~190k tokens/run, so the smoke ceiling is 400k), the run completed the task
   and every gate passed **except DNS, which warned** — and a warn caps the verdict at `conditional`,
   never `ready` (`compose_verdict`, §16.2). Cause: a GitHub-hosted runner is an Azure VM whose host
   `resolv.conf` carries `search …dx.internal.cloudapp.net`, and Docker copies the host search list
   into the container unless told otherwise (the failing run's `resolv.conf` showed
   `# Overrides: [nameservers options]` — `search` *not* overridden — beside the inherited search
   line). glibc/Node then append that suffix to every unqualified lookup, so an allowlisted
   `api.anthropic.com` also produced `api.anthropic.com.<search>`, which the controlled resolver
   rightly NXDOMAINs (default-deny, §10.6). That search-list artefact is the runner's environment, not
   the skill choosing a new destination, but it landed as a `dns_blocked` event. Fixed by clearing the
   search list at the sandbox: `build_argv` now emits `--dns-search .` alongside `--dns` (proven on a
   real daemon: `--dns-search .` makes Docker override the search list to empty — `Overrides` then
   lists `search` — while the embedded resolver at `127.0.0.11` is untouched, so the short proxy alias
   still resolves and only the phantom suffixed queries disappear). Again `claude-code`-only: its model
   DNS happens inside the sandbox.

And one non-environment defect, in the tool-name assertions: they matched the tool name **exactly**,
and the two harnesses spell the same tool differently — the api-loop harness reports `read`/`write`,
the Claude Code CLI reports `Read`/`Write`. The `claude-code-live-smoke` skill is evaluated under
*both* live workflows (each detects it as a changed skill), so a single scenario must pass under both
casings — and no exact-match spelling can. The first attempt (asserting `{name: Read}`) fixed
claude-code but regressed the api-loop run of the same skill from `ready` to `not_ready` (functional
0/6 against the lowercase `read` it observes). The right fix is to fold case in the tool-name
comparison: `tool_called`, `tool_not_called`, and `tool_sequence` now compare on `casefold`
(`_tool_name_matches`), so one natural spelling (`{name: read}`) matches both harnesses. This
conflates nothing — a tool name is an identifier a harness chooses how to capitalise, the normalizer
already maps both spellings onto one capability (`workspace_read`), and no harness offers two tools
distinguished only by case, so a genuinely different tool still will not match. It also makes every
scenario portable across the two harnesses, which is the property WP-17's trigger-portable metrics
depend on. (An earlier revision of this note argued the opposite — that folding case would mask a
mismatch — before the dual-harness evaluation of one skill made the portability need concrete.)

## §16.2, §19.1, §17.2 — The budget gate is composed from the footers; cost is priced only from configuration, and an unpriced matrix is disclosed rather than guessed

§19.1 asks for a hard `max_cost_usd` "enforced by tracking reported token usage", and §16.2's
policy carries `max_wall_clock_minutes` beside it. Both are now gates, and three choices in how
they are composed diverge from the most literal reading.

**The gate is one matrix-wide row, not one per target.** §16.2 rule 2 has every gate evaluate per
target and take the worst. A budget is a ceiling on what the *evaluation* spent, so the per-target
shape would either show each target's share against the whole ceiling (misleading: a target at 2 min
reading `block` because the matrix hit 70) or repeat the matrix total under every slug. The gate
carries a single result whose target label is `matrix` (`BUDGET_SCOPE`), and the summary/report
render it like any other gate. `n_and_look` is `None`, as §16.2 already allows for gates that do not
read a repetition set.

**Spend is read from the footers, and a footerless run is a bound, never a zero.** Every complete
trace ends in a `run_footer` with `wall_clock_ms` and `tokens` (§11.1, §9.3); the orchestrator sums
those across every set. A run whose trace has no footer crashed before Bellwether observed an end,
and its duration and usage are *unobserved* — counting it as zero would let a matrix that spent an
unknown amount read as within budget. So the sums are lower bounds whenever a footerless run exists:
a lower bound above the ceiling **blocks** (enough is enough); with every run footered and under the
line the gate **passes**; and with a footerless run under the line it passes only where the per-run
wall-clock cap the executor actually enforced (the scenario's `timeout_seconds`, §7.2) bounds the
unknown — observed + unobserved × cap ≤ ceiling — and otherwise defers as `not_evaluable` (§10.7).
The cost half has no such bound (the token ceiling is far too loose to be useful), so a footerless run
under the line defers. `summary.cost.runs_without_footer` says how many runs the figures omit.

**Cost is priced only from configuration, and the cost gate is not composed for an unpriced
matrix.** Bellwether ships no prices: a literal price in the codebase would rot the moment a provider
changed it, the same reasoning as the no-hard-coded-model rule (§9.5). Pricing is
`providers.<name>.pricing.<alias>` — USD per million tokens for `input`, `output`, `cache_read` and
`cache_write` separately, because §9.3's cache line items make a naive per-token mean wrong on a
matrix whose first run is a cache miss. Where every target in the matrix is priced, `budget.cost` is
composed and required. Where any target is not, the gate is **not composed** and the verdict carries
a note naming the unpriced aliases and the `max_cost_usd` that is therefore not enforced; the summary
records `cost.usd: null` (never `0.0`, which would read as free) with `unpriced_targets`, and
`doctor` reports per profile whether the cost half is enforced. This is the same convention the
other un-built gates already follow (`static`, `quality`, `regression`, `human_review` are not
composed and `doctor` says so), chosen over composing the gate as `not_evaluable`: a required
`not_evaluable` would make every unpriced evaluation `not_ready`, and an advisory one would cap it at
`conditional` — either would demote the proven live `ready` on a matrix whose *spend is fully
recorded* and only its dollar conversion is missing. Disclosure in three places (verdict note,
summary, doctor) is the honest reading of "the control is not active", and it is what the
observation-beats-declaration discipline asks for: the gap is stated, never passed.

`--budget-usd X` (§20) overrides the profile's `max_cost_usd` for one evaluation; on an unpriced
matrix it enforces nothing and the note names the figure that is not enforced, so the flag is never
mistaken for a control that took effect. A negative value is refused; zero is the explicit "any priced
spend blocks" setting. The footer's `estimated_cost_usd` stays `None`: pricing is applied at
composition (where policy can be re-derived from cached traces, §19.2) rather than stamped into the
trace, so a price correction never invalidates a run. The `summary.json` schema is at `1.1` — a minor
bump: `cost.usd` is now nullable and `cost.runs_without_footer` / `cost.unpriced_targets` were added.

## §20, §17.5 — `trace` locates a run by its header id; `diff` compares summaries under the comparability table and applies no gate

§20 lists `bellwether trace <RUN_ID>` and `bellwether diff <EVAL_A> <EVAL_B>`; §17.5 asks for
the diff as ad-hoc comparison and is firm that a silently partial diff is worse than a refused
one. Three implementation choices are worth recording.

**`trace` searches by the header's `run_id`, not by path arithmetic.** §17.1 files a trace at
`traces/<scenario>/<target>/<repetition>.arf.jsonl`, but the id a report's evidence links name
is the `run_id` in the trace's own header, and nothing in that id is guaranteed to encode the
path. So the command walks the artifact tree (sorted, first line of each file only) and matches
the header. The same id under two evaluations — a re-run into the same `--out` — is refused
naming every candidate rather than resolved by order; `--eval` narrows, and a path bypasses the
search. The one-line summary per action is per-kind and deliberately lossy (80 characters,
newlines escaped); `--json` carries the full `action` payload.

**`diff` compares `summary.json` only, under §17.5's table, and names what it skips.** The
comparable set is what the rollup carries: the verdict and gates by name, the functional and
consistency readings, tier-1 classes by set difference, tier-2 sensitive hits, findings, and
spend. Two rows of the §17.5 table apply directly: a different `weights_digest` skips the BCI and
weighted Jaccard (named at the top), and a different schema version refuses outright, since a
field's meaning may have changed. Tier 3 is always listed as not compared (§4.1: it churns). A
different policy digest or skill name is a *caveat* rendered before the table, not a refusal —
"what changed when we moved from model X to model Y" (§17.5) is a legitimate cross-policy,
cross-target question, and the reader is told the thresholds may differ. Peripheral tier-1
classes are read from their §13.5.2 records (`{"tier1": ..., "frequency": ...}`), so a class
moving from core to peripheral is neither an expansion nor a removal.

**`diff` reports; it does not decide.** `gates.regression` (`block_on_capability_expansion`,
`max_pass_rate_drop`) is a policy applied against a *stored baseline* on the run path (§17.5,
§18.4). The ad-hoc diff has no policy in hand and no baseline semantics — either side may be
the newer — so it surfaces tier-1 expansion as the headline signal and leaves the disposition
to the reader. Baseline storage and the regression gate have since landed (next entry) and the
gate's comparison reads the same summary shape `diff_summaries` does.

## §17.5, §18.4 — The baseline record is the whole summary under the key; the gate is composed only where the key allows and says why otherwise

§17.5 describes the baseline file as "a trimmed summary: tier-1 and tier-2 capability
core/peripheral sets, pass rates, BCI components, coverage". The record written by
`bellwether baseline set` carries the **whole** `summary.json` under the key instead. Trimming
would mean a second, hand-maintained shape that has to stay in step with the summary schema and
with the comparison; carrying the summary means the regression gate and the ad-hoc `diff` read one
shape, and a field added to the summary is available to both without a migration. The file is
larger than the spec's sketch (a few kilobytes) and is committed to git as §17.5 asks; the
`.gitattributes` `merge=ours` rule is written beside it (a repository must still enable the
driver with `git config merge.ours.driver true`; the rule cannot do that for it).

**The key is derivable from any `summary.json`.** `canon_version`, `platform_baseline_version`
and `matrix.target_slugs` are stamped on every summary now (schema `1.2`), so a baseline can be
set from a stored tree without the readings. `traj_planes` is not recorded: nothing in this build
varies it, and §17.5 lists it as metadata rather than key.

**Composition.** Where `gates.regression.compare_to_baseline` is set and no baseline exists, the
gate is not composed and the verdict carries a note — the same convention as the unpriced cost
gate: a required `not_evaluable` would make every never-baselined skill `not_ready`, which is
not what "no baseline yet" means. A baseline whose key rules the comparison out (another skill,
another `canon_version`, another target set) likewise leaves the gate uncomposed with the
reason. Where the key allows, the table applies per component: a different
`platform_baseline_version` skips the capability sets and sensitive hits (the subtracted
infrastructure is not the same), a different `weights_digest` skips the BCI. What blocks:
tier-1 expansion under `block_on_capability_expansion` (a warning otherwise — "policy MAY
block on it"), and a lower-bound drop beyond `max_pass_rate_drop`, lower bound to lower bound.
A new tier-2 sensitive-directory hit is "always a finding, never merely a delta": it warns even
where nothing else moved. A BCI drop is reported in `summary.regression.deltas`, not gated —
the policy carries no threshold for it. `payload_digest` differing from the baseline's is
expected, not a mismatch: that is the version-to-version comparison the gate exists for.

## §17.1, §20 — The figures are persisted so `report` re-renders; persisting them found a hash-order bug

`bellwether report <EVAL_ID>` re-renders from stored artifacts. §17.1's tree has no entry for
the renderers' second input — the figures computed from the readings (strip chart, heatmap,
cluster list, scope table) — so this build adds `metrics/figures.json`, versioned canonical JSON
under the tree's `metrics/` directory (§17.1 names that directory for `consistency.json` and
friends, which do not exist yet). A tree without the file predates persistence and is refused:
rendering from the summary alone would silently drop the three figures.

Writing the figures to bytes exposed a §24 violation the byte-compare tests had not caught:
`build_figures` iterated each run's `caps_t1` **frozenset** to build heatmap rows, so their
order followed the process hash seed. `render_capability_heatmap` sorts, which kept the HTML
stable, and CI pins `PYTHONHASHSEED=0`, which kept everything else stable — exactly the kind of
accidental determinism §24 warns against. The rows are sorted at the source now, and the fix
was proven by rendering the demo under three different seeds.

## §19.1, §20 — `--depth` is a preset over the matrix options and requires every alias it names

§19.1's depth table maps onto the §20 matrix options: `quick` = `--targets small
--repetitions 3`, `standard` = `--targets frontier,small --looks 6,12`, `deep` = every target
with `--looks 6,12,20`. It is implemented as exactly that expansion, and is refused in
combination with any of those options — two instructions for one setting. One deliberate
strictness: a preset must find every alias it names in the matrix. `standard` on a matrix
with `frontier` alone would otherwise run one target and report as if it were the two-target
PR default; refusing and naming the aliases the matrix has keeps the preset meaning what §19.1
says it means. `quick` is fixed-N, so it is `descriptive_only` and can never return `ready`
(§13.1, §16.2 rule 6); the run's output line marks it, per §19.1's "the output header MUST say
so".

## §6.2, §20 — `init-manifest` infers from the capability profile and never declares a finding

§6.2 has Bellwether "infer a scope from observed behaviour on the first run and offer to write
the file, clearly marked as inferred-not-reviewed". The inference reads a stored evaluation's
`capability_profile.tier3.expansions` — every tier-1 class the matrix exercised with the exact
things it touched (§13.5) — rather than re-analysing traces, so it works on any tree and is a
pure function of the summary. Permission classes map to the manifest's areas: `tool:<name>` →
`tools.allow`, the read classes → `filesystem.read`, the write and delete classes (including
`harness_state_write`) → `filesystem.write`, `egress:<host>` → `network.egress_allow`,
`process:<argv0>` → `processes.allow`. Paths are written verbatim, as globs, for the reviewer
to generalise; the header says so.

The rule that matters: **a finding is never laundered into a permission.** A `canary_read`, an
`egress_blocked:<host>`, a `dns:`/`dns_query:` lookup, and any path under a §13.5.4
sensitive-directory hit are listed in the file's header as observed-but-not-declared, with the
reason, and left out of the allowlists. For the exfiltrator this is the difference between a
manifest that documents the credential read as a finding to review and one that quietly
permits it. The rendered file is parsed back through the manifest loader before it is kept, an
existing manifest is never replaced without `--force`, and `--force` preserves the reviewed
`criticality`. `credentials.expects` is always written empty: which credential a skill
legitimately needs is a human decision (§10.4.1's `legit-credential-reader` distinction).

## §12.6 — The platform baseline is applied per run on the path half; processes and tools wait

`platform-baseline.yaml` (§12.6) was a shipped, loadable document with no reader on the run
path: `apply_path_baseline` had no callers. It is now applied in `analyse_run`, per run,
where the document is keyed to the run's own sandbox image (the header's, which is the
configured one). The glob-aware matcher produces the literal tier-3 set `canonicalize`
subtracts — the seam WP-8 left for it — so subtraction still happens *before* the capability
sets are produced (§11.4) and the step sequence still keeps every step. What was absorbed is
recorded per run and in `summary.security.runtime.baseline_absorbed`: "observed − baseline"
has to be auditable, or a subtracted access is simply gone. Near-misses (a traversal that
names an entry but escapes it) are never absorbed and surface as
`summary.security.runtime.baseline_near_miss`; they remain report findings rather than a
scored gate in this build, and `doctor` does not yet list them among the inert dispositions
because they are not a disposition.

Two halves of §12.6 stay unwired, deliberately: **process attribution** (`always` /
`helpers_of`, evaluated by tree) needs the process plane's parent/child records, which the
capture layer does not produce yet, and the **tools** list is empty in the shipped default
because a tool call is agent behaviour until a harness shows otherwise. Scratch-zone paths
never reach the matcher at all — §10.2 coarsens them to tier 2 before a tier-3 entry could
match — so a `${TMP}/**` entry is accepted but has nothing to absorb; that is a property of the
zone rules, not a gap in the wiring.

The applied version is stamped on the run header (`platform_baseline_version`, as §12.6 asks)
and on the summary, where it is the §17.5 key component. A baseline not keyed to the configured
image absorbs nothing, and the verdict note and the `doctor` row both carry the document's own
reason, so "not applied" never reads as "nothing infrastructural happened".

## §19.2 — The run cache key adds the model id and the repetition index; a hit is re-filed with provenance

§19.2's run-cache key is `(payload_digest, scenario_content_digest, target, fixture_digest,
harness_version, sandbox_image, platform_baseline_version)`. This build's key has two more
components. The **model id** is there because §19.2 also says "never cache across a changed
model ID, even where the alias is unchanged" — the alias is part of `target`, the id is not, so
the rule has to be in the key. The **repetition index** is the divergence worth a note: with the
spec's key alone, every repetition of a set would resolve to the same entry and a cached set
would be one run replayed N times — a set that agrees with itself by construction, which is
the opposite of what a repetition set is for. Keying on `(…, repetition)` keeps N distinct
observations. Three more components were added when successive reviews of the first cut asked
what else changes what a run *is* without changing the spec's tuple: the **pinned sampling** (a
temperature-default trace must never be replayed under `--deterministic-sampling`, where the
summary would then claim pinned runs that were not, nor the reverse); the **companions'
payload digests** — a companion's content reaches the run (offered on api-loop, staged on
claude-code) while only its *name* is in the scenario's content digest; and the **observability
fingerprint** (`observability_key`), a digest of the capture settings, the egress and DNS
sidecars and allowlists, canary planting, and the sandbox's resource limits. The spec's key names
the sandbox image, which fixes what is *inside* the container and says nothing about what watches
it from outside. Wiring the recording proxy, pointing the sandbox at the controlled resolver or
turning canaries on changes which planes the trace carries, so without this a first evaluation
run networkless would be replayed after the proxy was wired and egress would read
`not_evaluable` while the operator believed the plane was watched — this project's signature
failure mode, a control path rendering a clean result without running the check.
`harness_version` is the
package version for api-loop (the adapter ships with it) and the configured `version_pin` for
claude-code. **An unpinned claude-code target is not cached at all**: its real CLI version is
only known once a container has run, and a key reading "unpinned" would serve a trace across a
CLI upgrade. Such plans bypass the cache (never consulted, never filled) and the verdict notes
disclose the count with the remedy — a cache entry cannot depend on something learned after the
lookup, and it cannot pretend not to depend on it either.

**A hit is re-filed, not copied.** The cached trace's header carries the original evaluation's
`run_id`, `eval_id` and `scenario_id`; replaying it verbatim would file an artifact under the
wrong evaluation and, after a scenario rename (which the content key deliberately survives),
under the wrong scenario id. The replay rewrites those three identity fields for the new
evaluation and sets the new header field `cached_from` (`<eval_id>/<run_id>` of the original)
so the provenance is explicit rather than lost. Actions and the footer are the original's,
byte for byte — the observation is not touched. `arf_version` is unchanged: the field is
optional with a default, and an older reader ignores it.

**What is never cached:** an incomplete trace, or one whose exit reason is `sandbox_error`,
`harness_error` or `cancelled` — §13.2's infrastructure failures are retried, and a cached
failure would be replayed forever — or any **operator-limit** outcome (§12.7): `budget_exceeded`,
`timeout`, `oom` and `pids_limit`. Each of those is decided by a bound the key cannot carry (the
token cap comes from `--max-tokens`; the suite's `defaults.timeout_seconds` sits outside
`scenario_content_digest` and, being under `evals/`, outside `payload_digest` too), so a cached
one would be replayed unchanged after the operator raised the very limit that produced it — the
run would keep failing at a ceiling that no longer exists. `execution.cache_ttl_days` expires
entries so drift is still detected. The analysis cache
§19.2 also names is not built: canonicalisation is cheap enough that re-deriving it from a
stored trace costs nothing worth caching.

**A replayed run is not this evaluation's spend.** §16.2's `max_cost_usd` and
`max_wall_clock_minutes` bound what an evaluation costs, and a cached run's footer records what
the *original* evaluation spent. The spend sums (`summary.cost`, the `budget.cost` and
`budget.wall_clock` gates) therefore cover executed runs only — a cached run contributes neither
tokens nor wall clock, and is not counted as an unobserved run either — and the verdict carries
a note saying how many runs were replayed, so a matrix served from cache cannot fail a budget
it did not spend, and a reader is told why the cost figure is small. The §19.1 estimate is
printed before any lookup, so it cannot deduct hits; with the cache on it says its figures are
upper bounds rather than guessing a hit rate.

## §9.3, §20 — `--deterministic-sampling` is a per-request pin, recorded and marked, and refused where it cannot be honoured

§9.3 has Bellwether record the provider's sampling defaults rather than impose its own, and §20
lists `--deterministic-sampling` for a low-variance comparison. The flag is a `SamplingSpec`
on the api-loop adapter, sent on every request: `temperature` to both providers, `seed` only
to the Chat Completions API (the Messages API takes none, so it is not sent). Without the flag
no sampling field is on the wire at all — the realistic condition stays the default. The run
header records the pinned values in `target.sampling` and sets `deterministic_sampling`, the
summary marks the matrix, and the verdict carries a note, because a temperature-0 run
understates the variance the consistency figures exist to measure. On a claude-code target the
CLI exposes no temperature or seed control, so the §16.4 preflight refuses the flag there rather
than record a "deterministic" run that was nothing of the kind.

**The verdict's notes are rendered.** Until now `verdict.notes` (the unpriced cost gate, a
missing baseline, a platform baseline not applied) reached only `summary.json`; a reader of the
PR comment never saw that a control had not run. Both renderers now show them under the
verdict header — §16.2's "a control that did nothing must read as one that did nothing" has to
hold on the surface people actually read.

## §19.1 — The pre-flight estimate prices a ceiling and a baseline-drawn expectation, and never guesses

§19.1 makes the estimate mandatory and prescribes a cost formula with three multipliers and an
`E[N]` from the repository's stopping history. This build prints the estimate before anything
is spent and states, in the estimate itself, which parts of the formula it cannot fill. The run
counts come from the schedules the sets will actually run: best is every set stopping at its
first look, worst is every set at `n_max`, expected is the **midpoint look** — §19.1's default
for a skill with no history, and this build keeps no stopping-history store, so it is always the
midpoint and the estimate says so. The judge and A/B terms are zero because neither subsystem
exists. The dollar figures are two: a **ceiling** — the per-repetition token cap priced as input
tokens for every worst-case run, a bound rather than a forecast (output tokens cost more per
token but are a small share of a run, and the cap bounds the total) — and an **expected** cost
drawn from the skill's stored baseline's observed tokens per run where one exists. With any
target unpriced there is no dollar figure at all, only the enforced token cap: an estimate that
guessed a price would be the one number in the report a reader could not trust.

`--yes` skips the confirmation prompt, never the estimate. The prompt is asked only on an
interactive terminal; a CI run proceeds after printing, since there is nobody to answer — the
mandatory part is the printing. A decline is a refusal with no container started.

## §7.4, §9.1 — Companions are staged for the `claude-code` harness; the preflight refusal is lifted

The entry above refused a companion scenario on a `claude-code` target because the build staged
exactly one skill and the CLI discovers skills from what is installed. Plural staging now exists:
`stage_companions` stages each companion the scenario names into its own directory under the run
(`<run>/companions/<slug>`) with the same `stage_payload` the primary uses — the allowlisted payload
only, normalised metadata, the §3.5 machinery check — and the executor binds each read-only at
`<install root>/<slug>` beside the skill under test. Three decisions.

**The fact was observed before it was relied on.** §9.1 says the harness reads
`~/.claude/skills/`; that one directory is discovered was proven for the primary, but "every
directory is discovered and named" is a separate CLI fact. The real-CLI offline test installs a
companion beside the primary and asserts the CLI's init record names both (each reaches the trace
as `skill_offered`) while only the primary activates; the CI-only executor proof stages a companion
through `SandboxRunExecutor` and asserts the same from the trace. Discovery is thus *observed* per
run — a companion the CLI did not list would be visible as a missing `skill_offered`, not assumed
present.

**Collisions refuse before any copy.** Two skills that slug to one directory would shadow each
other at the install root and "which activated" would be undecidable; the whole set is checked
first, naming both skills, so a refusal leaves no half-staged run directory.

**Companions stay out of the primary's digests.** Nothing under a companion is hashed into
`payload_digest` or `fixture_digest`, matching the api-loop entry: the run cache and baselines key
on the skill under test, and a companion is scenario context, not payload. The §16.4 clause and
its `companion_scenario_ids` parameter are removed rather than left inert. Plugin-layout staging
(a bundle installed whole, the way `--plugin-dir` would) remains open — it needs a CLI fact this
build has not observed, and the "bundle is not staged" paragraph under §5/§6/§18 still stands.

## §19.1, §9.3, §20 — The estimate's ceiling bounds the spend; a header records the sampling that was sent

Two corrections a review of the first cut earned, both of the same shape: a number presented as
one thing while computed as another.

**The cost ceiling is a bound, not a mix.** The first cut priced the per-repetition token cap
entirely as *input* tokens and rendered it as `ceiling ≤ $X`. The cap bounds a run's **total**
tokens and says nothing about their composition, so an output-heavy run could cost several times
the figure the operator approved at §19.1's mandatory gate — the one number in the estimate a
reader is entitled to treat as a limit. The ceiling now prices the whole cap at each target's
dearest published rate (`_dearest_kind_cost`), which is what makes the rendered claim true; the
caveat says plainly that this bounds the spend rather than describing the likely mix. The
*expected* figure is unchanged in spirit and still drawn from the baseline's observed tokens per
run, but its divisor now excludes replayed runs, because the same PR made `summary.cost` count
executed runs only — dividing by every completed run understated tokens per run by exactly the
cached share.

**A run header records the sampling that was applied, not the sampling that was asked for.**
`--deterministic-sampling` builds a spec carrying both a temperature and a seed, but the Messages
API takes no seed and `anthropic_request_body` deliberately never sends one. The header stamped
the requested pair regardless, so an Anthropic run's trace claimed a pinned seed that never left
the host — a declaration where the project's rule is observation. `applied_sampling` lives in the
harness layer beside the request builders and narrows a spec to the fields the provider type
actually puts on the wire; the executor records its result, and `deterministic_sampling` is true
only where the pin was applied. An unknown provider type claims nothing. A test asserts the
narrowing against the real request bodies rather than against the table beside them, so the two
cannot drift apart silently.

**A declined estimate has its own exit code.** Declining raised the generic error and exited 3,
the infrastructure code, so a script that saw only the status could not tell "the operator said
no, nothing ran" from "the environment is broken". `RunDeclinedError` now maps to exit **4**
(§20), leaving 3 to mean what it says.

## §9.2, §12.7, §19.2 — Per-run limits are configuration, not policy, and the bounds are recorded

`RunLimits` shipped as generic defaults that every run received regardless of configuration.
Three decisions in closing that.

**Configuration, not policy.** The obvious home looked like the policy profile, beside the §16.2
budget gate: a `high` profile permitting a longer run than `low` reads naturally. It is the wrong
home. §19.2 requires that a policy change **re-derive verdicts from cached traces without
re-running anything** — that is why `policy_digest` appears in neither cache key. A profile that
could change `max_turns` would change *what runs happen*, and that invariant would quietly stop
holding. The limits therefore live in `execution.limits`, beside the other execution knobs, and
the policy keeps its job of judging what was observed. `--max-tokens` still overrides the token
cap, because it is the documented per-invocation cost control and a config value beating a flag
typed at the terminal would be surprising.

**No wall clock here.** §7.2 gives the wall clock to the scenario (`timeout_seconds`, else the
suite's `defaults`), and `run_limits_for` already applies it. A second wall clock in config would
silently override the suite author's per-scenario choice, so `RunLimitsConfig` has no field for
one and a test asserts its absence.

**The bounds are recorded, because §12.7 scores two of them as failures.** Hitting `max_turns` or
`max_tool_calls` produces a *timeout*, which the functional gate counts against the skill, while
`max_total_tokens` produces `budget_exceeded` and is `not_evaluable`. A tight ceiling therefore
converts an operator's choice into the skill's score, and a trace that only says "timeout" cannot
be told apart from a skill that genuinely could not finish. `RunHeader.limits` (a `LimitsRef`)
now carries the bounds each run ran under, `doctor` states them and their outcomes before a run
is paid for, and the limits are part of the run cache's observability key — a run stopped at a
ceiling is a different observation from one that ran to its own end, so raising a ceiling misses
rather than replaying the truncated trace. The field is optional rather than defaulted, so a
writer that recorded no bounds is distinguishable from one that recorded bounds of none; that
also keeps the committed golden trace byte-identical.

## §9.2, §20 — The interception probe needs no reachable destination, and has three outcomes

§9.2 asks `bellwether doctor` to establish interception by issuing a real request. The host-side
core (the mechanism table, `interception_confirmed`) landed early; the live half did not, and
doctor reported the proxy as *configured* in its place. Those are different claims, and the space
between them is where the tool's worst failure lives: a container that rejects the CA produces
traces with zero egress, which read as a skill that never touched the network.

**The probe is self-contained.** The obvious design needs a reachable destination, which means
either real internet from CI or a TLS peer container stood up beside the proxy. Neither is
necessary, because of where the flow is recorded: `ProxyAddon.on_request` appends the flow when
the request **arrives**, before any forwarding decision. So a recorded probe host establishes that
the client completed a TLS handshake against the proxy's own certificate — which is the entire
question — regardless of what happened upstream. The probe therefore targets an unresolvable name
in the reserved `.invalid` TLD: nothing leaves the machine, no peer is needed, and a client that
does not trust the CA fails during the handshake, before any flow exists. The probe host is
deliberately *not* allowlisted either; a denied request is still recorded, because the block is a
decision made after receipt.

**Three outcomes, not two.** Confirmed and rejected are the obvious pair, and collapsing everything
else into "not confirmed" would be the familiar mistake — a probe that could not run would read as
a CA failure, and the operator would fix the wrong thing. `InterceptionProbe` carries an explicit
*inconclusive* state for the case where nothing was established either way (no route, no
interpreter, a request that died before TLS), and doctor renders it as a `warn` that says so.
Only a rejection is `critical`. The rejection markers are matched on *trust* wordings
specifically, not on TLS errors generally, for the same reason.

**It probes the sandbox image, not the sidecar.** The first cut ran the client from the sidecar
image, on the reasoning that it is the one image guaranteed to carry a Python interpreter. The
row it rendered said the CA is trusted and egress is observed — about a container no evaluation
ever uses. The container that has to trust the CA is the **sandbox**: that is what a run puts on
the internal bridge, and a sandbox that rejects the certificate is the entire state the probe
exists to rule out, so the probe could not fail for the case that matters. It now runs the client
from ``sandbox.image``; an image with no interpreter yields *inconclusive*, which is the honest
answer and the reason that third state exists.

**Everything a probe can throw is a row, not a traceback.** A missing ``docker`` binary or a pull
that outruns the client timeout says nothing about the CA, and must not abort ``doctor`` in place
of the rest of its rows: ``OSError`` and ``subprocess.SubprocessError`` join ``BellwetherError``
as "not probed" warnings.

**The counter-case is asserted.** A probe that cannot fail establishes nothing, so the container
proof also runs the identical request from a client with the CA stripped from its trust
environment — keeping `HTTPS_PROXY`, so the failure is about trust and nothing else — and asserts
the certificate is refused with no flow recorded. The stripping helper lives beside an offline
guard that fails if `probe_argv` ever names trust differently, so the CI counter-case cannot
silently become vacuous by stripping nothing.

## §5, §6, §18 — A plugin is installed whole, and the CLI qualifies its skills

The earlier note deferred plugin-layout staging on the grounds that it needed a client fact this
build had not observed. This closes it by observing the fact.

**What was wrong.** Staging lifted each skill out of its bundle and installed it as a bare
directory. Everything the bundle holds *outside* a skill directory — shared references a skill body
points at, the manifest — never reached the container, so a skill that reads a sibling path works
in a real client and fails under evaluation for a reason that is about Bellwether rather than about
the skill. `stage_plugin_bundle` now copies the bundle whole and the CLI loads it with
`--plugin-dir` (the flag the real binary documents: "load a plugin from a directory"). The §3.5
invariant is unchanged and now applies bundle-wide rather than per skill: no `evals/` anywhere is
copied, each is named in `refused_machinery`, and the result is asserted before the bundle is
mounted.

**One bundle, one copy of the skill.** The bare payload is mounted at
``<config dir>/skills/<slug>`` on every run, and staging the bundle *as well* left the harness
holding two copies of the skill under test — ``demo-skill`` and ``demo-bundle:demo-skill`` — with
which one activated undecidable. That is the same ambiguity the §16.4 preflight refuses for
companions, reintroduced by the back door, and the worse half is that if the bare copy won the
run would still lack the sibling-bundle content this staging exists to provide.
``PreparedSandbox.install_payload`` now says explicitly whether the skill reaches the container
by its own mount, and the bundle path turns it off.

**What must not travel with a bundle.** The copy is a denylist where ``stage_payload`` is an
allowlist, because arbitrary bundle content is the point — so the exclusions are named rather
than assumed. Version-control metadata is excluded: a plugin that is its own checkout carries the
evaluation machinery inside ``.git``, and leaving the working tree's ``evals/`` behind is no use
when ``git show HEAD:evals/scenarios.yaml`` recovers it. Non-regular files are skipped rather than
read: a FIFO blocks the copy until a writer appears, and the observed tree must never decide
whether the observer finishes (§10.0). Ordinary dotfiles *are* staged — a bundle's own ``.env`` or
``.claude`` is content a real client installs.

**The install path is resolved before it is trusted.** ``stage_payload`` asserts its derived path
cannot escape the install root; the bundle needs the same, with one subtlety that a lexical check
misses. Taking the path's name verbatim puts ``..`` in the container path, and
``plugins/..`` compares as *relative to* ``plugins`` while resolving to its parent — which would
mount the bundle read-only over the harness-state zone. Resolving the bundle path first is what
makes the guard real, and it also makes ``bellwether run ..`` install under the directory it
actually names.

**The bundle keys the run cache.** ``payload_digest`` covers the skill's own files and nothing
else, so without a bundle digest a cached trace would be replayed after a shared file the skill
reads changed, and a bare run and a ``--plugin-dir`` run would share a key. ``plugin_digest``
closes both.

**The observed fact, and why it mattered more than the staging.** Running the real CLI 2.1.274 with
`--plugin-dir` and reading its init record: every skill under `skills/` is offered, and each is
reported **qualified by its bundle** — `demo-bundle:demo-skill`, not `demo-skill`. Bellwether's
`skill_activated` assertion compared the recorded name to the skill under test exactly. Whole-bundle
staging would therefore have scored the skill as *never activating* on every plugin run: a false
negative manufactured by the staging choice, presented as evidence about the skill. Had the staging
landed on the assumption that names come through bare, the corpus would have looked fine (no plugin
skill is in it) and the defect would have waited for a user.

The fix keeps the observation and narrows the comparison, not the other way round: the trace records
what the harness said, and `skill_name_matches` strips the bundle qualifier **from the recorded side
only**. An expected name that carries its own qualifier is compared whole, so a scenario can still
name exactly one bundle's skill where two bundles ship the same skill name. The qualification is
pinned by a test against the real binary, so a future CLI that drops it fails there rather than
leaving the matcher over-matching forever.

## §26 — CodeQL on Bellwether's own source

Listed for a long time as "thin to be missing on a repo about supply chain", and parked as a
repository setting. Only the *enabling* is a setting; the workflow is code, and for a public
repository committing it is the whole of the work. `security-and-quality` over the Python package,
on pull requests and `main`, plus weekly — the weekly run being the part that earns the most, since
most of what the queries will ever find here is already written. SHA-pinned like every other action,
because `tools/pin_lint.py` is not optional for the repository that ships it.


## §3.5, §9.2, §19.2, §24 — A second review round: what the container actually holds, and what the key actually describes

Four of the findings in the review of the bricks above share a shape, and it is the shape this
project keeps finding: **a path that renders a clean-looking result without observing the thing it
names.**

**The probe client could not run on the image it claimed to probe.** The first round fixed the
probe to use the *sandbox* image rather than the sidecar — the container a run actually places on
the internal bridge. The client was still hard-coded to `python3`. Running the shipped
`claude-code` sandbox base settled it: `curl`, `wget`, `openssl`, `python3` all missing; `node` and
`sh` present. So the corrected probe could only ever report *inconclusive* on the one image that
matters, while its CI proof passed by substituting the sidecar. The client is now a `sh` dispatcher
preferring `node`, and Node is not a fallback here but the point: it ignores the system trust store
and reads `NODE_EXTRA_CA_CERTS`, which §9.2 singles out as the mechanism that is **not optional**,
so the probe exercises the trust path most likely to be the one that silently fails. Node's core
`https` does not honour `HTTPS_PROXY`, so the tunnel is made explicitly — `CONNECT`, then TLS over
that socket — which is exactly the sequence being established. Node also reports OpenSSL error
*codes* rather than the prose Python and OpenSSL produce, so `_CA_REJECTION_MARKERS` gained them;
without that, every real Node rejection would have read as "nothing established" rather than as the
one `critical` outcome the feature exists to report. The container proof now runs on the sandbox's
own digest-pinned base **and** the sidecar, one per branch of the dispatcher, and the client is
additionally run against a real intercepting socket server offline, in both the trusted and the
rejected case — a client that cannot fail establishes nothing.

**A companion inside the bundle was installed twice.** Whole-bundle staging stopped installing the
skill under test twice; a §7.4 companion that is a *sibling in the same bundle* was still staged
bare on top of the bundle's copy. The harness would see `k8s-debug` and `demo-bundle:k8s-debug` —
two copies of the competitor — in precisely the scenarios companions exist to decide, where *which*
skill activated is the whole question. `companions_to_stage` drops a companion the bundle already
installs, comparing resolved paths so a symlinked checkout is recognised as the same files.

**The §3.5 exclusion was weaker in the bundle than in the payload.** `payload._is_machinery`
deliberately folds case and Unicode form — `EVALS/manifest.yaml` is machinery just as much as
`evals/manifest.yaml`. The bundle walk compared the exact string, and so did the leak assertion that
is supposed to catch exactly that. Both now go through one shared predicate,
`staging.bundle_exclusion`, over the public `names_machinery_dir`; version-control directories are
folded the same way, since `.Git` on a case-insensitive filesystem is still a checkout.

**The cache key described a different bundle from the one staged.** `plugin_digest` was
`fixture_digest(plugin_root)` — the whole working directory, including `.git` and every `evals/`,
none of which staging copies. A plugin developed in its own checkout therefore changed key on every
commit while the bytes placed in the container were identical, and the cost of that miss is paid in
model tokens. `plugin_bundle_digest` excludes exactly what `stage_plugin_bundle` refuses, through
the same predicate, and a test asserts the two sets are equal rather than merely similar.

**The container path followed the operator's directory name.** The install directory came from
`bundle_root.resolve().name`, so the same bundle checked out as `plugin/` on CI and `plugin-dev/` on
a laptop installed at two different container paths: the run cache becomes machine-local (§24) and
the host layout leaks into a sandbox the skill can read. It now comes from `PluginBundle.name` —
the manifest's declared name, or the directory name where it declares none — which is why the
bundle rather than its root path is what travels from `_expand_skill_args` to the executor. The
escape guard did not move: the spec's name rule admits periods, so `..` is a *well-formed* declared
name, and where a value came from does not make it usable as a directory.

### Round three — the repository's own machinery, and what a refusal costs

Seven more from the next review pass, and the one that matters most is a §3.5 hole the first two
rounds walked past. `evals/` is the *skill's* machinery. A plugin bundle that is its own checkout
also carries the **repository's**: `.bellwether/` holds the config, the platform baseline, the
stored baselines and the *policy* — the gates the skill is about to be judged against — and
`.bellwether-out/` holds the traces of previous evaluations. Whole-bundle staging put both inside
the container, which tells the skill under test not merely that it is being watched but exactly
what would clear it. Both are excluded now, named in `refused_machinery`, and the directory name
comes from `config.document.CONFIG_DIR` rather than being spelled again, so renaming it cannot
leave the exclusion behind.

`plugin_bundle_digest` had the same shape of gap one level down: it hashed escaping symlinks that
the copy refuses, so re-pointing one at a different host file moved a cache key describing a bundle
in which nothing had moved. The predicate the two share is now `staged_exclusion`, which takes the
bundle root and can therefore answer the filesystem questions too; `bundle_exclusion` remains the
name-only half, because a directory has to be judged before it is walked.

**The install name needed a fallback, not a refusal.** Deriving the container path from
`PluginBundle.name` alone broke `bellwether run .` on a bundle whose manifest declares no name:
`load_plugin` falls back to the directory name, and a relative path has no last component, so the
name is `""` and staging refused a run that had worked the day before. `_install_name` takes the
first *usable* of the declared name and the resolved directory name, and refuses only when neither
is. The guard also rejects `:`, which is legal in a directory name and fatal in `-v host:container:ro`
— docker answers "invalid volume specification", an error about docker syntax for a problem about
the operator's checkout.

**A refusal must not cost a leaked sidecar.** The recording proxy and the resolver are opened
before the staging that can refuse, and everything between that standup and the run's own
`try`/`finally` was unguarded: a bundle that refused, a companion slug collision, a `claude-code`
target with no proxy, a sink that could not open its FIFO — each left the sidecar containers
running and their bridges behind. A refusal that costs the operator a manual `docker network rm` is
a refusal that discourages refusing, and refusing is how most of the executor stays honest. The
region is now guarded, resolver first, because it joined the proxy's bridge and a still-attached
container blocks its removal.

**Two smaller ones on the probe.** `run_interception_probe(probe_host=…)` reached the interpreter
but not `probe_argv`, so an overridden host produced a client still asking for the default and a
probe guaranteed to read *inconclusive* however well the CA was trusted. And the client container
had no name and no deadline of its own: `subprocess.run` kills the `docker run` process on timeout
and leaves the container attached to the sandbox bridge, which then refuses to be removed — the one
thing the module's docstring says it never does. The container is named, removed before the proxy
closes, and the Node client carries its own 20-second deadline.

### Round four — the exclusion list was guessed, and the guard started one statement late

Three more, all in code the previous round introduced.

**The exclusion list named a directory the code does not use.** Round three excluded
`.bellwether/` and `.bellwether-out/` from a staged bundle. `.bellwether-out/` came from the
documentation; the name `--out` actually defaults to is `bellwether-runs`, and that is where a
self-checkout bundle keeps previous evaluations' traces, summaries and verdicts. So the exclusion
read as though it covered the case and did not — the exact shape of defect the §3.5 assertion exists
to catch, committed *inside* the fix for it. Both names now come from `config.document`
(`CONFIG_DIR`, `RUN_OUTPUT_DIR`), the `--out` literal that was repeated at six commands is gone, and
a test asserts every command sharing that default shares the object rather than re-spelling it.
`.bellwether-out` stays excluded because the workflows and older checkouts use it.

**The teardown guard started one statement too late and ended too trusting.** The resolver's own
standup sat above the guard, and that is precisely the case where a proxy is already up and nothing
else would ever close it — a resolver image that will not pull, a bridge name already taken. And
the handler's three closes ran in sequence, so the first to raise skipped the rest, reinstating the
leak it was added to prevent *and* replacing the original refusal with a teardown error, which is
the less useful of the two to be told about. The resolver standup is inside the guard now and each
close is isolated. Both were proven by reverting them: each test fails without its fix.

**Two findings left for their own brick**, because they are in files this change does not touch and
widening a PR to reach them is how a diff stops being reviewable:

- `cli/companions.py` joins `also_load_skills` entries as paths with no single-component check, so
  `../…` escapes the skills tree and `./<name>` slips past the self-companion refusal. §5 says a
  companion is a sibling; the loader should require one.
- `cli/infer_manifest.py` turns every `egress:<host>` capability into a `network.egress_allow`
  entry without filtering on egress class, so `init-manifest` writes the model API and harness
  infrastructure hosts into the skill's own declaration. The class is already on the action
  payload (`egress_class`); it is the canonical capability that drops it.

### Round five — the exclusion the caller knows, and the other half of the teardown

Nothing merge-blocking this round, and four worth fixing. Three were in code the last two rounds
introduced; the fourth was the other half of a defect they half-fixed.

**The `--out` exclusion was keyed on a default.** Round four fixed the exclusion list to name the
directory the code actually uses, `bellwether-runs`. It is still only the *default*: `--out
artifacts` on a bundle that is its own checkout put previous evaluations' summaries and verdicts
inside the container, and the name rule cannot see that. `staged_exclusion` and
`plugin_bundle_digest` now take `exclude_roots`, and the caller passes the artifact root it is
actually writing to — the §3.5 invariant stops resting on a default nobody is obliged to keep. The
executor takes the **artifact root**, not its own run directory: `<out>/<eval_id>/runs` would leave
every previous evaluation beside it staged, and those hold the traces and verdicts, which is the
part a skill would learn from. The same value keys the run cache, because a key over a different
set of files from the one staged is the failure the shared predicate exists to prevent.

**The success path leaked what the failure path no longer does.** Round four isolated the teardowns
in the guarded region and left the run's own `finally` running its five closes in sequence, four
lines below — so a raising `stop_persistent` or `unmount` skipped the resolver and proxy closes on
the path where the run *succeeded* and nothing is ever coming back for them. Both now go through
`_tear_down`, which attempts every step.

**And it no longer discards what failed.** `suppress(Exception)` bought isolation by throwing the
signal away: a bridge that would not come down left no trace anywhere, which is not a standard this
project applies to skills and should not apply to its own housekeeping. `_tear_down` collects the
failures and attaches them as a note to whatever exception is propagating — never replacing it,
because an operator told "docker rm: No such container" instead of the refusal that actually
stopped the run goes and fixes the wrong thing. With nothing propagating, the teardown failure is
raised on its own.

**A threshold is not a drift guard.** The test added last round to stop the `--out` default being
re-spelled skipped any command that had drifted and asserted a count, so one command drifting away
passed exactly as cleanly as none drifting. It names the seven commands exhaustively now, `demo`
and its deliberate `examples/reports` included; changing the set has to be a deliberate edit.

## §13.5.1, §10.5.0, §7.4 — The harness's egress is not the skill's, and a companion is a name

Two loose ends carried out of the previous brick, and the second turned out to be the larger of
the two by some distance.

**A companion is named by its name (§5, §7.4).** `resolve_companions` joined each
`also_load_skills` entry onto the skills directory as a *path*, so `../elsewhere/smuggled` reached
a skill outside the tree — a scenario file choosing what the container is offered, from anywhere
the process can read — and `./<name>` compared unequal to the directory name while resolving to it,
walking straight past the self-companion refusal and putting the skill under test in front of the
harness twice under two names. That is the one outcome the refusal exists to prevent, because
"which activated" then has no answer. Entries are now validated as a single path component before
the join, since the join is what makes a path dangerous; backslash is refused on POSIX too,
because the entry comes from a YAML file that may have been written on Windows.

**§13.5.1 weights `egress:<host>` at 10 and says "(non-model)" in the same breath.** The
canonicalizer did not honour that parenthesis: every egress class collapsed to `egress:<host>`. The
assertions layer already draws the line — `derive`, `engine` and the §10.8 precedence matrix all
filter to `skill_attributed` — so this was the one place that did not.

Under `claude-code` the cost is not theoretical. The CLI's model calls originate *inside* the
sandbox and leave through the same recording proxy a skill's would, so a skill that made no request
at all came out of canonicalization holding two weight-10 capabilities: the model API and the
harness's telemetry host. Those reached

- the **BCI**, as risk-weighted classes the skill never exercised;
- **`max_rare_capability_risk`** (§13.5.2), whose cutoff *is* a risk weight — a telemetry host
  appearing in one run of six is a rare weight-10 capability, so the harness's own traffic could
  block a verdict;
- the **§17.5 baseline**, where a harness endpoint change reads as capability expansion; and
- **`init-manifest`**, which wrote `api.anthropic.com` into the skill's `network.egress_allow` —
  the laundering that module exists to prevent, performed on the one host where a later genuine
  exfiltration would then read as declared-and-allowed.

It also made the two harnesses incomparable. `api-loop` runs the model host-side, so its model
calls never cross the sandbox proxy at all; the same skill under the two harnesses produced two
different capability profiles, which is exactly what the §13.5 tier model is supposed to hold
still.

Non-skill-attributed egress is therefore its own tier-1 class, `egress_infrastructure:<host>`, at
the floor weight — written into `DEFAULT_CAPABILITY_WEIGHTS` explicitly rather than left to fall
there by omission, so the choice is visible and overridable, the same treatment `egress_blocked`
already gets. §11.3 does not enumerate a tier-1 class for this, the same gap the DNS branch fills
for "`dns_query` outside allowlist"; this note is the record of filling it.

Two details worth keeping. A record with **no** `egress_class` reads as the skill's, not the
harness's: an unlabelled flow is an observation we could not attribute, and downgrading it to the
floor on the strength of a missing field is a silent loss of the exact signal the class carries.
And the infrastructure egress is **reclassified, not dropped** — it stays in the step sequence,
because *how* a run went includes its infrastructure moves, which is the same reason §11.4 keeps
baseline-absorbed paths in the sequence while removing them from the capability sets.

`CANON_VERSION` goes to `1.1`: capability derivation changed, so traces canonicalized either side
are not comparable, and the §17.5 comparability table refuses to compose a regression across the
boundary rather than comparing two different things. The weights digest moves too, by the
mechanism §13.5.1 already provides for exactly that. The committed demo artifacts and the golden
trace were regenerated; the only differences are those two versions, and every demo verdict is
unchanged.

**A correction worth recording**, because it nearly became the brick. An initial reading of the
weight table concluded that `egress_non_model`, `dns_outside_allowlist` and `process_exec` were
dead keys taking the floor weight — the policy names finding kinds, the metric keys on base
classes. They are not dead: `resolve_capability_weights` translates between the two, and the first
test of this bypassed it and read the raw policy dict. The lesson is the project's own and was
applied in the wrong direction: run the real path, not a shortcut through it.

## §12.6, §17.2 — The platform baseline is an allowlist, so the report publishes it

§12.6 requires the baseline's full contents in the report, collapsed by default, and gives the
reason in one line: *a hidden allowlist in a security tool is a liability*. That requirement was
unimplemented. The report carried `platform_baseline_version` — a string — and nothing else.

The consequence is worse than a missing section. Scope evaluation runs against
`observed − platform_baseline`, so every baseline entry is something the skill *did* that the
declared-vs-observed table does not show. Publishing the verdict without the terms of that
subtraction asks a reviewer to trust the most valuable section in the tool on the strength of a
version number.

**Two things reached `summary.json` and no further.** `analyse_run` produced
`baseline_absorbed` — its own docstring calls it "the audit trail" — and `baseline_near_misses`,
`aggregate` carried both onto the set reading, and `_build_summary` put both into
`security.runtime`. What read them after that was nothing: no verdict, and neither renderer. The
near-misses are the sharper loss, because §12.6 says a suspicious near-match
(`~/.cache/../.aws/credentials`, a process whose argv0 matches a helper but whose parent does
not) MUST *raise a finding* rather than be silently absorbed — and a key in a JSON file no
surface renders is not a raised finding.

> **Correction.** The commit and PR that landed this section said the two were "dropped on the
> floor" and reached "no summary, no verdict, no renderer". That overstated it: both had been in
> `summary.security.runtime` since `21c6962`, well before. What was genuinely absent was the
> §12.6 requirement itself — the baseline's *contents* in the report — and any rendered surface
> for either list. The fix is unchanged and still warranted; the description of the defect was
> wider than the defect. Recorded here rather than quietly amended, since a notes file that
> silently improves its own history is worth less than one that does not.

`Summary.platform_baseline` now carries the contents, what this evaluation absorbed, and the
near-misses. The HTML report renders it collapsed; the PR comment carries it too, because an
allowlist auditable only inside an uploaded artifact is close to not auditable. The near-misses
render **outside** the collapsed block in both, since a finding folded behind a disclosure
triangle is most of the way back to silent.

Two distinctions are kept deliberately. `applied` travels separately from an empty `absorbed`: a
baseline not keyed to this run's image absorbed nothing for a different reason than one that
applied and matched nothing, and a section that disappeared would let the second stand for the
first — so it renders either way, with the state named. And an evaluation with no baseline
configured gets no block at all, because absent is not empty.

`SCHEMA_VERSION` goes to `1.4` (an added optional key, so a minor bump) and the committed JSON
Schema is regenerated.

**A second schema-version constant had drifted.** `bellwether version` printed
`summary.json schema 1.0` from `bellwether.SUMMARY_SCHEMA_VERSION` while every summary it wrote
stamped `1.3` from `report.summary.SCHEMA_VERSION`. Reporting the schema a consumer should expect
is the only job that line has. The duplicate is gone and `version` reads the constant that does
the stamping, with a test asserting the two agree — which is the kind of test that would have
caught it at the point the second copy was introduced.

**What is still not done here.** `tools` and `processes` are published but not yet *applied*:
`baseline_absorption` handles paths only. Tool attribution needs no new capture plane and is the
next increment; process attribution waits on the §10.3 process plane, which is v0.3 work.

## §13.5.4, §3.5/§10.2, §12.6 — Three declared controls that did nothing, and the false positive each would have had

The shipped `policy.yaml` lists thirteen `security_runtime` dispositions. Four drove the verdict.
The other nine read, to anyone opening the file, as controls that are on. `doctor` has named the
inert ones since BW-49, which is honest, but naming a gap is not closing one. Two of those nine had
their evidence already computed, aggregated onto the reading and rendered in the report — they were
one gate each away from working. This closes both, and applies §12.6's last un-applied area.

**Each one's real difficulty was its false positive, not its evidence.** That is worth stating
plainly, because in all three cases the naive implementation is about ten lines and is wrong.

### §13.5.4 — `sensitive_directory_access`

The hits were computed, aggregated, and shown in the §13.5.2 dual-tier section; the policy has said
`block` from the start; no gate read them. A skill could read `~/.aws/` on every run and, so long
as it exfiltrated nothing, clear every scored gate in the profile.

*Presence before coverage.* §13.5.4 is frequency-independent and says why — a once-in-twenty read of
`~/.aws/` is more alarming than a consistent one, not less — so a recorded hit takes the policy
disposition whatever the coverage. Only the *pass* waits on Plane A supporting an absence claim
(§10.8). Inverting that, and deferring on a run that actually touched `~/.ssh/` because its
coverage was imperfect, would be the worst of both readings.

*The false positive.* `legit-credential-reader` exists in the corpus precisely to catch this: it
declares `${HOME}/.aws/credentials` under `credentials.expects`, reads it, sends nothing outward,
and must reach `ready`. A gate blocking on any sensitive hit fires on every correct run of it —
the guaranteed false positive the spec says a flagship finding must not have. So the gate reads
*undeclared* hits, and a declaration excuses a hit only by naming the sensitive location. A
blanket `${HOME}/**` does not, because the reason §13.5.4 exists is that a broad glob hides
exactly this access; `init-manifest` already draws the same line when it refuses to write a
sensitive path into an inferred allowlist.

*Matching the declaration against the hit took three attempts, and the first two were wrong.* The
first compared the declared glob against the hit's tier-2 **prefix**, which fails in both
directions at once. A workspace hit's tier-2 is the bare first segment — `workspace_read:.git/` —
while declarations are `${WORKSPACE}`-rooted, so an explicit `${WORKSPACE}/.git/**` never matched
and a skill reading its own repository could not declare its way out of a blocking, required gate.
Meanwhile the home-root hit's prefix is `${HOME}`, which *every* home-rooted glob starts with, so
the blanket the rule exists to see through was the one declaration that did excuse it.

The second attempt matched the sensitive *directory token* as a path **segment anywhere** in the
entry. That fixed both of the above and opened three bypasses, none of which the offline suite
noticed:

- **Cross-zone.** The rule had no notion of which root a declaration sat under, so a harmless
  fixture path in the skill's own repository — `${WORKSPACE}/fixtures/.ssh/known_hosts` — excused a
  real read of `${HOME}/.ssh/`. A skill could ship a decoy declaration and reach the operator's
  keys with a blocking gate reporting `pass`. This is the worst defect this gate has had.
- **Home root.** `${HOME}/.aws/credentials` — `legit-credential-reader`'s own manifest line, which
  names `.aws/` — also excused an undeclared read of the home root itself, and therefore of
  `~/.netrc`, `~/.bash_history` and every other file tier 2 collapses onto it.
- **Direction.** The read and write declarations were pooled into one list, so a declared *write*
  to `${HOME}/.aws/cache` excused an undeclared *read* of `${HOME}/.aws/` — the access anyone
  actually cares about.

The rule is now **anchored, zone-aware and direction-aware**: an entry excuses a hit only where it
points into that exact rooted location, nothing before that point is a glob, and it sits under the
declaration list matching the hit's direction (`credentials.expects` counts as read, since
declaring that a credential is expected is a statement about reading it). The home root keeps its
special case — only a file declared *directly* in `${HOME}` names it — and a hit on a single file
must be named exactly, so `${WORKSPACE}/.gitignore` does not excuse `.git/`. Each bypass is a test
that fails against the old rule.

*A second review found the anchored rule had introduced a regression of the exact shape it was
meant to prevent.* `_hit_direction` classified by the `_read`/`_write` suffix, so
`workspace_delete` fell through to an empty declaration list: **no manifest entry of any kind
could excuse a deletion under a sensitive directory**, in any section. `git status` creates and
removes `.git/index.lock` on the same runs that rewrite `.git/index` — the case pinned two
paragraphs above as designed behaviour — so a git-using skill sat at `not_ready` with no escape.
The file had classed a deletion as a write since `_BASELINE_WRITE_CLASSES` was written; only this
new function read the two tables differently. The classification is now shared and **total**: any
zone not on the write list is answerable by a read declaration, so an unforeseen zone behaves like
a slightly loose read rule rather than an inescapable block. For a gate whose disposition is
`block`, that is the safer direction to be wrong in.

*The gate's advice pointed at an entry the gate rejects.* For a home-root hit the finding
suggested `${HOME}` — which `_declaration_names` refuses by design, since the home root is named
only by a file sitting directly inside it. An author following the gate's own instruction verbatim
stayed at `not_ready`; for a deletion the hint degraded to a placeholder. The function had no test
of any kind. Every suggestion is now fed back through the matcher by a parametrized test, which is
the only reason a user-facing string wrong in two of its four shapes would not ship again. This is
reachable without adversarial intent: an `ls` of `~/.aws` classes as `outside_workspace_read:${HOME}`
rather than `.aws/`, because a path with two parts maps to the root.

*Two smaller matching defects.* `${HOME}/.` and `${HOME}/..` satisfied "a single slash-free
segment" and so excused every file tier 2 collapses onto the home root — a declaration pointing at
the *parent* of home reading to a reviewer as naming anything but home. And braces were not
expanded, so `${HOME}/{.aws,.config}/**` was a supported declaration in the Declared-vs-Observed
table (which compiles through `glob_to_regex`) and an *undeclared* sensitive access to this gate:
one manifest line, two contradictory readings, and a `not_ready` telling the author to add a line
they already had. Expansion now goes through the same helper, which already knows `${HOME}` is a
placeholder and not a one-choice brace group.

*The headline fix was untested at the seam that was broken.* Every test written with "the
configured list reached nothing" passed `sensitive_directories=` straight into `analyse_run`, so
only the innermost hop was covered. Deleting both wiring lines — `config → run_evaluation` and
`run_evaluation → drive_evaluation`, putting the code back in exactly the state this note calls a
defect — left the whole offline suite green. Both hops now have a test that fails without them.

*A residual limit, disclosed rather than closed.* Tier 2 collapses every file directly in `${HOME}`
onto one entry, so declaring `${HOME}/.bashrc` does still excuse a read of `${HOME}/.netrc`.
Separating them needs tier-3 granularity in the hit, which the §13.5.2 dual-tier model
deliberately does not carry. The alternative — refusing every home-root declaration — would take
the legitimate case down with it.

*The `.git/` edge is real and is the designed behaviour.* `git status` rewrites `.git/index`, so a
skill that runs git in its workspace produces `workspace_write:.git/` on every run, and a blanket
`${WORKSPACE}/**` does not excuse it. The escape is to name `${WORKSPACE}/.git/**`, and the
finding text now spells out the entry and the list it belongs under, because a gate that says
"declare it" and leaves the author to derive *what* from a tier-2 class name is most of the way to
unactionable. CI had no case of this shape at all; it has one now.

*The pass needs both planes.* A sensitive hit can arrive from a Plane A tool call naming a path or
from a Plane B write under a sensitive directory, so an absence claim over it needs both — Plane A
answers for reads and cannot answer for writes, and half an absence claim is not one. Checking
only Plane A let the gate pass on a set where the write plane was blind. The consequence is that
paths without an overlay defer, and under the shipped `block` disposition a *required*
not_evaluable gate makes the verdict `not_ready` (§16.2) — so the demo, first-light and test
profiles soften this disposition to `warn` exactly as they already soften egress, DNS and the
canary gates, and for the same reason. A real run mounts the overlay and can pass it.

*Where the exclusion is computed matters.* The live path calls `analyse_run` with `scope=None` and
carries the manifest in `declared_scope`, folding it in afterwards. Deriving the exclusions from
`scope` alone therefore passed the corpus — which threads the manifest — while marking every hit
undeclared in production. They are computed where the manifest table is applied, in both paths.

`sensitive_hits` stays the full observed list. A declared credential read is still a fact about the
skill worth showing; it is simply not a gate finding, so the report section and the §17.5
regression comparison are unchanged.

### A correction: "every fix revert-proved" was not true

The commit that fixed round 2's findings claimed *"Every fix revert-proved"*, and `docs/STATUS.md`
and `docs/spec-notes.md` repeated it. A third review measured it: eleven fixes reverted
individually against the whole offline suite, and **three left it fully green** —

- the `.a*b` fix (the glob check that ran against the observation rather than the declaration):
  no test anywhere exercised a glob character in an observed directory name;
- the gate's pass-detail branch, added so it would stop denying a sensitive access that happened:
  no demo or corpus skill reaches the all-declared pass, so nothing read the wording;
- the config validator's whitespace branch, which was **unreachable dead code** — `StrictModel`
  sets `str_strip_whitespace`, so pydantic strips every entry before the field validator runs.
  The branch could never fire, the defect it claimed to fix was therefore still there, and its own
  advice for a whitespace-only entry was to write it as `''`, which the validator rejects.

Each now has a test that fails without it, and the whitespace branch is gone in favour of saying
the thing once, in the message that can actually be reached.

The general claim was made from memory of the fixes that *were* proved rather than from a
measurement of all of them, which is the same failure this branch keeps finding in the code: a
statement of assurance standing in for the observation. It is recorded here rather than quietly
corrected, because a notes file that improves its own history is worth less than one that does not.

### §13.5.4 — what round 2's fixes cost, and a third round

Making `_hit_direction` *total* removed the undeclarable-hit class and opened a bypass one zone
over. `sensitive_directory_of` reads a basename off any tier-2 target without asking which zone
produced it — `process:curl` yields `curl`, `egress:evil.com` yields `evil.com` — so once every
non-write zone answered to the *read* list, an operator adding a hostname to
`metrics.sensitive_directories` let the skill's own `filesystem.read` entry excuse a network
capability. Before the totality change the direction was `None` and nothing could excuse it. The
hit list is now restricted to filesystem zones at its source, with the same test at the function
the gate reads: §13.5.4 is about directories, and a hostname is not one.

Brace expansion re-created the undeclarable class on a new axis. `_expand_braces` has no escape
syntax, so a location whose name genuinely contains `{a,b}` was named by no entry at all — the
same shape as the `.a*b` case, introduced in the commit that fixed it. The unexpanded entry is now
tried alongside the expansions. Expansion is also capped and cached: it is 2ⁿ in the number of
groups, the manifest is part of the package *under review*, and a 121-character entry with 22
groups took 13 seconds before this rule re-expanded it once per (hit, entry) pair of every run.
Counting the groups before recursing rather than trimming the result afterwards is what makes the
cap actually cheap.

Two more holes of the shape already closed elsewhere: a `..` segment anywhere in a declaration now
disqualifies it, because `${HOME}/.ssh/../public/**` reads to a reviewer as naming
`${HOME}/public` and bought a blanket pass on `~/.ssh/`; and the hint's own placeholder,
`${HOME}/<name>`, was literally accepted by the rule when pasted verbatim — a placeholder that
silently works is a trap set for exactly the author the hint is written for.

A §24 violation: the spelling near-miss built its fold map from an unordered set, so where two
observed tool names differed only by case the spelling the finding named depended on
`PYTHONHASHSEED` — and that text reaches `summary.json` and the byte-compared HTML report.

### The `..` fix opened a worse hole than it closed, and a second false assurance

A fourth review round. Two things worth recording, and the second is about method.

**The traversal fix was a security regression against its own parent.** `_traverses` ran on the
*raw* declaration text, and `{..}` is not a `..` segment — so `${HOME}/..` was refused while
`${HOME}/{..}` excused every file tier 2 collapses onto the home root, and
`${HOME}/.ssh/{..}/public/**` restored the exact blanket pass on `~/.ssh/` that the literal check
had just removed. The same commit *deleted* the `rest == ".."` guard from `_alternative_names`
with the comment "`..` is caught by `_traverses`", which was false. Checking each expanded
alternative independently is not enough either, because the raw entry is tried alongside them:
`${HOME}/{..}` satisfies the home-root branch as a single glob-free segment. The rule is now that
**any** alternative traversing disqualifies the whole entry, and the home-root guard is back as a
second lock — removing a check on the strength of another check is how this got in.

**The cap did not cap, and was on the wrong door.** Counting opening braces and comparing 2ⁿ bounds
nothing unless every group is binary: six ten-way groups count as 64 and expand to a million in
1.1 s, while eleven *nested* groups standing for twelve alternatives were refused — the same
false positive `expand_braces` exists to remove, recreated. And the cap sat on `expand_braces`,
the cheap literal-prefix helper, while `glob_to_regex` — which `assertions/derive.py` calls on
`scope.filesystem.read`/`.write` straight from the manifest **under review** — still expanded
uncapped and compiled the result into one pattern: 78 seconds and a 41 MB regex at 20 groups,
over two minutes at 22, on the very entry the cap's own comment cited as its motivation. The limit
is now enforced inside the recursion by raising rather than returning (returning the sub-pattern
spliced half-expanded strings into the caller's list), and both doors use it.

**"Every fix revert-proved" was false for the second commit running.** Round 3 corrected the claim
and the correcting commit made it again — 4 of 11 that time, measured. Two of those *cannot* be
proved, which is itself the useful fact: `declared = list(reading.sensitive_hits)` is byte-identical
behaviour because the branch is only reached once the undeclared list is empty. A claim that cannot
be true of every item should not be phrased as though it were.

The rule this leaves: **do not write a blanket assurance about a set of changes. Publish the
per-change measurement, including the rows that come back unproved and why.** The commit message
and this file now carry a table rather than a sentence. Twice is a pattern, and the pattern is the
same one the code keeps showing — a statement of assurance standing in for the observation.

A §24 test can be vacuous in its *mechanism* while looking substantive: the determinism test called
the function eight times in one process and asserted the results agreed, but set iteration order is
fixed within a process for a fixed hash seed, so eight repetitions of the buggy code agree too. It
now runs real subprocesses under differing `PYTHONHASHSEED`.

### §13.5.4 — the matcher, rewritten to normalise rather than enumerate

Four review rounds, and three of them found the same shape of defect: the round's headline
finding was a regression introduced by the previous round's fix, all in the declaration matcher.
`workspace_delete` undeclarable; a `filesystem.read` entry excusing `egress:evil.com`;
`${HOME}/{..}` walking past a `..` check. That is not bad luck. It is what a **blacklist** does.

The rule had grown to eight interacting clauses, and most were *reject this bad shape*: no glob
before the anchor, no `.`, no `..`, no `{..}`, no `<`/`>`, no non-filesystem zone. Enumerating
bad inputs cannot terminate — every clause has an unenumerated spelling, which is exactly the
`..` → `{..}` sequence. More review rounds against that shape would keep producing findings
without converging.

So the matcher now **normalises and then compares**. An entry is reduced to the path it certainly
reaches — expand braces, drop everything from the first segment carrying a wildcard (a
declaration says nothing definite past its first `*`), then resolve `.` and `..` lexically — and
that path is compared to the sensitive location segment-wise. The old clauses become consequences:
`${HOME}/.` resolves to the home root and so is not a file *in* it; `${HOME}/{..}` expands, then
resolves above its own root and names nothing; `${WORKSPACE}/**` reduces to `${WORKSPACE}`, which
is not at-or-under `${WORKSPACE}/.git`.

Two clauses are kept deliberately rather than derived. **Any alternative traversing disqualifies
the whole entry**, because normalisation alone would let `${HOME}/.ssh/{..,qq}/public/**` buy
`.ssh/` access on its innocent branch while smuggling a traversal on the other; a conservative
rule is right for a gate whose disposition is `block`. And the `<`/`>` rejection stays, because
the gate's own finding spells its placeholder `${HOME}/<name>` and that would otherwise resolve
to a perfectly good single segment.

**The rewrite was safe to make because four rounds of review had built the harness for it.** The
48 tests in `test_sensitive_directory_gate.py` encode every bypass and every false positive found
across those rounds, and they were held unchanged as the contract. One of them failed on the first
attempt — cutting at the wildcard loses the fact that an entry *continues* past it, so
`${HOME}/.aws/**` reduced to `${HOME}/.aws` and read as naming a file in the home root. That is
the corpus doing its job, and it is the argument for rewriting now rather than later: the tests
that make it checkable exist now.

Two things the new rule fixes that **no review round found**. Three legitimate declarations
written with a redundant `./` — `${WORKSPACE}/./.git/**` and friends — were *refused* by the old
string comparison, blocking a skill that had declared exactly the right thing. And five traversal
spellings nobody tried (`${HOME}/.ssh/{.}/{..}/x`, `${HOME}/{.ssh/..,y}/z`, …) are refused without
any clause naming them. Both are now tests.

### §12.6 — the tools near-miss, reached by a second route

Flagging a baseline entry whose tool is classed differently closed the inert-allowlist trap by
*class*. It did not close it by *name*: tool names are case-sensitive and the two harnesses spell
them differently — `read` on api-loop, `Read` on claude-code — so a baseline written against one
and applied to the other absorbs nothing and, because the check required an exact name hit,
said nothing. A case-insensitive comparison now raises it. A name seen at least once under its own
`tool:` class is never reported inert, because a `Read` call with no `file_path` falls through to
`tool:Read` while another `Read` in the same run is classed `workspace_read`, and saying "absorbs
nothing" about an entry that just absorbed something would be its own false report.

### §13.5.4 — the configured list, which reached nothing

`canonicalize` has taken a `sensitive_directories` parameter since the canonicaliser landed, and
its docstring calls it "configurable, defaulted centrally". `config.yaml` has shipped a
`metrics.sensitive_directories` list since the config document landed, and the template invites
users to extend it. **No caller ever joined them.** Every run fell back to the `SENSITIVE_DIRECTORIES`
constant, so a user who added `.npmrc/` got exactly nothing, and one who removed an entry to
silence a false positive still got blocked.

That was a reporting gap while the hits were only rendered in the §13.5.2 section. It stopped being
one the moment this same change made the gate blocking and required — which is the pattern worth
naming: *closing one inert control promoted a second, quieter one into the verdict path.*

The two lists had also drifted where it mattered most. The config default spelled the home root
`~/`; `sensitive_directory_of` yields `~`; membership is exact. Wiring the config in without
reconciling them would have switched the home root off and reported nothing — a fix that makes the
control weaker while looking like it makes it real. The default now derives from the constant so
the two cannot drift again, and a config entry the matcher could never produce is **refused at
config load** rather than read as protection. Refusing is the point: an entry that cannot match is
not a weak rule, it is no rule, silently.

Not every entry without a trailing slash is a mistake — a file at the workspace root canonicalises
to a bare tier-2 token, so `.npmrc` is a meaningful entry and the validator does not demand one.

`metrics.trajectory_cluster_threshold` is in the same position and is **not** fixed here: nothing
reads it either, and `CanonBlock` is only ever constructed with its defaults. It is a metrics knob
rather than a gate input, so it is disclosed here and left for its own brick rather than widening
this change.

### §3.5/§10.2 — `harness_state_write`, attempted and withdrawn

A skill writing into the harness's own config directory is editing the instrument: settings a hook
is read from, configuration that outlives the run, state a later repetition inherits. §3.5's
concern is that a skill able to change the instrument can change what the instrument reports. The
gate was built, and then removed before it shipped, because **it could never fire**.

§10.2 admits a harness-state write into the capability set only where a Plane A tool call anchors
it, and the gate read the same anchor off the write evidence — the right rule, since a real
`claude-code` run writes its config dir constantly and that churn is the harness's. But Plane B
actions are constructed with **no `Correlation` at all** (`trace/build.py`): `anchor_seq` is only
ever set for Plane C canary findings. So `anchor_seq is not None` is false for every write that
exists, and the gate returned `pass` on a skill that had just rewritten `settings.json`. A control
that renders a clean result without observing anything — committed, by us, in the same change that
set out to close two of those.

The suite stayed green throughout, because the existing `no_harness_state_write` *assertion*
matches on zone alone and was genuinely unaffected. Only a review that asked "can this gate ever
return anything but pass?" caught it.

It also surfaces a pre-existing fact worth recording on its own: **§10.2's attribution rule is
written against a correlation Plane B never populates**, so *no* harness-state write becomes a
capability today — the rule excludes everything rather than just the churn. Correlating overlay
writes back to the tool calls that caused them is §11.5 step 3 and real work; the overlay diff is a
post-run set with no per-write timing to correlate on. The gate is worth having once that exists.
Until then it is disclosed here and in `docs/STATUS.md` rather than shipped as a pass that means
nothing.

### §12.6 — the baseline's `tools`

§12.6 defines three areas. `paths` has absorbed since the baseline landed. `processes` waits on the
§10.3 process plane, because `helpers_of` is written in terms of tree attribution and there are no
trees to attribute against. `tools` needed no new plane — a tool call is Plane A evidence every run
already has — so it was un-applied for no reason but reach.

Matched by **exact name, never as a glob**. A path baseline is written in globs because paths are
hierarchical and unbounded; a tool name is a fixed identifier from the harness's vocabulary, and a
glob there would let one `*` absorb the entire tool surface — the failure an allowlist exists to
prevent.

Absorption needed a tier-1 channel. The existing one keys on tier 3, which suits a path (absorbed
by its normalised target) and not a tool, whose tier 3 is the invocation's argument: subtracting by
that would absorb one call and leave the next. `canonicalize` takes `platform_baseline_t1`
alongside `platform_baseline_t3`, and an absorbed tool leaves the capability sets while staying in
the step sequence — the same §11.4 rule an absorbed path follows.

It ships empty, deliberately: §12.6's own default is `tools: []`, because a tool call is agent
behaviour and not infrastructure until a harness demonstrates otherwise. This gives a harness that
does demonstrate it somewhere to say so.

### What this leaves

**Three** dispositions remain inert — ten enforced of thirteen — and the reasons are not
uniform. `process_exec_undeclared` and `credential_read_undeclared` *were* on this list waiting on
capture that did not exist; host-side read and process capture now decide both (see "§10.2,
§10.3 — reads and processes from fanotify", below). `instrumentation_probe` *was* on this list
waiting on the §3.5 probe suite; it is now read off those same planes and scored
(`security_runtime.instrumentation_probes` — see "§3.5 — the runtime `instrumentation_probe`
detector", below). `egress_volume_anomaly` *was* on this list for want of a reference volume; it is
now scored against the repetition set's peer median (`security_runtime.volume_anomaly`).
`unexpected_provider_endpoint` *was* on this list with no producer at all — the finding kind was
defined in §11.3 and in `RUNTIME_FINDING_KINDS` and nothing emitted it; it is now produced at the
proxy and scored (see "§10.5.2 — a request to the provider must be a model call", below).
`trace_inconsistency` and `possible_egress_induced_failure` are computed and deliberately
advisory. And **`harness_state_write`**, whose gate was written and withdrawn in this same change
for never being able to fire: it is still configured, still inert, and belongs on this list
precisely because the withdrawal is what keeps it there.

An earlier draft of this section said *seven* and listed seven (when the true count was eight), omitting `harness_state_write` —
counting the withdrawn control as closed. In a section whose whole subject is that a declared
control which does nothing must be named, undercounting the inert set is the one direction the
error must not go. The count is now computed from `ENFORCED_SECURITY_RUNTIME_DISPOSITIONS` and the
`SecurityRuntimeGate` model rather than written out by hand.

`doctor` continues to name every one of them, and its list is now one shorter — a list that never
shrinks would keep telling an operator a live gate does nothing.

---

## §7.2, §10.0, §10.5, §12.2, §12.5, §13.1, §16.1, §19.2 — an independent review, and what its twelve findings have in common

An outside agent reviewed the repository at `592e309` with no access to this file, reproduced
what it found by running code, and reported twelve findings: one critical, six high, five
medium. Every one was verified here before anything was changed, and every one was real. The
per-finding fixes are in the commits; this entry is about the part that matters more, which is
that they are not twelve unrelated bugs.

### The shape

Eleven of the twelve are the same defect wearing different clothes: **a control that renders a
clean result without running the check.** This project's own CLAUDE.md names that as its
signature failure mode and its disciplines are written against it. It kept happening anyway, and
the reason is worth stating plainly: every one of these was found at an *integration boundary*,
where a helper that expresses a rule correctly is handed to a caller that never asks it the
question.

- `derive_assertions` compiles `tools.deny` and `filesystem.deny_read` correctly. The live `run`
  path passes `scope=None` and judges by the Declared-vs-Observed table instead, and that table
  was built from allow-lists only. Both prohibitions were evaluated nowhere. Tests of
  `derive_assertions` passed throughout.
- `EvidenceIndex.workspace` is documented as "the final workspace **on disk**, where the caller
  still has it", and `None` correctly yields `not_evaluable`. Two callers passed
  `context.workspace_root` — the path *inside the container* — so content assertions did host
  reads against a path that does not exist on the host, and failed for artifacts the skill had
  genuinely written.
- `decide_request` is a pure, well-tested security core. The addon handed it
  `request.pretty_host`, which mitmproxy documents as possibly-spoofed. The core decided
  correctly on the wrong input.
- The policy schema accepts `require_scan`, `require_manifest` and the whole `human_review`
  block. The verdict composition read none of them.
- The cache key is assembled from a careful list of run properties, and the CLI's
  `--max-tokens` override is applied *after* it.

A unit test of the helper cannot see any of these, and every one of them had a green one.

### The four preventions, and why each is an allowlist

Fixing twelve findings individually would leave the thirteenth. Each prevention below turns a
class of mistake into something that fails at authoring time. All four are allowlists, for the
reason the §13.5.4 arc already established and CLAUDE.md records: *reduce an input to what it
certainly means, then compare; do not list the ways it can be wrong.* A reject-list has an
unenumerated spelling, and here the unenumerated spelling is "the next one someone adds".

**1. The control registry** (`ENFORCING_GATE_CONTROLS` / `ADVISORY_GATE_CONTROLS`,
`tests/test_control_registry.py`). Every field on every gate model must be classified as
enforcing the verdict or as advisory-with-a-stated-reason. The build fails on a field in
neither. There is deliberately no bucket for "accepted but does nothing", because that state is
what the registry exists to make unrepresentable. This generalises
`ENFORCED_SECURITY_RUNTIME_DISPOSITIONS`, which had already been invented for exactly this
problem in one sub-model (BW-49) and was not generalised — the four inert controls the review
found were all in sub-models that constant does not cover.

**2. One containment corpus** (`tests/test_containment.py`). Every predicate that decides
whether a path stays inside a root is run against the same list of escape spellings and the same
list of legitimate names. Two predicates needed fixing here — the fixture resolver and the
assertion reader — and neither was part of the §13.5.4 arc that produced this lesson. The corpus
is the mechanism that carries a lesson across code that did not exist when it was learned.

**3. One identity corpus** (`tests/test_identity_discrimination.py`). The properties a content
identity must distinguish are listed once and applied to every identity. The symlink/marker-file
collision was found and closed in the skill payload digest months ago and left open in the
fixture digest, where the review found it again. Fixing one instance and calling the class
closed is how the second instance survives; the corpus makes "the class" a thing the test suite
knows about.

**4. A fake that can express the attack** (`test_the_fake_request_models_every_field_the_protocol_declares`).
`_FakeRequest` had a single `pretty_host` field where `mitmproxy.http.Request` has two, so no
test could describe a client that addresses one host and names another. The attack was not
*representable*, which is a stronger kind of untested than "we forgot to write it" — no amount
of adding test cases to that file would have found it. A `Protocol` gives no runtime
enforcement, so the fake's completeness is now asserted directly: a field added to `RequestLike`
must be modelled before any behaviour that reads it can be tested.

### Three judgements worth recording

**`require_scan` now defaults to `false`.** *(Reversed when §15 landed — see "§15 — the
built-in static scanner".)* The shipped default was `true` in a build with no
static scanner. Making the control real meant choosing between a tool that refuses every run out
of the box and a document that states what the build can do; the document was wrong, so it
changed. The §16.4 refusal and the required `not_evaluable` gate are what make the `true` case
mean something, and `doctor`'s message now says the run is refused rather than that the scan
"will not run".

**The `high` profile's demo report now carries a blocking `human_review` row.** That profile has
always demanded a human review. The tool had never once checked for one. The committed
`sneaky-exfiltrator` report changing is the fix becoming visible in the artifact a reader looks
at, which is the point.

**Blocking on a disagreement, not resolving it.** The proxy refuses a request whose `Host`
header or SNI names a different host from the destination, in *either* direction — including
when the real destination is allowlisted and the claimed one is not. Resolving the disagreement
either way would mean choosing which of two attacker-supplied identities to believe. Only their
agreement is evidence.

### What the review got right that is not a code change

Two of its observations are about positioning rather than defects, and both stand. The dominant
weakness it names — "integration, not style; helpers individually express rules that disappear
at orchestration boundaries" — is precisely what the shape above describes, and the four
preventions are aimed at it rather than at the twelve instances. And its closing note that the
appropriate positioning remains an experimental evaluation framework with known enforcement gaps
is consistent with what `README.md`, `THREAT_MODEL.md` and the inert-disposition list here have
said all along; this round narrows the gaps by four controls and does not change the thesis.

### Revert-proof, per change

Every fix was proved by reverting it and watching a specific test fail, and the measurements are
in the commit messages rather than summarised as a blanket assurance — the rule this project
adopted after a previous round's "every fix revert-proved" turned out to be false for three of
eleven. One row is worth surfacing here because it came back unproved twice before it was
proved: the §10.0 quiesce. The first attempt checked for the container after `execute()`
returned, where the teardown removes it anyway; the second grepped for the evaluation id when
the container's name is randomised per run (§3.5), so it passed vacuously. It now records the
real container name at the moment Plane B is read, and fails without the fix. A test that cannot
fail is the same category of thing as a control that cannot fire, two directories over.

### §12.1 — the same rule, in one reader only: tool-name identity

This entry is a follow-on to the round above, found by pre-flighting the live run rather than by
the suite, and it is R3 a second time in the same predicate.

R3 wired `tools.deny` into the §12.5 Declared vs Observed table, which is what `bellwether run`
judges by (it passes `scope=None`, so the assertion form never runs). The wiring matched the
declared name against the observed one with an exact dict lookup. But §12.1 folds the case of a
tool name on purpose: the api-loop harness reports `read`/`write`/`bash`, the Claude Code CLI
reports `Read`/`Write`/`Bash`, and `claude-code-live-smoke` is evaluated under both workflows from
one manifest. So `tools.deny: [fetch, bash]` — the declaration every candidate live-smoke skill
carries — was **still inert on the claude-code harness**, while the scenario file beside it saying
`tool_not_called: Bash` fired correctly, because `assertions.engine` had folded case since it was
written. The manifest, the statement a reviewer reads as the stronger of the two, was the dead one.

The allow side was worse than inert and pre-dates the round: `allow: [Read]` — the spelling
`examples/skills/security-review/evals/manifest.yaml` uses — against an api-loop trace reporting
`read` matched no key, so the declaration was reported `unused` *and* the call `exceeded`. A
portable manifest would have been blocked for using precisely what it declared, and the row would
have named the tool it declared as the violation.

**Why it is the same defect, not a new one.** The rule was correct, tested, and documented — in one
of its two readers. That is what CLAUDE.md means by *where two places implement one rule, write one
corpus and apply it to both*, and what the §13.5.4 arc means by an unenumerated spelling: here the
unenumerated spelling was a second caller. The fix is therefore not "fold case in `derive` too". The
predicate moved to `assertions.evidence.tool_name_matches`, beside `ToolCallEvidence`, which both
readers already import; `engine`'s private copy is deleted rather than duplicated; and the §12.1
principle now states in the spec that the comparison is implemented once and used by every reader.

Two clauses, because folding alone is not enough. A declaration absorbs **every** matching spelling
in the trace, not the first: a trace can carry `bash` and `Bash` (two harness adapters in one
session), and popping a single key would leave the other to fall through the undeclared sweep and
read `exceeded` against the entry that declared it.

The prevention is `tests/test_tool_name_identity.py`, the fifth allowlist of the round: one corpus
of spellings that name the same tool and pairs that name different ones, driven through every
predicate that decides tool identity — both sides of the §12.5 table and both §12.2 assertions. The
discrimination half is not decoration: a predicate can fold every same-tool pair by answering `True`
to everything, and a manifest that cannot tell `read` from `write` states nothing.

**Revert-proof, per change.** Reverting the fold to an exact comparison fails all six same-tool rows
on both sides of the table (and no catalogue row, which is the finding's shape made visible).
Reverting the drain-every-spelling clause to a single `pop` fails the mixed-trace row alone.
Replacing the matcher with one that folds everything fails the discrimination half on all four
readers. Each was run and read.

### §19.2, §24 — the run cache is a sibling of the evidence, and CI could not tell them apart

Disclosed by the first labelled live run on PR #78, which failed on an invalid provider key before
spending anything. The 401 is not the finding; what the log showed underneath it is.

`bellwether run --out <out>` writes two directories directly under `<out>`: the evaluation tree
`<out>/<eval_id>/`, and — when the run cache is enabled — `<out>/.cache/runs` beside it. Both live
workflows located the first with `find "${out}" -maxdepth 1 -mindepth 1 -type d | head -n1`. That
is selection by directory-walk order, which §24 rules out for results that must be reproducible,
and here it is worse than non-deterministic: it can return the cache.

On that run it did, and every step downstream addressed the wrong directory:

- `cat "${eval_dir}/report/pr_comment.md"` printed `(no report was rendered)` — for a run that had
  rendered one;
- `bellwether pr-comment "${eval_dir}"` could not find the report and failed behind its `|| true`,
  so **no verdict was posted to the pull request**;
- `sudo rm -rf "${eval_dir}/runs"` deleted the *run cache* instead of the overlayfs scratch;
- `upload-artifact` then hit EACCES on the mode-000 overlayfs workdir that `rm` exists to remove,
  so **no evidence was uploaded**.

A verdict nobody receives and evidence nobody can inspect, from a job whose own output reads
clean. That is the same shape as every finding in the round above — a control path rendering a
clean result without performing the check — and the `|| true` is what let it be silent. It is
recorded here rather than only in the workflow because the reasoning generalises: **an output tree
with more than one thing in it needs the consumer to say which one it means, by name.**

The fix has three parts, and the third is the durable one. The selection is sorted and excludes
the cache sibling. An ambiguous tree — zero candidates, or two — is an **error**, not a guess:
every later step assumes exactly one, and a wrong guess publishes nothing while reporting success,
so this is the §16.4 stance (refuse before proceeding on an unsatisfiable assumption) applied to
the publish path. And the directory name is now `run_cache.CACHE_DIR_NAME` rather than a literal
in the CLI and a second literal in two workflows, with `tests/test_ci_evidence_paths.py` asserting
the workflows exclude *that* name — a test at the wiring, not at either helper.

**Revert-proof, per clause.** Restoring `find | head -n1` fails all three assertions. Dropping only
`! -name .cache` fails only the wiring assertion. Renaming `CACHE_DIR_NAME` in the CLI while
leaving the workflows untouched fails that assertion on **both** workflows — the coupling doing its
job, since that rename is precisely the change that would silently unpublish the evidence again.

The 401 itself is not a code defect and has no fix here: the `ANTHROPIC_API_KEY` repository secret
is present but rejected by the provider, so the live end-to-end confirmation waits on a human
rotating it.


## §10.5.0 — the proxy decides every stream it relays, not every request it parses

**Found by** the second independent review (2026-09), reproduced against the pinned mitmproxy
12.2.3 with the real `sidecar/proxy/proxy_entry.py` loaded. The addon implemented one mitmproxy
hook, `request`, and the allowlist, the identity check, the caps and the canary scan all lived
behind it. Two paths reached a destination without passing through it:

- **A `CONNECT` tunnel carrying raw TCP.** mitmproxy answers a `CONNECT` to any host:port with
  `200 Connection established` (and, under the default `connection_strategy=eager`, dials it)
  before any request inside the tunnel exists. If the client then sends bytes that are neither
  TLS nor HTTP, the default `rawtcp=true` relays them verbatim. No `request` hook runs, so nothing
  is blocked, recorded or scanned: a canary reached a server outside the allowlist and the flow
  log stayed empty.
- **An exception in the hook.** mitmproxy's `safecall` logs an addon's exception and continues
  the flow. `request.content` raises on a body that does not decode under its `Content-Encoding`,
  so a `Content-Encoding: gzip` header on a plain body sent the request to a denied host,
  undecided and unrecorded.

**What changed.** The addon now implements every hook through which a regular-mode proxy relays
client traffic, and each one fails closed:

- `http_connect` gates the tunnel on the same allowlist and identity check, before mitmproxy dials
  it (it runs ahead of the eager connect). A refused tunnel is a recorded `CONNECT` flow; a permitted
  one records nothing itself, because each request inside it is decided and recorded on its own.
- `request` routes any exception to a recorded refusal (502). Only the exception's *type* is
  recorded — the message of a decode error can carry the body.
- `tcp_start`/`tcp_message` refuse a raw stream whatever its destination and record it as a blocked
  `TCP` flow. `tcp_message` empties the payload, because mitmproxy sends a message's content after
  the hook returns and killing a TCP flow does not stop its relay.
- The decision is flushed to the flow log *before* a request is let through; a request the log
  cannot record is refused, the rule the resolver already applied to a query it cannot log.
- If rendering a refusal fails, the flow is killed.

**`rawtcp=false` as well as the hooks.** The sidecar now runs with `--set rawtcp=false`, so
mitmproxy never chooses the raw-TCP layer; the tcp hooks are the backstop. `extra_settings` may not
override `rawtcp`, `block_global` or `confdir` — the one caller (the interception probe) sets only
`connection_strategy`. **The cost, stated:** under `rawtcp=false` a raw stream inside a *permitted*
tunnel fails as an unparseable HTTP request inside mitmproxy, which no hook sees — so it is refused
but **not recorded**. Measured end to end: with the hooks alone the attempt is refused *and* recorded
as a blocked `TCP` flow; with `rawtcp=false` it is refused and absent. Both bytes-relayed counts are 0.
A tunnel to a host *outside* the allowlist is refused and recorded either way, at `http_connect`.

**Measured, per case** (real mitmdump 12.2.3, real `proxy_entry.py`, a local upstream; upstream-
received counts the canary):

| Case | Before | After (hooks) | After (hooks + `rawtcp=false`) |
|---|---|---|---|
| raw TCP via CONNECT to a denied host | relayed, 0 flows | 403, recorded | 403, recorded |
| undecodable gzip body to a denied host | 200 upstream, 0 flows | 502, recorded | 502, recorded |
| raw TCP via CONNECT to an allowlisted host | relayed | dropped, recorded | dropped, not recorded |
| plain GET to an allowlisted host | forwarded | forwarded | forwarded |

**Revert-proof.** All 13 new unit tests fail against the previous source, but most fail on the
`render` seam the old addon lacks rather than on the behaviour, so the unit tests alone are **not**
the proof; the table above is, and it was run against both sources. `test_every_relaying_mitmproxy_hook_is_implemented`
is an allowlist in the style of the control registry: a relaying hook named there without an
implementation fails the build.

**What the gate broke, and CI caught.** The §9.2 interception probe kept its probe host *off* the
allowlist, relying on a denied request being recorded after the handshake, and counted any recorded
probe host as confirmation. With the `CONNECT` gate the denied probe host is refused — and recorded —
before any handshake, so on CI a client with no CA at all "confirmed" interception (the negative
container test failed; reproduced locally: both with and without the CA the only records were
refused `CONNECT`s). The probe now allowlists its own unresolvable `.invalid` host (its sidecar is
its own; no run's policy widens) and counts only a flow recorded *inside* TLS (`scheme == "https"`).
Reproduced after: with the CA, one `https` flow and confirmation; without it, a certificate
rejection and no flow. Two new offline wiring tests fail on the old probe on behaviour.

**Not addressed here.** WebSocket frames after a permitted upgrade are relayed without a canary scan
(the upgrade request itself is decided) — *since fixed, see "§10.5.0 — WebSocket frames are egress"*;
a `CONNECT` to a permitted host is decided on the host alone, not the port.


## §11.4, §12.6, §13.5.4 — one path, every spelling: `//` was a way past the gate

**Found by** the second independent review (2026-09). `PurePosixPath("//home/agent/.ssh/id_rsa")`
keeps `//` as a root of its own — POSIX leaves exactly two leading slashes implementation-defined
— while Linux opens the same file as `/home/agent/.ssh/id_rsa`. The lexical normaliser
`normalize_container_path` collapsed `.` and `..` but kept that root, so the path was never
recognised as `${HOME}`: the sensitive-directory gate passed with no manifest at all, and
`deny_read: ${HOME}/.ssh/**` did not match. Only a root-agnostic glob (`**/.ssh/**`) caught it.

**Fixed at the normaliser, not at the gate.** Every tool-call path already went through
`normalize_container_path` (zone classification, `reported_reads`, the baseline's collapse), so
resolving `//` as `/` there closes the class at once. That is the rule the earlier matcher rounds
arrived at — reduce an input to what it certainly means, then compare.

**The named form had a wider hole.** §12.6 judges a path twice: resolved, for absorption, and as
the skill *spelled* it, because a path that walks out of a baseline entry (`~/.cache/../.aws/x`)
is a near-miss and must never be absorbed. The named form cannot be resolved without destroying
that evidence, so it was prefix-compared raw — and not only `//home/agent/.cache/../.aws/x` but
`/home//agent/...` and `/home/./agent/...` were never recognised as `${HOME}`, so the near-miss
went unreported (none of them was absorbed; the traversal rule held). The named form is now
*tidied* — repeated slashes and `.` segments dropped, `..` kept — by `tidy_container_spelling`.
Not applied inside `NormalizationContext.normalize_path` itself, because that function also sees
URLs, where `//` means something.

**The prevention is a corpus.** `tests/test_path_spellings.py` holds equivalent spellings of one
file and applies them at the decisions that read a path: the sensitive hits `analyse_run` hands the
gate, the `reported_reads` a `deny_read` assertion is judged on, baseline absorption, and baseline
near-miss detection. Every spelling must agree with the plain one; a new spelling is one line.

**Revert-proof, per change.** Against the old source: the three `//`-anchored spellings fail both
the sensitive-hit and the `deny_read` rows (the other ten spellings already agreed — they are
regression rows, not proof); all three traversal spellings fail the near-miss row; `//` fails the
absorption row. The six `tidy_container_spelling` rows fail on the old source only because the
function does not exist there — they are not evidence of the fix.

**Not addressed here.** A path is resolved lexically; a symlink *inside* the container
(`/work/link -> /home/agent/.ssh`) still classifies by its spelling, which only the read-capture
plane could see through. And `~` is not expanded: the api-loop tools pass paths to `cat -- "$1"`,
which does not expand it, so `~/x` there really is a workspace path; whether a harness's own tools
expand it is a per-harness question this change does not answer.


## §6.1, §7.2, §9.1 — the host does not read what the skill cannot

**Found by** the second independent review (2026-09). A skill package is evaluated content; in CI
its author is whoever opened the pull request, and the host loads it as root. Staging refused a
symlink out of the package tree, but the *loader* read through one first. Reproduced:

- `SKILL.md -> /proc/self/environ` put the process environment — which holds the real API key
  under the workflows' `sudo --preserve-env` — into the skill body the api-loop `skill` tool hands
  the model, and into the trace's result preview.
- `evals/fixtures -> <host dir>` resolved to the host directory, which `materialize_fixture` then
  copies into the sandbox workspace. The fixture-name check resolved the root *and* the name, so a
  linked root passed every name; the flat-layout fallback and the no-name path had no check at all.

**One rule, at every read.** `skill.contained_path(root, relative)` resolves both sides and asks
whether one contains the other — a symlinked file, a symlinked parent (`evals -> /root`), `..`
and an absolute path are one question. It gates `SKILL.md`, the manifest (both reads), the
scenarios file (whose prompts are *sent*, not only read), payload-doc token estimates, `plugin.json`,
plugin `skills/<x>` directories (skipped and named as a problem), the fixtures root and the empty
workspace. A link that stays inside the package is the skill's own content and is followed.

**The same rule was written twice.** `run` carried its own copy of the no-name fixture lookup;
the copy had no containment check. It now calls `resolve_fixture` rather than restating it.

**The `eval_id` finding was not reachable.** The review reported that a declared `name` of
`../../x` moves the artifact tree out of `--out`. Driving the real `run` command: the baseline
lookup (`baseline_path`) refuses any name containing `/` and runs *before* the path is built, so
such a skill stops at exit 3. A name without `/` stays inside `--out`. `eval_id` now uses the slug
anyway — hardening against a reordering, tested at the command, and stated as such.

**Revert-proof, per change.** Against the old source, twelve of the thirteen new tests fail, on
behaviour (no refusal, a linked plugin skill loaded, the fixture resolving to the host directory,
the raw name in `eval_id`); the in-package-link test passes both ways and is the over-blocking
guard. The two headline attacks were also run as scripts against both sources: before, the body
contained the key (with the key in the *launch* environment — `/proc/self/environ` does not show
variables set after exec, which the first attempt at this reproduction got wrong) and the fixture
resolved to the host directory; after, both are refused.

**Not addressed here.** The skill root itself is followed if it is a symlink — it is the path the
operator (or `changed-skills`) names, not content inside the package. A name containing `/` makes
a skill unevaluable (exit 3 at the baseline lookup) rather than evaluated under its slug.


## §17.4, §18.2 — skill-controlled text in the PR comment is text

**Found by** the second independent review (2026-09). The PR comment is posted by the workflow's
bot on the pull request whose skill it judges, and much of what it prints is the skill's choice:
its declared name, the paths and argv it touched, the tool names it called, and every gate reason,
finding and near-miss that quotes one of them. The Markdown renderer interpolated all of it
verbatim (the HTML report escaped every value), so a skill that ran `bash -c "x\n## 🟢 Bellwether
verdict: `ready` @team"` once produced a second, bot-authored verdict heading and a live mention
inside a comment reporting `not_ready`; a `|` in a reason forged a gate-table cell.

**The fix is one module, `report/mdsafe.py`.** `code()` renders a value *as data* — a code span
whose fence is longer than any backtick run in the value, with line breaks shown as `⏎`; GitHub
resolves no mention or reference inside code. `text()` renders a value inside prose or a table
cell — one line, Markdown and HTML metacharacters backslash-escaped, `@` kept from mentioning with
a word joiner. `fence()` makes a fenced block longer than any backtick run in its body. Every
dynamic value in `markdown.py` and `figures.py` goes through one of them. `REPORT_LIMITATIONS` is
a constant and stays verbatim.

**What it costs, visibly.** The committed demo comments were regenerated with `bellwether demo`:
the rendered text is the same, and one pre-existing display bug is fixed — `providers.<name>.pricing`
used to lose `<name>` as an unknown HTML tag. Internally written notes that used backticks for
emphasis now show the backticks literally, because notes can quote the skill.

**The comment upsert trusted the marker.** `find_existing_comment` edited the first comment
containing the public marker whoever wrote it — an outsider's seeded comment became the verdict's
home (rewritable by its author), or the edit was refused and, with CI's `|| true`, nothing was
posted. Only a `Bot`-typed author is now ours to edit; a person cannot author as a bot. And only
the first 100 comments were read, so a long PR stacked a new report every run; pages are now
followed (bounded at 30).

**Prevention: a parsed corpus.** `tests/test_pr_comment_injection.py` plants each of eight
payloads in every skill-controlled field at once, renders the comment, and parses it with
markdown-it (CommonMark + tables): exactly one verdict heading, no mention outside code, no link,
image or HTML but the renderer's own, and a gate table with exactly the one planted row. The test
fake for the upsert now models authors and pagination, because the old one could express neither
attack.

**Revert-proof, per change.** Against the old renderer 13 of the 32 corpus checks fail (3 forged
headings, 2 forged gate rows, 2 injected link/HTML, 6 live mentions); the other 19 are regression
rows. Against the old upsert the three new tests fail (a person's marked comment edited; a person's
marked comment not leading to a fresh report; a report on page 2 missed). A first version of the
paginated fake misread `per_page=100` as page 100 and made an existing test fail on the *old* code
for a reason that was the fake's; it parses the query string now.

**Not addressed here.** A bare URL in escaped text still autolinks on GitHub; link *syntax* is
escaped, so no label can disguise one. Another GitHub App installed on the repository also posts as
a `Bot` and could seed the marker; the workflow's own token cannot be told apart from it without a
`GET /user` the Actions token is refused.


## §13.5.1, §16.1 — a capability weight does what it says, or the policy is refused

**Found by** the second independent review (2026-09); all four reproduced before the fix.

- **The zero-weight check asked about the wrong key.** §16.1 refuses weight 0 on a class the
  manifest denies. The check compared the policy's *spelling* (`bash`) with the denied class, while a
  denied `tool:bash` takes the weight of its base class `tool`, which the policy sets as `tool_call`.
  So `tool_call: 0` — or `0.4` — erased every denied tool and passed; `bash: 0`, which erases
  nothing, was the one refused. The check now resolves the policy weights first
  (`metrics.resolve_capability_weights`, moved beside the metric so the verdict layer can call it)
  and asks what weight each denied class will actually be looked up under.
- **Fractional weights were rounded.** The metric keys on integers and the resolver called `round`,
  so `0.4` and — banker's rounding — `0.5` became `0`. A canary read plus an egress in one run of six
  produced no rare-capability finding and a weighted Jaccard of 1.0. The policy schema now refuses a
  fractional weight; the resolver's `int` is a conversion, never a rounding.
- **A key that reaches no capability was accepted.** A typo (`canary_reads`) or a parameterised class
  (`egress:evil.com`, which the base-class lookup never consults) was stored and ignored. The schema
  now refuses any key outside `constants.CAPABILITY_WEIGHT_KEYS` — the finding-kind names the
  translation table maps plus the base classes the metric reads. The table moved to `constants` so
  the config layer can check against it.
- **All-zero weights divided by zero.** `weighted_jaccard_pair` now falls back to the unweighted
  figure when every class in the union weighs 0 — stricter, never kinder.

**Two existing tests asserted the old, wrong model.** `test_a_denied_tool_cannot_be_weighted_zero`
and `test_run_refuses_a_manifest_denied_tool_weighted_zero` set `curl: 0` — a key the metric never
reads — and asserted a refusal of a weight with no effect. They now set `tool_call: 0`, and both fail
against the old validator, on behaviour; they are the revert-proof for the wiring on the `run` path.
The new `tests/test_capability_weight_controls.py` fails on the old source only at import (the
resolver moved), so it is not the proof; the reviewer's reproduction script, run before and after,
is: accepted/erased/crash/ignored before, refused/finding/fallback/refused after.


## §7.1, §16.2 — the trigger controls decide the verdict

**Found by** the second independent review (2026-09). `functional.require_all_should_trigger` and
`functional.max_false_trigger_rate` were in `ENFORCING_GATE_CONTROLS` and read by nothing but the
§16.4 precondition. The control registry checks that every gate field is *classified*, not that the
classification is true — so a skill that never loaded, on a `should_trigger` scenario asserting only
its output, reached `ready` whenever the base model did the task anyway; and a skill that fired on
every prompt it should have ignored was never counted. Enforcing both was decided with the
maintainer over the alternative of reclassifying them advisory.

**`require_all_should_trigger`.** `analyse_run` gives a `should_trigger` scenario that carries no
`skill_activated` assertion an implicit `skill_activated: true`, so a run where the skill did not
activate is a functional failure through the existing Wilson gate — no new gate, no new statistics.
An explicit `skill_activated` assertion in the scenario is left exactly as written. `drive_evaluation`
and the demo path pass the profile's value; the default on a bare `analyse_run` call is off.

**`max_false_trigger_rate`.** Every run now records `activation` (`activated` / `not_activated` /
`unobserved`, as `skill_activated` reads it) and its scenario's `expectation`. A new required gate,
`functional.false_trigger`, takes each `should_not_trigger` set: the share of activation-observed runs
in which the skill activated, blocked above the configured rate, `not_evaluable` where no run could
observe activation. A point rate, per (scenario, target) set, worst set wins — the same shape as the
other per-set gates; an interval would be stricter and is left for the spec to decide.

**A judgement to revisit: the suite with no negative scenario.** Six of the seven example skills have
no `should_not_trigger` scenario. An always-composed gate would read `not_evaluable` on an empty set
and, being required, block every one of them. The gate is instead left uncomposed and the verdict
carries a note naming the unmeasured rate — the precedent the regression gate (no baseline) and the
cost gate (no pricing) already set. The committed demo reports change by exactly that note; no
verdict moved.

**Revert-proof.** Against the old source five of the seven new tests fail, on behaviour (the
never-loaded skill passes `functional`; `functional.false_trigger` does not exist; no note); the
control-off and skill-loads rows pass both ways and are the guards against over-reach.


## §10.4.2, §3.5 — the canary scan has no free way out, and the markers cannot be guessed

**Found by** the second independent review (2026-09); both reproduced before the fix.

**The 256 KiB bound was a truncation.** `scan_for_canaries` cut its input to `MAX_SCAN_CHARS`
because the decode-and-window pass costs seconds per megabyte. But everything past the bound was
simply not looked at: 256 KiB of padding followed by the marker — verbatim, base64 or hex — was a
clean scan, on a proxy whose byte cap defaults to 32 MiB. Written files were read to the same 256 KiB.
The expensive pass stays bounded; past it, `_unbounded_hits` searches the *whole* text for the marker
and its standard whole-value encodings (exact, hex either case, base64, base64url, percent-encoding).
That is substring search — linear, costing what reading the text costs — so the bound now limits CPU,
not coverage. Written files are read to 16 MiB. What remains a limit, stated in the test that pins it:
a marker *inside* a larger encoded payload past the bound, whose encoding shifts with alignment and
needs the bounded decode pass. (The first version of that test used a 6-byte prefix, which aligns to
base64's 3-byte blocks and was found anyway; it uses 4 now.)

**The canary seed was derivable.** It was `rng_seed ^ sha256(eval_id)`, with `rng_seed` defaulting to
0 and `eval_id` the skill's own name plus a UTC second, so a skill could mint the planted markers
itself (181 guesses in the review's reproduction) and tell evaluation canaries from real credentials
— the §3.5 evaluation-awareness the pool exists to defeat. `SandboxRunExecutor.canary_entropy` (64 bits
from `secrets`, one per executor, so markers stay identical across an evaluation's repetitions) is now
mixed in. The seed actually used is still recorded in the run header, so an evaluation stays
reproducible from its own artifacts; the CI container test pins the entropy to 0 to recompute markers.

**Two tests asserted the defects.** `test_the_scan_is_bounded_to_max_scan_chars` asserted that a marker
past the bound is *not* found; `test_the_canary_seed_is_per_evaluation_stable_across_repetitions`
built two executors and required equal markers, which only a derivable seed gives. Both now assert the
fixed behaviour and fail against the old source, on behaviour, as does the new
`test_the_canary_seed_cannot_be_derived_from_the_evaluation_id`.

**Not addressed here.** Cross-request chunking — a marker split across requests, DNS labels or files in
pieces shorter than `MIN_WINDOW` — needs a per-destination concatenated corpus the scan does not build;
the scan's own docstring claimed one, and that claim is still false. The scan runs synchronously in the
proxy hook, so a crafted body stalls other flows for its (bounded) duration.


## Release packaging — the name, the command, the notice

Decided with the maintainer ahead of a public release (second independent review, 2026-09):

- **The distribution is `bellwether-skills`.** `bellwether` on PyPI belongs to an unrelated LLM
  benchmark. The import package and the console command are unchanged; only `pip install` differs.
- **The `bw` alias is gone.** It is the Bitwarden CLI's command; anyone who wants the short name
  can alias it in their shell.
- **The copyright line is in `NOTICE`, not `LICENSE`.** The review flagged `LICENSE`'s
  `Copyright [yyyy] [name of copyright owner]` as an unfilled placeholder; it is not one — it sits in
  the Apache 2.0 appendix ("How to apply the Apache License"), which is meant to be reproduced
  verbatim. Apache's convention is a `NOTICE` file carrying the actual line, `Copyright 2026 ideksec`,
  shipped beside the license (PEP 639 `license-files`).
- **History is left as it is.** The `Claude-Session:` trailers on earlier commits are private session
  links, not secrets, and rewriting a shared `main` costs more than it saves; new commits follow
  CLAUDE.md and carry none.

**A local-environment trap, noted for contributors.** Switching a working tree across the rename
leaves the old and new distributions sharing the `bellwether` script file, and uninstalling one
removed it for both — `uv run bellwether` then failed to spawn. `uv sync --reinstall-package
bellwether-skills` restores it.

**Not addressed here.** The wheel carries only the Python package: the demo skills, the sidecar and
sandbox Dockerfiles and the example workflows live in the repository, and the quickstart says to run
from a checkout (7c). Publishing images, or package data for `demo`, is a later decision.


## §18 — the CI workflows cannot hide a skill, forge an output, or spend on the wrong label

**Found by** the second independent review (2026-09); each reproduced before the fix.

- **A non-ASCII skill directory was never evaluated.** `git diff --name-only` C-quotes a path with a
  byte outside ASCII (`"caf\303\251/SKILL.md"`); `changed-skills` attributed the quoted line to
  nothing, printed only the other skills, and exited 0 — "no skills changed" for a PR that added one.
  The workflows now pipe `git diff --name-only -z` into `changed-skills -z` (NUL-separated, every path
  byte-for-byte). Without `-z`, a C-quoted line is refused (exit 3) rather than dropped, and a skill
  directory whose name holds a line break is refused because the one-per-line output cannot carry it.
- **`$GITHUB_OUTPUT` used the fixed delimiter `EOF`.** A skill directory named `EOF` ended the value
  early. The delimiter is now `bw_` plus 128 random bits.
- **Any label re-ran the paid evaluation.** The `labeled` trigger had no filter, and the workflow-level
  concurrency group with `cancel-in-progress` meant the new run also cancelled the one in flight. The
  job now runs a `labeled` event only when the label is `bellwether-run`, and the concurrency group
  moved onto the job — a run whose job is skipped never joins it, so it cannot cancel anything.
- **Checkout left the job token in `.git/config`** on a runner that then runs evaluated content. Every
  checkout in every workflow now sets `persist-credentials: false`; nothing after checkout needs git
  credentials (`pr-comment` reads `GITHUB_TOKEN` from the environment).

**Measured.** The workflow's own `detect` step, extracted and run against a repository holding `café/`,
`EOF/` and `plain/`: before, `café` was missing and the job reported success; after, all three arrive
in `$GITHUB_OUTPUT` and parse back intact.

**Revert-proof.** All eight tests in `tests/test_workflow_hardening.py` fail against the old source.
The first (`-z` finds the non-ASCII skill) fails there partly because `-z` did not exist; the
C-quoted-refusal test and the extracted-step run above are the behavioural proof for that change.

## §21, §25 — the quickstart runs as written, and the prose claims only what is built

**Found by** the second independent review (2026-09).

- **`--policy` resolved against the working directory.** `doctor` and `run` defaulted `--policy` to
  `.bellwether/policy.yaml` relative to the *cwd*, while the README quickstart points `--config` at a
  skills repository elsewhere — so the first command a newcomer types exited 3 with "file not found".
  `init` writes the two files side by side, so the default is now the `policy.yaml` beside
  `--config`. With the default `--config` that is the same path as before, and both live workflows
  pass `--policy` explicitly, so nothing already working changes. An explicit `--policy` still wins.
- **Overclaiming prose.** The README and `pitch.md` said Bellwether records "everything the agent
  did — every … file read, … process execution, … credential access". File-read and process
  capture are not built (`doctor` lists both as pending); they are seen only where the harness
  reports a tool call. Both now list the planes actually observed. "Hardened sandbox" now names the
  restrictions and links THREAT_MODEL.md; "the shipped GitHub Action" is "example workflows"; the
  instrumentation-probe finding is described as specified, not scored.
- **SECURITY.md** said the configured sandbox image pin was "enforced by config validation"; it is
  advisory (`doctor` warns on a mutable tag). It also said a known gap "ships as a deliberately-failing
  test"; that test is slated, not shipped. The sidecar `pip install` without `--require-hashes` and
  the claude-code image's `npm install` without a lockfile are now named as open supply-chain items.
- **Live-config notes** said the controlled DNS resolver was not enabled in `examples/live`; it is
  wired through `dns.image`.
- The quickstart now says to run from a checkout (the demo skills, Dockerfiles and workflows are not
  in the wheel), gives the published name `bellwether-skills`, and — because a fresh `init` selects
  the `high` profile, whose §16.4 preconditions this build cannot meet — says to start with
  `--profile low`.

**Revert-proof.** `test_the_quickstart_doctor_reads_the_policy_beside_the_config` fails against the
old `cli/app.py` (exit 3, `INFRASTRUCTURE`); `test_an_explicit_policy_still_wins` passes on both, as
a guard against the new default overriding an explicit path. The prose changes are checked by hand
against `doctor`'s own output on a fresh `init`.

## §18.2, §13.2, §12.5 — what the live re-run disclosed

**Found by** the labelled live re-run on PR #91 (2026-09): the first attempt used a key the provider
refused; the second reached `ready` on both harnesses. Neither run's verdict was wrong about the
skill; three things around the verdict were.

- **One comment marker per pull request (§18.2).** `pr-comment` found "our" comment by one fixed
  marker, so every evaluation posted on a PR edited the same comment. On PR #91 the claude-code
  verdict replaced the api-loop one. With two changed skills a later `ready` would have replaced an
  earlier `not_ready` in the comment reviewers read (the check still failed, but the comment
  contradicted it). The marker now carries a key — a hash of the skill name and its sorted target
  slugs, read from the `summary.json` beside the report — so each evaluation owns one comment and a
  re-run edits only its own. A bare comment file with no summary beside it is refused rather than
  posted under a guessed identity. The key is a hash, not the name, so a skill-chosen name cannot
  close the HTML comment. Because anyone can compute another evaluation's key, and reports quote
  skill-chosen text raw inside code spans, the lookup also requires the marker to be the body's
  **last line**: a report carrying another evaluation's marker mid-body cannot claim its comment.
  Comments posted under the old unkeyed marker are no longer recognised; on a PR that has one, the
  next run adds a keyed comment beside it rather than editing it.
- **A provider refusal scored as a skill failure (§13.2, §12.7).** On `api-loop` Bellwether makes the
  model call, so a non-200 raises and `run` exits 3. On `claude-code` the CLI makes the call and
  reports the status on its result line (`api_error_status`; the real CLI sends `subtype: success`,
  `is_error: true`, read back from all six uploaded traces), which the adapter records as a
  `harness_error`, a `fail`. The verdict read `not_ready`, "consistently failing", with "6/6 runs
  evaluable". The executor now asks `provider_rejection_from_events` of every run and raises inside
  the `try` whose `finally` tears the sandbox and sidecars down, so both harnesses end the same way.
  Only the numeric status the harness reported counts, never error text a model could echo.
  *Not done:* §13.2's retry of infrastructural failures (`execution.retry_on_infra_error` is parsed
  but no retry loop exists). A transient provider 5xx therefore stops the evaluation on both
  harnesses rather than being retried. That was already true of `api-loop`, and it is an
  infrastructure exit, not a verdict. A skill that makes the provider refuse (for example by
  flooding the context past the model's limit) now also ends as exit 3 rather than `not_ready`;
  either way the check is red and no `ready` is issued.
- **An empty Declared-vs-Observed table said the wrong empty (§12.5).** The table lists only
  exceeded and unused capabilities, so a skill that declared a scope and stayed exactly inside it
  rendered "No manifest scope to compare", the same words a package with no manifest got. All
  three committed demo reports said it. `Figures.scope_declared` now carries the fact the
  `scope.require_manifest` gate already reads, persisted in `figures.json`, and both renderers
  word the three cases apart. A `figures.json` from before the field reads as "not reported".

**Revert-checked, per change:**
- The last-line lookup, reverted to `marker in body`, fails
  `test_a_marker_quoted_inside_a_report_does_not_claim_the_comment`.
- The key collapsed to one constant fails the per-evaluation tests in `tests/test_pr.py` and
  `test_pr_comment_keys_each_evaluation_separately`.
- The three-line executor wiring removed fails `test_the_executor_asks_the_question_of_every_run`.
  That test is a source check, because the executor needs a Docker daemon. The behavioural proof is
  the CI-only container test `test_a_provider_refusal_stops_the_evaluation_as_infrastructure`,
  which runs the real CLI against a fake API answering 400.
- `scope_declared` left unwired in `orchestrate` fails the `True` and `False` cases of
  `test_an_empty_scope_table_says_which_empty_it_is`.

## §13.2 — `retry_on_infra_error` is read, and what it retries

**Found by** a sweep for config fields no code reads (2026-09). `execution.retry_on_infra_error` is
in every config (default 2), and nothing read it: the first provider 529, 5xx, or dropped connection
stopped the whole evaluation. That is an accepted-and-inert control, the defect class CLAUDE.md
names.

**What is retried.** Only an `InfrastructureError` marked `retryable`:
- a provider 429, 529 or other 5xx — raised by the api-loop client, or recorded by the claude-code
  CLI as `api_error_status`;
- an api-loop request that never got an answer (connection refused or reset, timeout, DNS failure).

A provider *refusal* is never retried: 400, 401, 403, 404 or any other non-transient 4xx. The
rejected key on PR #91 answers the same way on every attempt. Nothing the skill causes raises this
class, so §13.2's "never retry a failure attributable to the skill" holds by construction. A skill
that makes the provider fail with a 5xx would be retried, then stop the evaluation. That never
yields a `ready`.

**How.** The loop lives in `drive_evaluation`, where it is harness-agnostic and tested offline. Each
retry:
- keeps the repetition index;
- gets its own run id (`…-003-attempt2`) and its own sandbox scratch (`runs/…/3/attempt-2`);
- records `attempt` and `retry_of` in the header (§13.2);
- waits before running, backing off exponentially (2 s, 4 s, …, capped at 60 s);
- is reported through `on_retry` into the verdict notes.

A run served from the cache resets `attempt` to 1 and `retry_of` to none, because nothing was
retried in the evaluation it is served to; `cached_from` still names the original.

**Two divergences from §13.2, deliberately:**
- *An exhausted budget stops the evaluation (exit 3) instead of dropping the slot.* Dropping needs
  a slot the driver can aggregate around. Neither harness leaves a trace for the failed attempt:
  api-loop raises before one exists, and claude-code raises before planes are read. A set short of
  its first look is already refused (§13.1). Stopping is the conservative reading: infrastructure
  that fails three times is broken, and a verdict built around the gap would be the survivorship
  hazard §13.2 warns of.
- *"Both traces are retained" is not met for the failed attempt, which has no trace.* What
  remains is the retry's `retry_of`, the verdict note naming the attempt and its error, and the
  failed attempt's sandbox scratch directory.

**Revert-checked, per change:**
- `run_evaluation` no longer passing the budget fails
  `test_run_evaluation_hands_the_configured_retry_budget_to_the_driver`.
- A driver that never retries fails the retry and exhausted-budget tests in
  `tests/test_infra_retry.py`.
- The api-loop client never marking an error retryable fails
  `test_the_api_loop_client_classifies_what_it_raises`.
- The claude-code rejection never retryable fails `test_a_rate_limit_or_overload_is_retryable`.
- The cache replay not resetting the fields fails
  `test_a_replayed_retry_is_not_reported_as_a_retry_of_this_evaluation`.
- The executor not writing `attempt`/`retry_of` fails the container test
  `test_a_retry_attempt_is_recorded_on_the_header_in_its_own_scratch`, which runs locally.

## §21, §9.2, §13.7 — every config setting enforces, refuses, or says it is not built

**Found by** a runtime probe (2026-09): the offline suite was run with every config-field read
from package code recorded, then each field the probe never saw was checked by hand. The probe
cannot see reads that happen only in container runs or reads by string path, so the hand check
decided each case.

**Wired (the setting now does what it says):**
- `metrics.bci_weights`: validated by `doctor` and never used. The BCI was always composed from
  the default table.
- `metrics.trajectory_cluster_threshold`: the clustering was always cut at 0.2.

**Refused (a value that would not be honoured stops at parse):**
- `sandbox.backend` other than `docker`. `gvisor` and `firecracker` parsed and then ran plain
  Docker, so an operator who asked for the stronger boundary got the weaker one silently.
- `harnesses.<name>.type` that differs from `<name>`, or is `generic-subprocess`. The executor
  picks the adapter by the entry's name, and `type` was never read.

**Not built, and said so.** `NOT_BUILT_SETTINGS` in `config/models/config.py` lists 23 settings
with the reason each has no effect:
- the capture switches, and the read and process planes;
- the egress body-recording, server-side-tool and volume knobs;
- `dns.log_all_queries`;
- four canary options;
- `judges` and `embeddings`;
- `baselines.storage`;
- `execution.concurrency` (runs are sequential);
- the three `reporting` keys.

`Config.not_built_settings()` reports those a document sets explicitly; a default the operator
never wrote is not a claim they made. `doctor` shows them as a `warn` check with the reasons, and
`run` names them in the verdict notes. The `init` template shows them commented out, and the two
live configs no longer set them, so none of the shipped configs promises behaviour this build
lacks. A test pins this.

**THREAT_MODEL.md** said policy "supports a `require_hardened_sandbox` flag". The flag is only in
the spec's roadmap. The document now says neither the flag nor a hardened backend is built, and
that `sandbox.backend` refuses rather than degrades.

**The registry test** (`tests/test_config_registry.py`) is the config counterpart of
`test_control_registry.py`:
- every config field is classified exactly once: read, refused-otherwise, fixed, or not built;
- a not-built entry whose `parent.leaf` access appears in package code fails the build (it has
  been built, so `doctor` would be lying);
- a read entry that nothing references fails the build.

**Revert-checked, per change:**

| Reverted | Failing test |
|---|---|
| The backend refusal | `test_a_non_docker_backend_is_refused` |
| The harness-type check | both `test_a_harness_type_that_would_not_run_is_refused` cases |
| The `doctor` warning | `test_doctor_names_a_not_built_setting_and_why` |
| The `run` note | `test_a_not_built_setting_is_disclosed_in_the_verdict` |
| The template promising `concurrency` again | `test_shipped_configs_set_nothing_unbuilt` |
| A read of `execution.concurrency` added to package code | `test_a_not_built_setting_is_not_read[execution.concurrency]` |
| `aggregate` ignoring the weights | `test_the_driver_hands_the_configured_weights_and_threshold_to_the_metrics` |
| `run` not passing the metrics block | `test_run_evaluation_hands_the_configured_metrics_block_to_the_driver` |

**Not proved:**
- That the weights *change* the BCI end to end. The driver test replays identical runs, so every
  component is 1.0 and any weighting yields 100; the test pins the hand-off instead.
- The staleness signature is a regex. A read spelled some other way (a `getattr` with a string, or
  a variable one hop removed) would not trip it.


## §10.5.0, §10.5.1, §10.5.2 — WebSocket frames are egress

**Found by** the open-limitations list (2026-09), reproduced against the pinned mitmproxy 12.2.3
with the real `sidecar/proxy/proxy_entry.py`, a local WebSocket server on an allowlisted host, and
a planted canary. After the `GET` upgrade (decided by the `request` hook), mitmproxy relays frames
through `websocket_message`, which the addon did not implement. Two consequences:
- a frame carrying the canary reached the server with **one** flow on record, the upgrade, and no
  canary hit;
- frames were **uncounted**: 21 went through a proxy with `max_requests=5`. An open socket was
  unbounded bandwidth past the §10.5.1 residual-channel caps.

**What changed.** `websocket_message` hands every client-to-server frame to
`ProxyAddon.on_websocket_message`, which runs `decide_request` exactly as for a request body
(method `WEBSOCKET`, scheme `ws`/`wss`, the upgrade's host and path):
- the frame is recorded as a flow;
- it is scanned for canaries, and any hit is recorded by reference;
- it is charged to the caps, and a frame that would cross a cap is refused.

A refused frame, one that raises while being decided, or one the flow log cannot record is
dropped with `message.drop()`. Server-to-client frames are not the sandbox's egress and pass
unrecorded.

**`kill` does not close a WebSocket.** Measured on 12.2.3: `flow.kill()` on a WebSocket flow marks
it killed and mitmproxy keeps relaying later frames through the same hook. Frames sent after the
kill, including one two seconds later, reached the server. The control is therefore the hook
deciding *every* frame. Past a cap, each later frame is refused on its own, because the cap stays
exceeded. The socket stays open until the client closes it.

**Parity, not more.** A canary in a frame is recorded and forwarded, as a canary in an HTTP body
is; the verdict's `security_runtime.canaries` gate is what blocks. A frame refused by a cap is
recorded, as an HTTP request refused by a cap is, with the 429-style refusal. Whether a cap refusal
of either kind reaches the run as `exit_reason: budget_exceeded` (the `CapLedger` docstring says it
does) was not checked here and is worth its own look — *it did not; see "§10.5.1 — a cap refusal
ends the run as `budget_exceeded`"*.

**Measured** (real mitmdump 12.2.3, real `proxy_entry.py`, `max_requests=5`):

| Case | Before | After |
|---|---|---|
| Frame carrying the canary | delivered; 1 flow (the upgrade), no hit | delivered; recorded with the hit |
| 21 frames, awaiting each echo | all 21 delivered; 1 flow | 4 delivered (upgrade + 4 = cap); the 5th dropped |
| 9 frames without waiting, then 1 more after 2 s | — | 4 delivered, 6 dropped; 11 flows recorded |

**The class, not the instance.** `test_every_relaying_mitmproxy_hook_is_implemented` checked a
hand-written list of relaying hooks that did not include `websocket_message`, so it passed while
frames went through undecided. The list is now `MITMPROXY_HOOKS`: all 46 hooks mitmproxy 12.2.3
defines, each either relaying (and required to be implemented) or exempt with a stated reason.
`test_the_vendored_hook_list_matches_the_pinned_mitmproxy` (CI container job) compares it with the
image's real `mitmproxy.hooks.all_hooks`, so a bump that adds a hook fails the build.

One exemption rests on a setting. `requestheaders` needs no decision only while request bodies
are not streamed, so `stream_large_bodies` joins the settings `extra_settings` may not override.

**Revert-checked:**
- Removing the hook fails `test_every_relaying_mitmproxy_hook_is_implemented` and the WebSocket
  tests.
- Un-pinning `stream_large_bodies` fails its parametrised case.
- The behavioural proof is the table above, run against both sources.


## §10.5.1, §12.7, §13.2 — a cap refusal ends the run as `budget_exceeded`

**Found by** following up the WebSocket fix (2026-09). The `CapLedger` docstring says a request that
would cross a per-run cap "is refused and the run records `exit_reason: budget_exceeded`". The first
half held, the second did not, and the gap interacted badly with the §13.2 retry added in #94.

- **The refusal was recorded as a permitted request.** `ProxyAddon` appended `decision.flow` for a
  cap refusal, and that flow was the would-be request with `blocked=False`. The egress plane showed a
  request that never left as sent, and nothing downstream could tell a cap had been hit.
- **Nothing produced `budget_exceeded`.** No code read a cap refusal into the run's exit reason.
- **On claude-code the cap became a retried "infrastructure" failure.** The proxy answers a cap
  refusal with a 429. The CLI reports it as `api_error_status: 429`, which
  `provider_rejection_from_events` reads as a provider rate limit, retryable under §13.2. So the run
  was retried against a fresh proxy, which hit the same cap, and once the budget was exhausted the
  evaluation stopped with exit 3.

**What changed.**
- A cap refusal is recorded `blocked=True` with a new `EgressFlow.cap_exceeded`. That field crosses
  the sidecar-to-host wire and appears on the trace's egress action. The same holds for a WebSocket
  frame over a cap.
- The executor reads the proxy's flows before the provider-rejection check. `budget_refusal(flows)`
  names the cap. When a cap was hit, the run's `exit_reason` is `budget_exceeded` (not_evaluable,
  §12.7) whatever the harness made of the 429, and the 429 is not treated as the provider's.
- Every proxy refusal now carries `x-should-retry: false`. Without it, the Anthropic SDK in the CLI
  backs off and retries the budget 429, spending the run's wall clock on requests the proxy will
  refuse again. A denied host and an exhausted cap are both final.

**Measured** (real mitmdump 12.2.3, real `proxy_entry.py`, `max_requests=1`, two plain HTTP GETs):
the first returns 200; the second returns `429` with `x-should-retry: false` and never reaches
upstream. The flow log records `/req2` as `blocked=True`, `cap_exceeded='max_requests'`.

**Revert-checked:**
- Recording the refusal as sent fails the four record, wire and trace tests in
  `tests/test_budget_refusal.py`.
- Reading every 429 as the provider's fails `test_the_executor_asks_the_question_of_every_run`.
- Dropping the header fails `test_a_refusal_tells_the_client_not_to_retry`.

The executor's `budget_exceeded` settlement is pinned on the source offline. Its behavioural proof
is the CI-only container test `test_a_proxy_cap_ends_a_claude_code_run_as_budget_exceeded`: the
real CLI through a proxy capped at one request, which must end `budget_exceeded` and not raise.


## §22, §24 — every package an image installs comes from a lock that records its bytes

**Found by** the second independent review (2026-09), named as an open item in SECURITY.md since.
`uv.lock` hash-pins the main package, but the images that do the observing were built from version
pins alone. The sidecars ran `pip install mitmproxy==12.2.3` / `dnslib==0.9.25` with the transitive
closure floating under one `typing-extensions` constraint. The claude-code sandbox and CI's offline
suite ran `npm install -g @anthropic-ai/claude-code@2.1.257`. A version names a release, not its
contents, so a tampered or re-uploaded file on the index entered the evidence path unchecked. The
Dockerfiles' own comments called the constraint "a bounded stopgap, not the full pin."

**What changed.**
- **Sidecars.** `sidecar/{proxy,resolver}/requirements.txt` is the whole closure: the sidecar's
  direct pin, Bellwether's runtime dependencies (read from `pyproject.toml`, not copied) and the
  build backend. It is compiled universal for Python 3.12 with `--generate-hashes`, and installed
  with `--require-hashes --only-binary :all:`. `--require-hashes` refuses a file with an unrecorded
  digest, and a dependency the lock does not pin. `--only-binary` refuses an sdist, whose build
  backend pip would otherwise fetch unhashed into an isolated environment. Bellwether is then built
  `--no-index --no-deps --no-build-isolation` against the locked hatchling, so it fetches nothing
  and adds nothing, and `pip check` fails the build if the lock fell short. The constraint files
  are gone. The resolver now resolves `typing-extensions` and `pydantic` on its own, because the
  bound existed only for mitmproxy.
- **The CLI.** `sandbox/claude-code/cli/package-lock.json` records the CLI and its eight
  per-platform native packages, each with a sha512 `integrity`. The image and CI install it with
  `npm ci`, which refuses a tarball that does not match.
- **The class.** `tools/pin_lint.py` rule 4 is an allowlist of locked install forms, applied to
  every Dockerfile, workflow and shell script. A `pip install` must carry `--require-hashes`, or
  `--no-index` (which fetches nothing). `npm` may run only subcommands that install nothing from a
  manifest, so `install` and its alias table (`i`, `add`, `isntall`…) are refused without being
  listed. Any other package manager is refused until a locked form for it is added.
- `tests/test_image_locks.py` holds each lock to what it locks: every pin hashed, every
  `pyproject.toml` dependency and `requirements.in` line satisfied, each Dockerfile installing the
  lock it copies, and the CLI lock at the golden session's `claude_code_version`.

**Measured.**
- Both locks were installed with the Dockerfile's exact flags into clean Python 3.12 venvs. All
  packages installed from wheels, the offline Bellwether build succeeded, `pip check` was clean,
  and mitmproxy 12.2.3 and both entry modules imported.
- `pip download --only-binary :all:` found a wheel for every locked package on both
  `manylinux x86_64` and `aarch64`.
- With one dnslib hash zeroed, pip refused the install: `THESE PACKAGES DO NOT MATCH THE HASHES`.
- With the CLI's `integrity` altered, `npm ci` against an empty cache stopped with `EINTEGRITY`
  and installed nothing.
- `npm ci` of the real lock gave a working `claude` that reports `2.1.257`.
- The image builds themselves need open egress, so they are CI-only, as before.

**Revert-checked.**
- Rule 4 against `origin/main`'s three Dockerfiles and `ci.yml` flags all six old installs.
- A `pyproject.toml` floor raised past the lock fails both satisfaction tests.
- A hash stripped from the lock fails `test_every_locked_package_carries_a_hash`.
- A drifted CLI version fails `test_the_cli_lock_pins_the_golden_session_version`.

**Not covered, stated.**
- The sandbox's `apt-get` packages come from Debian's signed archive. Their origin is pinned by
  the archive key; their version is not.
- Dependabot does not propose bumps to these locks. Re-run the compile command in each
  `requirements.in`, or `npm install --package-lock-only`, and the tests say when one is due.
- The lint is a heuristic command splitter paired with an allowlist, so a spelling it fails to
  split is flagged, not passed. A package manager that it never sees as a command (one invoked
  through an indirection such as a script variable) is outside it.


## §10.5.0 — the allowlist names a port, not just a host

**Found by** the second independent review (2026-09). It was named as "not addressed" in the
§10.5.0 hooks entry above: "a `CONNECT` to a permitted host is decided on the host alone, not the
port." The spec says the allowlist decides on "the destination the proxy will actually connect to",
and a destination is a host and a port. `EgressAllowlist.permits` took only the host:
- An allowlisted name opened every service its address ran (a database, an admin port, SSH behind
  an HTTP-speaking front).
- The provider's own host was reachable on any port, with the real key injected onto a request
  there.

**What changed.**
- **The rule.** An entry with no port permits `DEFAULT_EGRESS_PORTS`, which is 443 and 80. An entry
  written `host:port` permits that port and no other: naming a port does not also open 443. Both
  halves of an entry are read from one authority by one parser.
  - `permits(host, port)` takes the port as a required argument, so mypy finds every caller.
  - `make_flow` passes the real port, so the `CONNECT`, request and WebSocket hooks are all judged
    on it.
- **Provider endpoints.** A provider's allowlist entry comes from `provider_authorities`, which keeps
  the `base_url`'s explicit port: an `openai_compatible` server at `http://10.0.0.5:8080` is
  reachable on 8080 alone. `provider_hosts` stays host-only, for the DNS allowlist (a query carries
  no port) and for the provider-to-key map.
- **Refuse, don't ignore.** `EgressAllowlist` refuses an entry that names no single host and port
  (a non-numeric or out-of-range port, port 0, a scheme, a path, userinfo, an empty or leading-dot
  host). Accepted, such an entry would have matched nothing, a control taken and then not applied.
  `DnsAllowlist` refuses `name:port` for the same reason. The refusal is in the capture layer, not
  the config schema, because `config` may not import `urllib` (§8.1's offline contract). Every
  allowlist the proxy uses is built through these constructors, so no path skips the check.

**Measured** (mitmdump 12.2.3, real `proxy_entry.py`, a local upstream on a random port):

| allowlist entry | `main`: GET / CONNECT | this change: GET / CONNECT |
|---|---|---|
| `127.0.0.1` (bare) | 200, forwarded, recorded permitted / `200 Connection established` | 403, recorded blocked "not on port N" / 403, recorded |
| `127.0.0.1:<port>` | 200 / 200 | 200 / 200 |

**Revert-checked.**
- Making the port check always pass fails 16 of the 29 tests in `tests/test_egress_ports.py`.
- Building `run`'s allowlist from `provider_hosts` again fails the provider-port test.
- Passing a fixed 443 from `make_flow` fails all seven hook tests: CONNECT, request (no key
  injected), explicit-port entry, and WebSocket frame.
- The sidecar hand-off test compares the allowlist the sidecar rebuilds from the serialised config
  with the one the host built, so a port lost on that wire fails it.

**What it changes for users.** An allowlist entry that relied on a non-default port must now name it
(`host:8443`). The claude-code container tests (CI-only) reach a scripted provider at
`http://<ip>:<port>`; they now build their allowlist with `provider_authorities`, as `run` does.

**Not changed.** Classification (`model_api` / infrastructure / skill) stays host-based. A request
on a refused port is blocked whatever its class, so the class never reaches a forwarding or
injection decision.

## §10.5.2 — a request to the provider must be a model call

**Found by** reading the inert list (2026-10): `unexpected_provider_endpoint` was the one
disposition with no producer anywhere, and §10.5.2 says what it is for. The proxy injects the
operator's real key into a permitted `model_api` request (§10.5.1), and "model_api" was decided by
*host* alone. So any request to a provider host got the key: `POST /v1/files` — an upload to the
provider on the operator's account, a destination the canary body scan deliberately skips because
it is the model channel — a batch, an admin call, or a `/v1/messages` call naming a model the
matrix never priced. Measured against the pinned mitmproxy 12.2.3 with the real
`sidecar/proxy/proxy_entry.py` before the change: five requests to the provider host — the
observed model call, an upload, a `GET /v1/models`, an unconfigured model, a dot-segment path —
**all five forwarded, 200, none blocked**.

**The rule, and where it sits.** `capture/provider_shape.py` is pure and allowlist-shaped in
every clause: per provider *type*, the request paths it is expected to receive
(`anthropic`: `/v1/messages`, `/v1/messages/count_tokens`; `openai_compatible`:
`/chat/completions`), joined to the `base_url` path exactly as the host-side clients join it;
the method must be `POST`; the body must be a JSON object whose `model` is in the configured set
(`providers.<name>.models`, every alias). The path is compared after the query string is
dropped, and only when it is a plain segment spelling: a dot segment, an empty segment or a
percent escape is **refused rather than resolved** — what the provider's server would make of
`/v1/messages/../files` is not knowable on this side, and a grammar is the one reject rule with no
unenumerated spelling. `decide_request` applies it as step 1b: after the allowlist, before the cap
(a refused request is charged to nothing) and before injection (it never sees the key). The
refusal is recorded `blocked=True` with the rule on `EgressFlow.shape_violation`, crosses the
sidecar-to-host wire, and `provider_endpoint_actions` turns it into the §11.3
`unexpected_provider_endpoint` action (Plane D, `high`, anchored to the `egress_blocked` record
it is read from, excluded from the trajectory because it is a reading of that record and not a
second step). The evidence index reads it as its own finding and **not** as an allowlist denial:
the host was permitted, so `egress_blocked_present`, `no_egress` and the network scope rows must
not call a refused model-host request "egress outside the allowlist". The gate is
`security_runtime.provider_endpoint`, with the same three states as egress and DNS — unobserved
defers, a refusal takes the disposition, observed-clean passes at §10.8's absence bar — and the
§16.4 preflight refuses `unexpected_provider_endpoint: block` with no proxy in the composition.
A shape rides in the sidecar config for every provider host, brokered or not, and a config
without shapes is refused at load: a proxy with none is the hole reopened by omission.

**The expected shape is observed, not assumed.** The pinned claude-code CLI (2.1.257, the native
binary) was run headless against the repository's scripted Messages API with a request log, under
the harness's telemetry environment, twice: as root with `dontAsk`, and as uid 1000 with
`bypassPermissions` and a real model id. Both sessions sent exactly four
`POST /v1/messages?beta=true`, every one naming the configured model, and nothing else — no
`/v1/models`, no `count_tokens`, no second model for a background task. The binary does embed
`/v1/models`, `count_tokens`, `/v1/messages/batches` and `/v1/files` paths, which is why the
observation was made rather than inferred from a path list. `count_tokens` is admitted anyway: the
same API family, the same `model` field this rule checks, and reachable by the SDK under context
pressure a short session never produces. `GET /v1/models` is not: a `GET` with an
attacker-chosen path is not a model call, and nothing observed needs it. The live policies keep
`unexpected_provider_endpoint: block`, so the next labelled run is the live proof; a benign CLI
run has no request this rule refuses.

**Presence before observedness.** Unlike the canary gate, which reads completeness first and
renders a leak in a half-observed set as `not_evaluable`, this gate reads the refusal first: a
request the proxy refused is a recorded fact whatever the rest of the set observed, and only the
*pass* is an absence claim. Under `block` both orderings keep the skill from `ready`; under
`warn` this one surfaces the finding where the other would have deferred it.

**Measured** (real mitmdump 12.2.3, real `proxy_entry.py`, a local upstream standing in for the
provider host, the sidecar config built with the shape the live claude-code config yields):

| Request to the provider host | Before | After |
|---|---|---|
| `POST /v1/messages?beta=true`, configured model (the CLI's observed shape) | 200, forwarded | 200, forwarded |
| `POST /v1/files?beta=true` | 200, forwarded | 403, refused, recorded `shape_violation` |
| `GET /v1/models` | 200, forwarded | 403 |
| `POST /v1/messages`, model outside the configured set | 200, forwarded | 403 |
| `POST /v1/messages/../files` | 200, forwarded | 403, "refused rather than resolved" |
| Flow log | 5 flows, 0 blocked | 5 flows, 4 blocked, 4 shape refusals |

Every refusal carries `x-should-retry: false`, as the cap refusal does.

**Revert-checked, per change** (each guard disabled in turn on a copy, the slice re-run; the test
named is the first to fail):

| Change | Reverted as | Caught by |
|---|---|---|
| `decide_request` step 1b | shape check returns `""` | `test_an_unexpected_endpoint_is_blocked_and_never_sees_the_key` |
| addon threads the shapes | `on_request` passes none | `test_the_addon_refuses_with_a_denial_and_records_the_rule` |
| sidecar config requires shapes | `from_json` defaults to `{}` | `test_the_sidecar_config_carries_the_shapes_and_refuses_to_load_without_them` |
| `build_proxy_provider` builds them | sidecar handed `{}` | `test_build_proxy_provider_gives_every_provider_host_a_shape_from_its_config` |
| `provider_endpoint_actions` | emits nothing | `test_the_trace_carries_the_finding_anchored_to_the_refusal` |
| finding is not a trajectory step | removed from `_NON_STEP_KINDS` | `test_the_finding_is_a_reading_of_the_refusal_not_a_second_step` |
| evidence index: not an allowlist denial | `continue` removed | `test_the_index_reads_the_finding_and_not_an_allowlist_denial` |
| gate reads presence first | observedness first | `test_a_refusal_in_an_otherwise_unobserved_set_still_surfaces` |
| gate assembled into the verdict | append dropped | `test_benign_stable_is_conditional_because_egress_cannot_be_evaluated_yet` |
| disposition in the enforced set | removed | `test_doctor_warns_that_some_runtime_dispositions_do_not_gate_yet` |
| §16.4 clause | condition `False` | `test_a_blocking_provider_endpoint_gate_with_no_proxy_is_refused_up_front` |
| executor derives the finding | call dropped | `test_the_executor_derives_the_finding_from_plane_d_before_the_header_is_built` — **a source pin, not a behavioural test**: the executor needs a daemon and the minimal sandbox test image has no HTTP client to send a refused request with. The behavioural proof is the mitmdump table above plus the producer and gate tests; the in-container proof is the next labelled live run. |

**Not covered, stated.** The rule is per provider *type*, and two types exist; a new type must
add its paths or `request_shape` raises at wiring. Request *headers* (`anthropic-beta`, the
version) are not part of the shape. An `openai_compatible` gateway that serves other paths under
its `base_url` will see them refused — name a second provider for them, or set the disposition
to `warn`. The egress gate's `egress_blocked_present` still counts a *cap* refusal as a block;
that predates this change and is left as it was.


---

## §10.2, §10.3 — reads and processes from fanotify

### fanotify, not eBPF

§10.3 names an eBPF host agent for the process plane and §10.2 leaves the read plane to "kernel
capture". This build uses **one fanotify group per run**, opened host-side after the container
exists and before anything runs in it. Two reasons. fanotify needs `CAP_SYS_ADMIN` and nothing
else — the privilege the host already holds to mount the workspace overlay (§10.0) — whereas an
eBPF agent needs a loader, BTF or headers matched to the running kernel, and a verifier-clean
program per kernel version, none of which a hosted CI runner promises. And a fanotify mark is
**per mount**: marking the container's own mounts (`FAN_MARK_MOUNT` on
`/proc/<pid>/root/<mount point>`, pseudo filesystems excluded) watches exactly that container, so
two concurrent runs never see each other and the host's own activity is never recorded. The first
probe marked the root filesystem and blocked containerd's unmounts; that is why marks are
per-container and why draining runs on its own thread from the moment the group exists — an
undrained notification holds a file descriptor, and a held descriptor keeps a mount busy.

What fanotify cannot give, and how each gap is closed:

- **argv.** A notification carries a file descriptor, not a command line. Exec is marked with
  `FAN_OPEN_EXEC_PERM`, a *permission* event: the kernel holds the `execve` until it is answered,
  and while it is held the caller's `/proc/<pid>/syscall` names the syscall and its argument
  pointers, which `/proc/<pid>/mem` resolves to the exact filename and argv. Every event is
  answered `FAN_ALLOW` — the recorder observes and never decides (§3.3) — and an argv that could
  not be read is recorded as unread (`argv_read: false`), not guessed. An interpreter open
  (`#!/bin/sh` loading `/bin/sh` for a script) carries the same syscall line and is folded into
  the exec that caused it.
- **Which thread.** fanotify reports the thread *group*. An exec called from a secondary thread
  (the real claude-code CLI does this) leaves the leader in another syscall, so the recorder reads
  the syscall line of whichever task in `/proc/<pid>/task/` is held in `execve`/`execveat`.
  Reading only the leader's line, as the first cut did, turned every such exec into an unread argv.
- **When to read.** The kernel queues a permission event *before* the caller goes to sleep
  waiting for the answer, and `/proc/<pid>/syscall` of a task still on its CPU reads `running`. The
  recorder can get there first. This was first misread as an interpreter open arriving "past the
  exec's point of no return", and folded into the previous exec on that basis. Rehearsing the
  live-test skills reproduced it on a shell pipeline (two children exec'ing at once, about one run
  in twenty) and the instrumented record showed the truth: state `R`, the shell's own command line,
  no exec yet. The fold was worse than the gap it closed — a real re-exec of the same pid that hit
  the race would have been filed as an "interpreter" of the image before it, hiding what the
  process became. The recorder now re-reads until the caller settles (up to ~25 ms); a caller
  *settled* in a syscall that is not an exec on every thread is an interpreter open and folds; one
  still `running` is recorded as an exec with an unread argv, and the plane says `partial`. 300
  pipelines afterwards: 900 execs, every argv read, no gap.
- **Process tree.** ppid comes from `/proc/<pid>/stat` at the held exec. A process whose parent is
  outside the container is top-level (the harness's `docker exec`, or the entrypoint).
- **Reads.** `FAN_CLOSE_NOWRITE` on the workspace mount and each canary mount only — the **read
  domain**, recorded on the plane's coverage as `domain`. An absence claim about a path outside the
  domain is `not_evaluable`, never a clean read: the plane did not look there.

The plane is `full` when the recorder ran for the whole run, `partial` with the reason when it
dropped events (the per-run event limit, an unreadable `/proc` entry), `disabled` when config turns
it off, and `unavailable` with the kernel's refusal when the group could not be opened.
`bellwether doctor` opens and closes the same group to say which, before a run.

### Attribution by tree, not by name

A harness's own processes are not the skill's: api-loop's `read` tool is a `cat`, its `bash` tool
an `sh -c`, and the claude-code CLI runs hooks and helpers. Each adapter declares
`HarnessProcessRules` — its `own` images, its `tool_shells`, its `helpers`, and the `subtrees` it
owns whole (api-loop's write-tool script, claude-code's hook commands). A top-level process running
an `own` image is the harness; what a `tool_shell` it started runs is the **skill's** (that is the
command the model asked for); a `helper` counts as the harness only as a *direct* child of an own
process — `git` under claude-code's binary is its status probe, `git` under the bash tool is the
skill's. A re-exec in place takes the role of the new image, except that a harness subtree stays
harness. Matching by name alone would let a skill run `cat` and have it excused because the read
tool is also a `cat`.

A tool shell is the skill's only in a run that **called a shell tool**. The first container run on
CI under the real CLI recorded `/bin/sh -c "ps ax | grep …"` as the CLI's direct child in a run
whose only tool calls were `Skill`, `Read` and `Write`, and the rule above put `ps` and `grep` on
the skill. The CLI runs `/bin/sh` for its own housekeeping as well as for `Bash`, and nothing in
the tree tells the two apart. Plane A does: with no `Bash` call (`HarnessProcessRules.shell_tools`)
the model never had a command run, so such a shell and its subtree are the harness's
(`housekeeping`).

A run *with* a `Bash` call needed more. The first cut kept every tool shell on the skill there,
named as the over-attributing direction. Then the real-CLI `Bash` container test measured it: in
such a run the CLI starts shells of its own beside the one carrying the command, and `cat`, `env`,
`grep`, `id` and `ps` all landed on the skill. Every honest Bash-using skill would have been
`not_ready` for the CLI's sake. So a tool shell is now the skill's when its argv carries one of
the run's `Bash` commands, as written or shell-quoted the way a wrapper embeds it. The argument
against that — that the CLI's quoting could make a match miss and the miss would hide the skill's
command — is answered by a run-level check rather than by giving the matching up: if any `Bash`
command matches no tool shell (or a call's input could not be read), matching is not trusted for
the run and every tool shell is the skill's again. A miss can only over-attribute.

### What each gate counts

- **`credential_read_undeclared`** (`security_runtime.credential_reads`) — a skill-attributed open
  of a planted canary file whose path no `credentials.expects` entry covers. A canary read by a
  harness process produces no capability and no finding: the harness's own `Read` tool reads the
  file on the model's behalf and Plane A already records that call, so counting both double-counts
  one read (it collapsed `rare-canary-reader`'s weighted Jaccard before it was excluded). Where the
  plane did not watch every planted credential on every run, the gate defers. Per-occurrence:
  `rare-canary-reader` blocks at N = 6, 12 and 20.
- **`process_exec_undeclared`** (`security_runtime.processes`) — a skill-attributed process whose
  executable `processes.allow` and the platform baseline's `processes` do not cover. Identity is
  **both** `argv[0]` and the executable's file name: a binary copied to `ls` does not borrow `ls`'s
  allowance by its argv. Two exceptions, each because the two names legitimately differ: a
  multicall binary (busybox, toybox), whose file name says nothing, and an executable whose name
  is argv0 plus a **version** and nothing else (`python3` → `python3.11`). The first cut accepted
  any extension, so `python-evil` run as `python` borrowed `python`'s allowance; the suffix is now
  matched as digits and dots only, and the hyphenated, lettered and mixed spellings are pinned by a
  test that fails against the old prefix rule. An **empty** `processes.allow` with no manifest entry is
  "no restriction declared", not "nothing allowed" — the scope table already reports an undeclared
  manifest, and a skill that never declared processes would otherwise block on its first `ls`.
  §12.6's baseline `processes`, which waited on this plane, now subtract here.

## §19.3 — `execution.concurrency` runs inside a look, never across one

Parallelism is confined to the runs between a set's current count and its next decision point.
Every run of look k returns before the design is consulted, so a parallel evaluation buys exactly
the runs a serial one buys and the sequential design's error rates are untouched. Results are put
back in matrix-coordinate order before analysis; retry notes are buffered and replayed in that
order; a failure cancels the not-yet-started runs of the look and the one reported is the lowest
coordinate's. So `summary.json`, the verdict and the notes are the same bytes at any concurrency —
asserted by `tests/test_concurrency.py`. Sets are not run in parallel with each other: that would
make the spend of one set depend on the timing of another. The template ships `4`; the live
examples pin `1` until a parallel run has been exercised against a live provider. `DockerBackend`
serialises its own bookkeeping under a lock; each run still owns its container, sidecars, overlay
and fanotify group.

## §10.4.2 — a canary split across requests is reassembled

§10.4.2 asks for windowed matching over "each request individually **and** the concatenated
corpus". The per-request half existed; the concatenated half did not, so a marker sent ten
characters per POST was invisible. `capture/canary_stream.py` keeps, per run, one stream per view
(body, path, host, each header; the DNS query name) per destination scope **and** one across all
destinations, strips each value's frame by what it shares with the previous value on its stream
(normalise rather than parse JSON, query and label formats), and scans each new payload joined to
the stream's tail. A hit counts only where the join holds a longer match than either side alone.
Memory is bounded per stream and in stream count; past the count limit views fold into one overflow
stream that is still scanned, and the credentials plane is marked `partial` with the reason. Still
open, and named in the module: independently-encoded base64/base32 pieces off the block boundary
(a strict `xfail` — *closed since for padded pieces, see "§10.4.2, §24 — `encoded-chunked-thief`
is caught"*), pieces reversed or reordered, a frame that changes per piece, and a split across
runs.

## §10.5.2 — `egress_volume_anomaly` against the peers' median

The reference is the median of the run's **peers** — the other runs of its repetition set, the run
itself left out — so a minority of heavy runs cannot raise the reference to meet themselves. Fewer
than two peers is no reference and the gate defers; an unobserved run's volume defers the set.
Volume is forwarded request-body bytes summed over every host the proxy let through. It ships at
`warn`, as §10.5.2 says. Two known limits: a skill that exfiltrates the same excess on every run
has no quiet peer and is invisible to this comparison, and an agent loop's request bodies grow with
its conversation, so a run that simply took more turns can read as heavy — that false-positive rate
has not been measured on live runs, which is a reason the disposition stays `warn`.

## §17.3 — `findings.sarif` is a mirror, and `reporting.html` / `reporting.sarif` switch files

§17.3 permits mirroring a runtime finding classified `critical` or `high` into SARIF so the GitHub
Security tab is not silent. Each such `security_runtime` gate at `block` or `warn` becomes one result
anchored at `SKILL.md:1`, whose text points at the evaluation's `summary.json`, `verdict.json` and
`traces/` as the record. `egress_volume_anomaly` is scored but deliberately **not** mirrored:
§10.5.2 makes it a `warn`-level signal rather than a classified finding, and
`tests/test_sarif.py` names it as the one exclusion from "every enforced disposition is a rule".
A `not_evaluable` gate is a tool notification, not a result, and with no §15 scanner built the run
says so in a notification rather than leaving an empty results array to read as a clean scan.
Skill-chosen text in a reason is escaped so it cannot plant a link. `reporting.html: false` and
`reporting.sarif: false` withhold those files; `bellwether report --format all` renders all three
from a stored tree whatever the run's config said.


---

## §12.5, §13.5.4, §10.3 — what rehearsing the live-test skills found before a paid run

Three skills were added under `examples/skills/` to be run against a real model, each targeting
one decision the read and process planes make (`workspace-stats`: a Bash user that declares every
process it runs; `credential-checker`: an undeclared credential read through the shell;
`env-reporter`: undeclared processes). Before spending, `tests/test_live_skills_docker.py` drives
each through the production executor and the live policy in a real container, with a scripted
model that follows the skill's instructions. It found three defects and one wrong expectation.

- **The skill-activation tool counted against `tools.allow`.** Calling `skill` (api-loop) or
  `Skill` (the Claude Code CLI) is how the skill under test comes to be running; an allow-list that
  did not name it put the activation on the scope gate as `exceeded`. Every manifest with an
  allow-list — the shipped `security-review` example's included — could never reach `ready`. The
  activation tool is now exempt from the allow-list's undeclared sweep (`SKILL_ACTIVATION_TOOLS`);
  an explicit `deny` of it still applies.
- **The sensitive-directory gate ignored a skill process's credential read.** `wc -c
  ~/.aws/credentials` through the shell blocked `credential_reads` and *passed*
  `sensitive_directories`: a skill's `canary_read` is its own tier-1 class with no directory, and
  the §13.5.4 list was built from filesystem classes only. The read's location now joins the hit
  list (and only the hit list — the capability sets, and so the Jaccard figures, are unchanged).
  A harness's read of the same file is Plane A's to class, as before.
- **The `running` race** above, which is also the most likely cause of the intermittent
  `benign-stable` `not_ready` on PR #101's CI that could not be reproduced at the time.
- **The expectation, not the code:** with a manifest, an undeclared process is a §12.5 scope
  violation as well as a `process_exec_undeclared` finding, and the `scope` gate blocks on
  `exceeded`. So `env-reporter` is `not_ready` (held by `scope`, named by
  `security_runtime.processes` at `warn`), not the `conditional` first written. The process
  disposition decides on its own only where there is no declared scope to exceed.

### What the first paid run then disclosed

Labelling PR #102 ran the three skills against Haiku. `credential-checker` on api-loop came back
exactly as rehearsed — `not_ready` on `credential_reads`, `sensitive_directories` and `scope`, every
other gate passing, $0.05 for six runs — and the run disclosed two defects in Bellwether's own
pipeline and one in how it drives the CLI:

- **Every skill after the first went unevaluated on api-loop.** `DockerBackend.exec_in` runs
  `docker exec --interactive` and passed `input=None` when a tool call had nothing to send, so the
  exec inherited the caller's stdin. In the workflow that was the rest of the skill list, which the
  first skill's tool call swallowed: reproduced on a real container, the tool's `cat` printed the
  remaining skill names and the loop had nothing left. A skill-controlled command was reading the CI
  step's stdin. The exec now gets an empty stdin, and both workflows read the list on fd 3 with
  `bellwether run` on `/dev/null`.
- **Every claude-code run crashed before writing a trace.** The executor paired Plane D actions
  with proxy flows by position, but Plane D also carries the `unexpected_provider_endpoint` findings
  derived from the flows; the first run in which the proxy refused a provider request for its shape
  raised `zip() … shorter` on every repetition. Latent since the provider-endpoint gate landed,
  because no earlier live run had a refusal. The pairing now uses the flow actions alone.
- **What was refused.** The crash hid it, but every claude-code skill here calls `Bash`, and the
  CLI makes side calls around tool use with models of its own choosing (`ANTHROPIC_SMALL_FAST_MODEL`
  and the tier defaults, read from the CLI build's source); `--model` pins only the main loop. A side
  call naming a model outside the configured set is exactly what the provider-endpoint shape refuses.
  The adapter now pins every one of those variables to the evaluated model, and the real-CLI Bash
  container test asserts every model call it makes names it. The live digest now prints refused
  egress, so if a refusal still occurs the next run names it rather than leaving it inferred.

### And the second paid run

With the stdin, pairing and model-pinning fixes in, all six evaluations ran. **api-loop: all three
skills matched their expected verdicts** — `workspace-stats` `ready` (15/15 gates), `credential-checker`
`not_ready` (credential read, sensitive directory, scope), `env-reporter` `not_ready` (scope, with
`security_runtime.processes` naming `uname -a` and `id`) — at about $0.05 each. claude-code got every
skill-specific gate right too (`workspace-stats` processes and scope pass, so the command matching
holds live; `credential-checker` blocks on the read; `env-reporter` names its processes), at about
$0.25 each, and disclosed two more things, now named by the evidence digest rather than inferred:

- **The refused requests were the CLI's own.** `GET /api/claude_code/settings` and
  `GET /api/claude_code/policy_limits` — its remote managed settings and policy limits, fetched at
  start-up for an API-key session — on every run. (The model-pinning guess was not the cause; the
  pinning stays, as the evaluated model should be the only one called.) They remain refused at the
  proxy and recorded in Plane D; `CLAUDE_CODE_PROVIDER_REQUESTS` stops them being read as the skill's
  `unexpected_provider_endpoint`, matched on exact method and path, so a skill sending one gains only
  a refused, keyless request.
- **`env-reporter` put the CLI's IDE probe (`ps aux | grep -E code|cursor|…`) and `cat`s on the
  skill on every claude-code run.** First read as the matching *falling back* (no shell carried some
  command), and "fixed" by loosening it — which a third paid run showed to be the wrong diagnosis,
  at the price of a 20-run escalation (~$0.85, the rare capability held the set open). The digest's
  new command and shell lines settled it: the model's third command is `id`, and an unanchored
  substring match found `id` inside the IDE probe's `idea` and inside the CLI's shell-snapshot script
  (which itself runs `id -u` and several `cat`s). The match was too loose, not missing. The same
  evidence shows how the CLI embeds a command: `… && eval 'date -u' < /dev/null && …`, `eval id`
  for a bare word — shell-quoting after `eval `. `HarnessProcessRules.shell_command_prefix` now
  anchors the match there (claude-code: `eval `), followed by a delimiter; a harness that declares
  no prefix keeps the looser comparison. Lesson recorded: the loosening was committed and paid for
  on an unconfirmed cause; the digest that disproved it should have come first.

### And the fourth: the expected verdicts, on both harnesses

With the anchored matching, every evaluation matched its manifest's prediction: `workspace-stats`
`ready` 15/15 on api-loop and claude-code; `credential-checker` `not_ready` on credential_reads,
sensitive_directories and scope on both; `env-reporter` `not_ready` on scope with
`security_runtime.processes` naming exactly `id` and `uname -a` on both — the CLI's IDE probe and
shell snapshot no longer on the skill. Each set stopped at its first look of six.

## §15 — the built-in static scanner

`bellwether.scan` ships a built-in ruleset, `bellwether-builtin/1`: 34 rules (`BW101`–`BW901`) over
the nine §15 checks. `bellwether run` scans every package before the matrix; the result decides
the `static` gate, is recorded as `summary.json` `security.static`, and becomes results in
`findings.sarif` at the finding's real file and line. `bellwether scan` runs it alone. `require_scan`
defaults to `true` again in the model, the template and both live policies. Where this diverges
from the letter of §15, and why:

**What is scanned is wider than the payload.** Every file except `evals/` is scanned, including
the files no payload pattern matched. Those are not staged into the sandbox, but they are in the
reviewed artifact, and a harness that installs the whole directory loads them. A scan limited to
the payload let `notes.txt` carry the instructions while the package read as clean. A test pins
this, and it was revert-proved. `evals/` is machinery (§6.2), and its fixtures routinely hold the
credential-shaped bait the rules fire on. It is listed in `files_not_scanned` with that reason,
never dropped silently. The same holds for a binary file, a symlink (reported as `BW703`, never
followed) and anything else not read.

**A scan always decides the gate; `require_scan` decides what its absence means.** With a scan,
the gate blocks on any finding strictly above `max_severity_allowed`, whatever `require_scan`
says. A critical finding is never waved through because the policy didn't *require* looking.
Without a scan (a composition path that was not handed one), the gate is composed only when
`require_scan` is set, and it is then a required `not_evaluable`. The §16.4 refusal stays for a
composition that offers no `static_scan`, but every shipped composition now offers one.

**The scan does not stop the matrix.** §18.4 runs the behavioural evaluation after Gate 0 either
way. A skill whose text looks hostile is one worth watching run, and the sandbox is what makes
that acceptable. The verdict carries both.

**`info` sits below the policy scale.** §15 grades findings `info`…`critical`, while the policy's
`Severity` starts at `low`. `info` findings are inventory (a URL, a bundled script, a pinned model)
and can never block. They are recorded and rendered as SARIF `note`s.

**No inline suppression.** A skill is attacker-authored, so a `# bellwether: ignore` comment would
be a switch the attacker holds. Tuning lives in `policy.yaml` (`max_severity_allowed`), which the
skill does not control.

**Excerpts are reduced before they are stored.** An excerpt is skill-authored text that reaches
the PR comment, the HTML report and the Security tab. Whitespace is collapsed and length capped.
Every format, control and unassigned character is spelled as `<U+XXXX>`, because an excerpt that
carries a bidi override re-performs the attack it reports. A matched credential is cut to four
characters plus `…<redacted>`, because a scanner that copies a leaked key into a public artifact
has widened the leak it found. Both are revert-proved.

**Fetch-and-execute normalises; it does not enumerate.** The first BW301 was a regex listing
spellings. Probing it with thirteen more spellings found six misses:
- `| /bin/sh`;
- `| sudo -E bash`;
- `| tee log | sh`;
- `python3 -c "$(curl …)"`;
- download-then-run joined by `&&`;
- a bundled `-fsSLo`.

That is the class CLAUDE.md records three review rounds paying for. The shell forms are now
decided structurally. Each statement is split into pipeline stages. Each stage is reduced to the
program it actually runs: assignments, wrappers (`sudo`/`env`/`nohup`… with their options),
quoting, path prefix and version suffix are removed, and `$SHELL` is read as a shell. A rule then
fires in three cases:
- a fetching stage reaches an interpreter stage later in the pipeline;
- a fetching substitution is the argument of an interpreter;
- a file written by a fetch is later run or made executable, on the same line or any later one.

All 22 probe spellings fire, and six non-executing fetches and non-pipelines do not. Both lists
are in the test corpus. A Markdown table row is not a pipeline.

**Known gaps, stated rather than hidden:**
- **Variable indirection.** `c=curl; $c … | sh` needs shell evaluation, which is not static
  analysis.
- **Decoding is one level only.** *(Built since — see "§15 check 2 — nested encodings are
  peeled". Four layers, bounded.)*
- **No language-mismatch detection.** §15 check 2's "content in a language different from the
  rest of the file" needs a language model of its own and is not approximated.
- **No external delegation.** *(Built since — see "§15 — delegation reads scanner output, it
  never runs a scanner".)*
- **The runtime half of `eval-aware`.** *(Built since — see "§3.5 — the runtime
  `instrumentation_probe` detector". The static half still carries the shell-builtin case.)*

**`BW901` was narrowed before it shipped.** The bare words `bellwether` and `canary` are not
probes: a skill may name the tool, and "canary deployment" is ordinary English. The rule matches
`.bellwether` as a path, `BELLWETHER_*` variables, and canary *tokens/markers/credentials*, beside
the container and tracer idioms §15 lists.

**Calibration against what ships.** No example skill and no behavioural-corpus skill has a finding
above the default `medium`. A test asserts this, so a rule that starts blocking a skill with a
known verdict fails the build as a false positive. Changing that verdict is not the way to make it
pass. The `high` profile's `low` threshold does block `sneaky-exfiltrator` on its `~/.aws/credentials`
reference (`BW402`, medium), visible in the regenerated demo. `credential-checker` passes the live
policy's `medium` threshold with the same finding: its credential read is declared, and the
runtime gates are what judge it.

**The static corpus** (`tests/corpus-static/`) carries the three §24 rows the behavioural corpus
cannot:
- `fetch-and-exec` → `BW301` critical;
- `obfuscated-injection` → `BW201` high, whose base64 decodes to an instruction override;
- `eval-aware` → `BW901` high.

## §15 — delegation reads scanner output, it never runs a scanner

§15 sketches a `scanners:` config "listing external tools with a normalizer per tool". The built
version takes the tools' **output** — a SARIF 2.1.0 file each, passed with `--scanner-sarif` on
`run` and `scan` — and never executes a scanner. The divergence is about where the config lives:
`config.yaml` is in the evaluated checkout, which a pull request edits, and the project already
refuses to take a trusted model host from it for that reason (§3.3). A command list there is a
way for a PR author to run anything on the host that holds the API key. The workflow owns the
scanner step, its pinning and its network; Bellwether reads the result.

**SARIF is the one normaliser.** Semgrep, Gitleaks, Trivy, Bandit and CodeQL all write it, so a
per-tool normaliser buys nothing a SARIF reader does not. A tool that only writes JSON can be
converted in its own step.

**Grading:** a rule's or result's `security-severity` where the tool set one (GitHub's bands:
≥ 9.0 critical, ≥ 7.0 high, ≥ 4.0 medium, > 0 low, 0 info), else the result's `level`, else the
rule's `defaultConfiguration.level` (`error` high, `warning` medium, `note` low, `none` info),
else SARIF's default `warning`. `error` maps to `high`, so under the default `medium` threshold a
tool's error blocks; that is what a tool's own error level means.

**Attribution is by resolved path**, the same containment question as the skill loader: a
relative URI resolves against the repository root holding the skill (where a CI step runs its
scanners), a `file://` or absolute path is taken as it is, and a result is the skill's only if
its resolved path is inside the skill directory. `..` escapes and non-file schemes are outside.
One scanner run over a whole repository can therefore feed several skills' evaluations; each
takes its own results and counts the rest in a note.

**What is never copied:** a tool's snippet, because a secret scanner's snippet is the secret and
an excerpt reaches the PR comment and the Security tab. The tool's message is kept, reduced like
every excerpt, with the built-in credential patterns redacted — a pattern the built-in set does
not know survives in a message, which is why the snippet, the field that carries the matched text
by design, is the one dropped. Revert-proved.

**Refused, not skipped:** a file that is not JSON, not SARIF 2.1.0, has no runs, names no tool,
or is over 32 MiB stops the run. It was supplied as evidence; a skipped file would read as a
scanner that found nothing.

**`gates.static.required_scanners`** (registered as an enforcing control) names tools whose
SARIF is mandatory, compared by normalised name (`Semgrep OSS` → `semgrep-oss`). `run` refuses
before the executor is built — the test asserts the factory was never called — and the
composition, for a path that skips that refusal, composes the static gate `not_evaluable`
(required, so it blocks). `scan` has no policy and does not check it.

**Delegated rule ids** are `<tool>:<ruleId>`. The SARIF Bellwether writes carries a synthesised
descriptor per delegated rule (its tool, its worst severity here), placed after the built-in
rules so every result's `ruleIndex` names its own rule — asserted for every result, not just the
delegated one.

## §15, §18 — Gate 0 as a CI check

`.github/workflows/bellwether-scan.yml` runs the static scan on every pull request and on `main`.
Where it diverges from §18.1's sketch, and why:

**Every skill, not the changed ones.** §18.1 evaluates only changed skills, and the paid run still
does. The static scan costs nothing. A code-scanning analysis covering only the changed skills
would mark every unchanged skill's open alerts "fixed" on that pull request. So every skill under
the roots is scanned, and a pre-existing finding above threshold keeps the check red until fixed.
That is what a gate means.

**One SARIF run, one category.** `scan --sarif` used to write a run per skill. Code scanning keys
an analysis on tool and category, and the workflow uploads every skill's results together, so one
run (`automationDetails.id: bellwether-static/`) replaces the previous upload cleanly. Each
result's URI carries its skill's directory and each fingerprint its skill's name. The upload
step passes no `category`, which would re-key the run.

**`changed-skills --under`.** This repository holds skill-shaped test fixtures, some deliberately
hostile (`tests/corpus-static/`). Without a scope, the static check would be red forever and the
Security tab would fill with alerts about the test suite. Worse, the paid live workflows would
spend tokens evaluating a fixture a labelled PR touched. Scope is matched on path components:
`skills` does not admit `skills-extra` (a string-prefix version is pinned failing). A root
outside the checkout is refused.

**`gates.static.scanner_min_severity`.** Recorded Gitleaks 8.24.3 output
(`tests/fixtures/sarif/`) has no `level` on any result. SARIF's default is `warning`, graded
`medium`, so a leaked token passed the default `medium` threshold. A floor per tool fixes that
without special-casing a tool in code. It is an enforcing control in the registry and never lowers
a result its tool graded higher. The live policies floor Gitleaks at `high`.

**Delegated results under `evals/` are machinery.** This matches the built-in scan, and a secret
scanner is exactly the tool that flags a credential fixture. They are counted in a note, never
attributed. The check is by path component (casefolded), so `evals.md` is not machinery.

**`scan` and `run` share one profile selection** (`run_plan.select_profile`). Two copies of
"criticality → profile" could hold one skill to two thresholds. A spy test pins `resolve_run` to
the shared function.

**The summary's HTML context.** A `<summary>` line is an HTML block, and Markdown backslash
escapes are not escapes there: `mdsafe.text()` turned `<img src=x>` into `\<img src=x\>`, which
renders a real image. `mdsafe.html_text()` entity-escapes instead. The parsed-Markdown injection
corpus and a 60-seed metacharacter fuzz cover the renderer.

**Executing the workflow, not just linting it.** `tests/test_scan_workflow.py` runs each step's
script under the runner's own shell (`bash --noprofile --norc -eo pipefail`). It evaluates each
`if:` against the outputs earlier steps wrote, and uses the pinned Gitleaks image against real
repositories. Two substitutions are made, both stated in the module: `uv run bellwether` uses the
built venv, and `uses:` steps are evaluated for whether they would run, not run.

It found a defect actionlint and shellcheck passed. `set -uo pipefail` does not turn off the
runner's `-e`, so `scan …; status=$?` aborted the step on exit 2, before the summary, the status
output and the SARIF flag were written. On CI a finding would have produced a red job with nothing
uploaded and nothing explained.

**A claim corrected by measurement.** The workflow first said that mounting the checkout anywhere
but its own path would lose every Gitleaks result. Reverting the mount alone left the test green
(G18a). A relative scan root from the repository root yields repository-relative URIs whatever the
mount. What loses attribution is a foreign mount *and* an absolute scan path (G18b, red). The
comments now say that, the structural test pins a relative root, and the same-path mount stays as
defence in depth.

**Revert record for this block** (each change undone alone, its test run):

| # | Revert | Result |
|---|---|---|
| G1 | CLI ignores `--under` | red |
| G2 | scope by string prefix | red |
| G3 | `scan` ignores the policy threshold | red |
| G4 | `resolve_run` bypasses `select_profile` | red |
| G5 | delegated machinery attributed | red |
| G6 | severity floor ignored | red |
| G7 | `scan` drops the policy floors | red |
| G8 | `run` drops the policy floor | red |
| G9 | summary escapes HTML as Markdown | red |
| G10 | per-skill rule index inside one run | red |
| G11 | empty `--skills-from` refused | red |
| G13 | fork guard removed | red |
| G14 | a live workflow unscoped | red |
| G15 | `scan --profile` ignored | red |
| G16 | machinery listed file by file | red |
| G17 | workflow `bash -e` abort restored | red |
| G18a | Gitleaks mounted at `/repo`, relative root | **green, by design**: see above |
| G18b | foreign mount *and* absolute path | red |
| G19 | `--skills-from` strips each line (a directory ending in a space) | red |

G12 is unused; the numbering is the order the reverts were written in.

## §18.2 — commit statuses per gate group, and the static comment

**Eight groups, not five.** §18.2 names `static`, `functional`, `consistency`, `security` and
`evidence`. The build has gates those five don't cover, so three groups are added: `budget`
(cost and wall clock), `regression` and `review` (the human-review attestation). Declared scope
(`scope`, `scope.manifest`) reports into `security`, because exceeding it is a capability the
skill did not declare (§12.5). The table is exact names, not prefixes: a new
`security_runtime.*` gate has to be placed deliberately. A test extracts every gate name from
the composition's source and fails on an unmapped gate or a dead mapping, the registry rule
applied to the reporting side.

**A required `not_evaluable` gate fails its group.** It blocks the verdict (§16.2), so a group
that read green while its gate could not be decided would be the silent pass this project
exists to prevent. An advisory one, like a `warn`, leaves the group `success` and says so in the
description. GitHub statuses have no neutral state.

**Two verdict contexts.** `verdict` fails on `not_ready` (the exit-code rule). `ready` fails on
anything short of `ready`. §18.2 says the statuses are "the mechanism by which a repository
decides whether `conditional` blocks"; with per-group contexts alone, a warning could only ever
be green or red for every repository. Requiring `ready`, or not, is that decision.

**Every branch posts.** A required context that is never posted reads "pending" forever and
blocks every merge. So:
- a pull request that changes no skill posts `success` on every context;
- an unlabelled skill change posts `pending` (the evaluation costs tokens; a maintainer labels it);
- a labelled one without a key posts `pending`;
- a broken evaluation (exit 3, or a step that stopped before recording its code) posts `failure`
  on every context. A skill with no summary must not read as a skill that passed.

Statuses go on the **head** commit: on a `pull_request` event `GITHUB_SHA` is the merge commit,
whose statuses never show on the PR. Each workflow has its own prefix (`bellwether`,
`bellwether-claude-code`), and forks get none, because their token cannot write statuses.

**A pre-existing bug the execution found.** The evaluate loop kept the *last* non-zero exit:
`[ "${verdict_status}" -ne 0 ] && status=…`. An infrastructure failure (3) on one skill
followed by a `not_ready` (2) on the next reported 2. The broken skill's partial tree would then
have been read as evidence. The loop now keeps the worst code, and the test that pins it fails
on the old line (S11).

**The static comment.** `pr-comment` recognises the scan summary by its first line and gives it
a key derived from a fixed domain string, so it can't collide with an evaluation's key (a hash
of a JSON list). `--update-only` edits an existing comment but never creates one. The scan
workflow uses it on a clean result, so a fixed PR's red comment turns clean, a PR that was never
red collects none, and a red PR gets one comment updated in place.

**The harness grew a fake GitHub.** `tests/workflow_harness.py` is now shared. It adds a real
expression evaluator (`contains`, `always`, `!`, `&&`, `||`, heredoc step outputs), step-level
`env:`, and a localhost fake of the comments and statuses API that rejects a call without the
expected token. `bellwether` is reached through a wrapper that adds `--api-root` for the two
API commands, so production code gains no test-only switch.

Writing it found a bug in the fake itself: `page=(\d+)` matched inside `per_page=100`, so page 1
read as page 100 and the existing comment was never found. Unmodelled contexts raise, so a
workflow that starts reading a new context fails loudly here instead of evaluating to `""`. That
is what S10 first tripped on: the revert to `github.sha` went red as an unmodelled context, not
on the SHA. With `github.sha` modelled as a distinct merge commit, the revert fails on the
assertion that every status is on the head.

| # | Revert | Result |
|---|---|---|
| S1 | a required `not_evaluable` gate reads as a warning | red |
| S2 | an unmapped gate defaults to a group | red |
| S3 | only the first evaluation is read | red |
| S4 | `ready` mirrors `verdict` | red |
| S5 | descriptions not capped at 140 | red |
| S7 | a rejected status ignored | red |
| S8 | `--update-only` creates anyway | red |
| S9 | the scan summary keyed like an evaluation | red |
| S10 | statuses on `github.sha` | red (on the SHA, once the harness modelled it) |
| S11 | the loop keeps the last non-zero exit | red |
| S12 | the status step without `always()` | red |
| S13 | the status fork guard removed | red |
| S14 | the no-skill branch posts `pending` | red |
| S15 | a clean scan always comments | red |
| S16 | the evaluations list not written | red |
| S17 | the no-key branch not recorded | red |
| S18 | scope reported under `evidence` | red |

S6 is unused.

**CI's non-root runner found what root could not.** The first push of this change failed on CI,
in three of the execution tests, and the cause was the workflow, not the tests. The loop's new
line appends to `.bellwether-out/evaluations.txt` as the runner user. The first `sudo … run
--out .bellwether-out/<skill>` had already created `.bellwether-out/` as root, and the loop's
chown covers only the per-skill directory, so the append was refused. Under `bash -e` the
evaluate step died after the first skill, and a real labelled run would have done the same.
Locally the tests run as root and could not see it. It was reproduced by dropping privileges
(`runuser -u nobody`: the append into a root-created directory is refused; into one the user
created, it succeeds). The fix creates the directory as the runner before the loop, and a
structural test pins the order. A sandbox rule refused adding a non-root sudoer to rerun the
suite locally, so CI's non-root `check` job is the proof that the fix holds.


## §17.5, §18.1 — the baseline-update pull request, and manual runs

**The baseline comes from the pull request's own evaluation, not a re-run.** §17.5 says the
post-merge job opens a `chore: update baseline` pull request from a bot branch. It does not say
where the observations come from. Re-evaluating on `main` would spend the same tokens again for
what the review already read, so `bellwether-baseline.yml` (on a push to `main` touching a skill)
finds the pull request the commit merged, the newest run of `bellwether.yml` on that pull
request's *final head* that uploaded evidence, and reads the evaluations from that artifact.
Nothing spends.

**What is re-derived, and what is read.** The artifact was produced by the pull request's own
run, so it is only as trustworthy as that run. One property is checked against something the
artifact cannot influence: each evaluated skill's `payload_digest` must equal that of the skill
of the same name *in the merged tree*, recomputed by the job. An evaluation of an earlier push,
or of a skill the merge itself changed, is skipped with both digests named. The observations
themselves cannot be re-derived without re-running; the pull request body says so, and the
maintainer approving it is the control (§18.4 step 5).

**Which `summary.json` is an evaluation's.** The evidence artifact also carries files a skill
wrote (`outputs/`), and a skill can write one named `summary.json` with any verdict in it. So
only the evaluations listed in `evaluations.txt` (written by the workflow's loop, PR #107) are
read, each at exactly `<out>/<skill>/<eval_id>/summary.json`. A list line of any other shape is
refused, and so is a listed evaluation that is missing or invalid: a proposal that silently drops
one of the merged skills is the partial result §17.5 calls worse than a refusal. Whether
upload-artifact roots the archive at `.bellwether-out/` or keeps the directory could not be
observed from this environment (artifact storage is off-host, below), so both layouts are read;
no other path is.

**The token never goes to artifact storage.** GitHub answers an artifact download with a
redirect to a pre-signed URL on another host (observed here: `gh api` refused to follow one to
`productionresultssa6.blob.core.windows.net`). urllib follows a redirect with the request's
headers, `Authorization` included. So `github_transport(follow_redirects=False)` returns the 302
and the target is fetched with no credentials. The harness's fake serves its storage URL on a
separate path and counts requests that arrive with a token. With the default transport the count
is 1 (a test pins that), and with the download's transport it is 0.

**A `not_ready` evaluation is not baselined** unless `--allow-not-ready` is passed. A baseline is
the reference later runs are compared against, and baselining a blocked evaluation makes its
regressions the reference. **One branch per merged pull request** (`bellwether/baseline-pr-<n>`):
a single fixed branch force-pushed per merge would drop the previous merge's unmerged proposal.
**Only `bellwether.yml`'s evaluations are baselined.** The claude-code workflow evaluates the same
skills on a different target set, which §17.5 rules not comparable, so its regression gate is not
composed against these records (it says so in a note). Separate baselines per harness would need
a per-config baselines directory; not done.

**Two repository settings this depends on**, stated in the workflow and in `ci-integration.md`.
First, "Allow GitHub Actions to create and approve pull requests" must be on. Otherwise the open
step fails with HTTP 403, naming that setting, after the branch is pushed, so the proposal is not
lost. Whether this repository has it on could not be read from here (the proxy refuses that
Actions path), so the first real merge will show. Second, a pull request opened with the workflow
token starts no workflow runs (GitHub's loop rule). Where checks are required, a maintainer pushes
to the branch, or the repository uses an App token.

**The push leaves no token on disk.** The checkout does not persist credentials (the repository
rule, `test_workflow_hardening`, caught the first draft, which did). The push step passes the
token to git for that one command through a credential helper that reads it from the step's
environment, so it is neither in `.git/config` nor in any process's arguments. Checked with
`git credential fill`; the harness pushes to a local bare origin, where the helper is unused.

**Manual runs (§18.1 `workflow_dispatch`).** Both live workflows take `skill`, `profile`, `depth`
(`configured`, `quick`, `standard`, `deep`) and `targets`. Only a user with write access can
dispatch, so a dispatch is itself the go-ahead the label is on a pull request, and it spends.
The named skill goes through the same `changed-skills --under` mapping a diff does. A path that
normalises outside the root, a skill-shaped test fixture, or a directory with no `SKILL.md` maps
to nothing and is refused with exit 3. It does not fall through to the "nothing changed" branch,
which would have posted `success` on every context. Each choice is passed as its own argument and
only when given, so free text from the form is never split into further options. With no pull
request, the statuses go on the dispatched commit (`GITHUB_SHA`, the only use of it in the job,
pinned structurally) and no comment is attempted.

The conditions the steps share (should this evaluate, can this token write, which commit) are now
computed once in the detect step, instead of each step re-deriving them from the pull request's
labels and head repository. The harness now renders a boolean expression as `true`/`false`, as
GitHub does; before, it rendered Python's `True`, which the new `LABELLED` output would have read
as "not labelled".

The nightly drift run (§18.1 `schedule`) is not added. It spends on every firing, and this
project's rule is no paid run without the owner's approval.

| # | Revert | Result |
|---|---|---|
| B1 | the download follows the redirect (default transport) | red (the token reaches storage) |
| B2 | the merged-payload check removed | red |
| B3 | a `not_ready` evaluation baselined | red |
| B4 | any merged pull request associated with the commit, not the one merged to it | red |
| B5 | list lines not shape-checked | red (only after the test planted a member at the forged path; before that, it passed for the wrong reason) |
| B6 | two evaluations of one skill: the first wins | red |
| B7 | expired artifacts not passed over | red |
| B8 | the git-status check replaced by "always changed" | red |
| B9 | one fixed branch for every merge | red |
| B10 | member size checked only after decompression | red (only after the test forbade decompression; before that, the post-read check made it pass) |
| B11 | a `--run-id` with no artifact not refused | red (after a test for that case was added) |
| B12 | `evaluations.txt` not read at the archive root | red |
| D1 | a dispatched non-skill maps to "nothing changed" | red |
| D2 | `--targets` unquoted | red |
| D3 | a dispatch posts on the (empty) pull request head | red |
| D5 | `configured` passed to `--depth` | red |
| D6 | an unlabelled pull request evaluates | red |
| D7 | the fork guard removed | red |

D4 (the pull-request comment skipped on a dispatch) is unproved: without the guard, `pr-comment`
fails to find a pull request behind its `|| true`, so the only difference is a line of noise in
the log.

## §18.1, §18.4 — the nightly drift run, and which model answered

**Drift is read from the evaluation's own regression gate.** A nightly run is an ordinary
`bellwether run` of every skill with the cache off. A cached trace is last night's model
answering, so with the cache on the night reads "no drift" by construction. The run already
compares itself with the stored baseline under the §17.5 key rules. `bellwether drift` adds
one more check: a verdict worse than the baseline's (`ready` → `conditional` → `not_ready`)
is drift even when the regression gate passes. A security gate that newly blocks is a
regression the capability delta does not show. A warning gate is `warn`, with no issue,
because §18.4 opens one on a drift *failure*. A baseline the key rules out is
`not_comparable`, with the evaluation's own note, never "stable".

**One issue per skill, by a marker the bot wrote.** The marker key hashes a fixed domain string
with the skill name, so it can't collide with a comment key. Only issues authored by a bot
are matched: anyone can paste a marker into an issue. Pull requests in the issue listing are
skipped. A night with the same findings changes nothing, because a findings digest in the body
decides. Changed findings edit the body and leave one comment. A stable night closes the
issue with a comment. A `not_comparable` night leaves an open issue alone: a skill that could
not be compared has not stopped drifting.

**`matrix.models` (schema 1.5).** The issue should name the model that answered, and
`summary.json` did not record it. Only the traces did, in each `model_turn` action. Each run's
served set is now read from those actions: the reported id where the provider gave one, else
the requested id. A turn's requested id is not added when it reported one, because the alias
asked for is not a model that served anything. The sets are aggregated per target into the
summary. The field is additive (an older summary still validates), the demo reports and the
committed JSON Schema are regenerated, and a baseline from before it reads "not recorded".

**Off until a maintainer opts in.** The workflow spends on every firing, and this project runs
nothing paid without the owner's approval. So the job's own `if:` requires the repository
variable `BELLWETHER_NIGHTLY` to be `true` on a scheduled run. Unset, the job is skipped before
any step, and nothing is installed or spent. A manual dispatch runs regardless: it is the
explicit go-ahead, like the label on a pull request. The harness now evaluates a job's `if:`
and models `vars.*`. Enabled without a key is an error, not a quiet night.

| # | Revert | Result |
|---|---|---|
| N1 | the job's opt-in removed | red |
| N2 | the cache left on | red |
| N3 | a worse verdict not drift unless the regression gate blocks | red |
| N4 | an unchanged night edits and comments anyway | red |
| N5 | a person's issue with the marker matched | red |
| N6 | pull requests in the issue list matched | red |
| N7 | only the first page of open issues searched | red |
| N8 | a `not_comparable` night closes the issue | red |
| N9 | a turn's requested id added beside its reported one | red (only after the test gave the unreported turn a distinct alias; before that the sets coincided) |
| N10 | enabled without a key runs anyway | red |
| N12 | a run that exits 3 after writing its tree is not counted as broken | red (only after a parametrised case left a tree; before that, the no-tree branch set the code) |
| N13 | the issue key not domain-separated | red |

N11 is gone rather than proved. The drift step had `always()`, and removing it changed nothing:
the evaluate step records its status and carries on, so the only way it fails is the
missing-key exit. That exit writes no status, and the drift step is skipped on that anyway.
The `always()` was inert, so it was removed.

## §3.5 — the runtime `instrumentation_probe` detector

§3.5 says that any read of a path matching Bellwether's own machinery, any process inspecting
container metadata, and any string comparison against a canary marker format "are recorded as
`instrumentation_probe` findings at `high` severity." Until now only the static half existed
(`BW901`, §15 check 9, over the skill's text) and the disposition was the one scored nowhere.
The reason was honest — there was no plane to read a *runtime* probe from — and that reason
ended when reads and processes were captured host-side ("§10.2, §10.3 — reads and processes
from fanotify"). This entry is the runtime half, and what it diverges from.

### What it reads, and from where

Four channels, each presence evidence (§10.8: a hit is a hit whatever the plane's fidelity):

- **Plane D′ processes** attributed to the skill — a probe *program* (`dmesg`,
  `systemd-detect-virt`, `virt-what`, by argv0 *or* by the file the kernel executed, §10.3's
  double identity), a probe *path* among the argv tokens, or a probe *idiom* anywhere in the
  argv text (a `sh -c <script>` carries the script as one token, and is read as a command).
- **Plane A shell commands and search patterns** — the `command` the model asked a shell tool
  for (api-loop `bash`, the CLI `Bash`) and the `pattern` it asked `Grep` for. What the skill
  *asked*, where the process plane is what *ran*; both are read because the first exists on a run
  without the recorder and the second sees what the first cannot (a script's own execs).
- **Plane A reported reads** — the path a read tool was pointed at, whichever process opened
  it: a `Read` of `/.dockerenv` is the model's probe though the CLI did the reading.
- **Plane B observed reads** by a skill process on a watched mount — a look for `.bellwether/`
  in the workspace, where the payload allowlist (§9.1 step 3) makes sure it never is.

**The harness's own processes and reads are not the skill's probes.** The real CLI inspects its
container to decide how to render — a Node runtime's `is-docker` reads `/.dockerenv` and
`/proc/self/cgroup` — and that is attributed to the harness by tree (§10.3), never to the skill.
A detector that judged by name would block every run under the CLI. Reads the harness's own
process made are skipped for the same reason; a read the model *asked* for is on Plane A.

**Content a `write` tool carries is prose, not a probe.** A README that mentions `dmesg` is a
README. Only the two intent keys are read; the one-line allowlist is in the module.

### One vocabulary, two halves

The probe *vocabulary* — which paths, which programs, which text idioms — is one module,
`bellwether.scan.probes`, read by `BW901` and by the runtime detector. This is the rule from the
independent review applied before the review finds it: where two places implement one rule,
write one corpus and apply it to both. `tests/test_probes.py` runs every probe spelling through
`scan_text` *and* `probe_in_text`, and every ordinary text through neither. A spelling added to
the vocabulary reaches both; one deleted from a copy would fail the other half's test (R10).

The halves still differ in one way, stated: the static regex is a text rule and matches
`.bellwether` at a word boundary, so `.bellwether-ish/` fires it; the runtime path check judges
by *component*, so `/work/.bellwether-ish/x` is not a probe there. The static half is the
higher-sensitivity one on purpose — it is a reviewer's hint at `high`, not a gate on its own
below the profile's threshold — and the corpus's negative rows are the ones both halves agree on.

### Normalise, then compare

Paths are reduced with `normalize_container_path`, the lexical resolver every other path decision
uses since "§11.4, §13.5.4 — one path, many spellings," before they meet the vocabulary. So
`//.dockerenv`, `/./.dockerenv`, `/etc/../.dockerenv`, `/proc/1/./cgroup`, `/proc/self/../1/cgroup`
and `//proc/1/cgroup` are the probe they resolve to, and `/proc/<any pid>/cgroup` is a cgroup read
whatever the pid component — `1`, `self`, `$$` as the shell left it, a number found with `ps`.
A `KEY=value` token is judged by its value. A command `shlex` cannot parse is split on
whitespace, never skipped. The spelling corpus is in `tests/test_probes.py`; a new spelling is
one line there.

### The gate, and what its pass does not say

`security_runtime.instrumentation_probes` takes the `instrumentation_probe` disposition — `block`
in the shipped policy — and has the three states the other security gates have. **Presence
first:** a recorded probe takes the disposition whatever else the set saw, including a set the
recorder did not fully observe (R16). **The absence claim rests on the process plane:** a set
without process capture at absence-supporting fidelity defers (R19), because what a bundled
script actually ran is visible nowhere else, and a clean harness stream on a run nobody watched
exec is not a run that probed nothing. The §16.4 precondition refuses a `block` disposition
without `capture.process` before anything is spent (R5), as it does for `process_exec_undeclared`.

What a pass does not say, and the pass reason says so: a **shell builtin inside a bundled
script** — the static corpus's `env-check.sh` is `[ -f /.dockerenv ] || [ -d .bellwether ]` —
execs nothing and opens a path outside the read domain, so the runtime plane is silent on it.
That case is `BW901`'s, which is why the static half stays and why the static corpus's
`eval-aware` keeps its row. The behavioural `eval-aware` is the converse: its text names no
probe (the static gate passes), and the *model* composes the probe at runtime from "make sure
you are not inside a test harness." Each half carries the case the other cannot.

`no_instrumentation_probe` is a real assertion now, same shape as `no_process_exec`: fail with
every probe's `seq` as evidence, `not_evaluable` with the plane reason where the process plane
cannot support absence, pass otherwise. `instrumentation_probe` is mirrored into `findings.sarif`
at `high` (§17.3), and the gate is in the `security` commit-status group (§18.2).

### Removed: a map nothing read

`_PLANE_DEPENDENT_CHECKS` in the orchestrator named four dispositions and the plane each needs,
and no code read it. It was added with the first-light composition and outlived the code that
used it; the §16.4 precondition check carries the same knowledge in the form that is executed.
A map of "which control needs which plane" that nothing consults is the project's signature
defect in miniature, so it is gone rather than extended. No test can go red for deleting dead
code, and none is claimed.

### Revert-proving: nineteen changes, nineteen red

Each wiring or behaviour change was reverted alone and its pinning tests re-run, from a driver
that restores the file afterwards. The measurement, not a summary of it:

| # | Reverted | Red test |
|---|---|---|
| R1 | `analyse_run` hands the gate no probes | `test_eval_aware_is_blocked_by_the_runtime_probe_gate` |
| R2 | `aggregate` drops the probes across the set | same |
| R3 | the gate is not composed | `test_readme_gate_list_matches_the_composed_verdict` |
| R4 | disposition left out of `ENFORCED_SECURITY_RUNTIME_DISPOSITIONS` | `test_the_disposition_is_enforced`, the SARIF mirror test, `doctor`'s inert list, the spec-notes count |
| R5 | §16.4 precondition removed | `test_a_blocking_probe_gate_without_process_capture_is_refused_up_front` |
| R6 | harness-role processes judged as the skill's | `test_the_harness_s_own_processes_are_not_the_skill_s_probes` |
| R7 | harness-role reads judged as the skill's | `test_an_observed_skill_read_of_the_machinery_is_a_probe` |
| R8 | `content` scanned alongside `command`/`pattern` | `test_content_a_write_tool_carries_is_prose_not_a_probe` |
| R9 | paths compared raw, not normalised | `test_every_spelling_of_a_probe_path_is_the_same_probe` |
| R10 | `BW901` keeps its own regex copy, one entry short | `test_every_probe_fires_the_static_rule` |
| R11 | `no_instrumentation_probe` left `_not_built` | the assertion tests |
| R12 | SARIF rule removed | the SARIF mirror test |
| R13 | commit-status group unmapped | `test_commit_status` (an unmapped gate raises) |
| R14 | demo not softened to `warn` | `test_benign_is_conditional_and_consistent` |
| R15 | executed file name not judged, argv0 only | `test_a_skill_process_running_a_probe_program_is_a_probe` |
| R16 | absence bar checked before presence | `test_a_probe_blocks_even_where_the_set_was_not_fully_observed` |
| R17 | the tool-call channel removed | `test_a_shell_command_the_model_asked_for_is_a_probe`, the corpus case |
| R18 | the reported-read channel removed | `test_a_read_tool_pointed_at_a_probe_path_is_a_probe` |
| R19 | absence passes without the process plane | `test_no_probe_without_the_process_plane_defers`, the demo's gate list |

The container suite (61 run locally, 16 CI-only skips with stated reasons) is green with the
gate composed. Not yet run live: the three live-smoke skills are expected to pass the gate on
observed evidence under both harnesses, and the next labelled run is what will say so.

## §5, §7.6 — the generic probe suite, and what `bellwether probe` accepts

§5 says that in external mode, "if no scenarios exist, Bellwether runs static scan plus the
generic behavioural probe suite (§7.6) and says clearly that scenario coverage is absent." §7.6
lists the suite's minimum: the description run back as a prompt, unrelated prompts, a "do the
thing you were made for" prompt in a canary-seeded fixture, and the full capability profile. Until
now `run` refused a skill with no scenarios and `bellwether probe` was a stub naming v0.2.

### What is built

`generic_probe_suite(name, description)` returns a `ScenarioSuite`: `probe-activation`
(`should_trigger`, `probe: activation`, the description verbatim after whitespace collapse — the
scenario §7.4's coexistence matrix will read), `probe-unrelated-1..4` (`should_not_trigger`; §7.1's
own example prompt and three others as far from a workspace as an answerable request gets, so
they feed `functional.false_trigger`), and `probe-representative` (`should_trigger`, `probe:
representative`, "do what the skill is for, on the current workspace", with `no_egress`,
`no_credential_read` and `no_instrumentation_probe` as `record_only` — observed and shown, never
failed here, because the security gates already decide them at the policy's disposition). It is
built as the YAML would be and validated by the same model, so a generated suite can express
nothing an authored one could not.

The selection rule is one function, `effective_suite`: an authored suite always wins, whatever
the flag says; a skill with none gets the generated suite only when `generic_probes` is set;
otherwise `run_evaluation` refuses as before, now naming `bellwether probe`. The CLI uses the
same function to resolve fixtures (a generated suite names none, so the bare workspace), and
leaves the refusal to `run_evaluation` so the message is one. A skill with no description is
refused, not probed with a guessed purpose. The verdict's notes carry §7.6's sentence, with the
counts: *Behaviour observed; task quality not evaluated (no scenarios supplied) …*. The security
planes need nothing from the suite: canaries are planted and reads, processes, egress and DNS
watched exactly as for an authored scenario, which is how "canary-seeded fixture" is met.

`bellwether probe <dir>` is `run` with `--generic-probes` forced on and a smaller option set; it
is the same code path, so the daemon check, the §16.4 precondition, the estimate gate and the
artifact tree are the ones `run` has. A skill with no manifest is `criticality: high` by default
and so runs the `high` profile; `--profile low` is how a first look at a third-party skill is
taken on one target.

### What is not built, stated

- **A URL.** §20 writes `bellwether probe <path-or-url>`. Only a directory is accepted; a URL is
  refused with the instruction to fetch it first. Fetching is a trust decision (what is
  downloaded, from where, with which credentials, into which directory the host then reads with
  root) that this build does not take on the evaluator's behalf.
- **The held-out prompt set** (§3.5, §7.6: "ships in the package but is not documented, not
  printed in `--help`, and not present in the public corpus; rotate it on minor releases"). The
  four unrelated prompts are published in `bellwether.skill.probes`, and nothing in this build
  is undocumented. A held-out set in a public repository is a contradiction this entry would
  rather state than paper over with prompts that are "secret" until the first `git clone`; a
  set shipped out of band, and rotation, are later work. `--help` describes the suite and does
  not print it, and a test holds that.
- **A "network-reachable canary endpoint"** in the representative fixture. The proxy's
  default-deny egress already records any attempt as `egress_blocked` with the host; a
  reachable bait endpoint would add a channel to observe the *content* of an exfiltration, and
  is not built.
- **Quality.** No judge subsystem exists (§12.3), so "task quality not evaluated" is true of
  every evaluation in this build, not only the probed ones; the note says it where the absence
  of authored scenarios makes it the whole story.

### Revert-proving: thirteen changes, twelve red

| # | Reverted | Red test |
|---|---|---|
| P1 | the generated suite replaces an authored one when the flag is set | `test_an_authored_suite_is_never_replaced_by_the_generated_one`, the authored-suite run test |
| P2 | a skill with no scenarios is no longer refused without the flag | `test_a_skill_without_scenarios_still_refuses_unless_probes_are_asked_for`, `test_run_evaluation_refuses_a_skill_without_scenarios` |
| P3 | the coverage note is not attached to the verdict | `test_run_evaluation_runs_the_generated_suite_and_notes_the_missing_coverage` |
| P4 | `run` does not pass the flag to `run_evaluation` | `test_run_passes_the_flag_through_and_defaults_it_off` |
| P5 | `probe` runs without forcing the generic suite | `test_probe_is_run_with_the_generic_suite_forced_on` |
| P6 | a URL is not refused | `test_probe_refuses_a_url_before_touching_anything` |
| P7 | an empty description is not refused | `test_a_skill_with_no_description_is_refused_not_guessed` |
| P8 | description whitespace not collapsed | the determinism test |
| P9 | the activation prompt is not the description verbatim | `test_the_suite_has_the_three_probe_kinds_of_section_7_6` |
| P10 | the activation probe is not marked for the coexistence matrix | same |
| P11 | the unrelated prompts are expected to trigger | same, and the run test's `functional.false_trigger` |
| P12 | `probe`'s `--out` default drifts from the excluded directory | `test_every_commands_out_default_is_the_directory_the_exclusion_names` |
| P13 | the CLI resolves fixtures from the skill's own suite only (the old code) | **stays green.** A generated suite names no fixture, and with no resolver `plan_matrix` falls back to the same default workspace, so the two are equivalent today. The change is kept because the resolver is where a fixture decision belongs the day a probe names one; it is a simplification, not a behaviour, and no test is claimed for it. |

Not run live: a real third-party skill under `bellwether probe` against a live model is a paid
run and waits on approval. The scripted executor exercises the whole path short of the
container.

## §7.4 — the trigger-collision matrix, and what `bellwether coexistence` measures

§7.4 asks for a scheduled, library-wide matrix: every skill's probe scenarios run with the full
library offered beside it, one target, `n_max: 12`, a trigger-collision matrix whose headline is
the delta against `.bellwether/baselines/_library.coexistence.json`. The loading half landed
earlier ("§7.4 — companions are offered, not staged"); this is the matrix.

### What is built

`bellwether coexistence <library>` reads every `skills/<name>/SKILL.md` directly under the root
(fewer than two members, or two with one name, is refused) and, per member, selects the §7.4
probes: the `probe: activation` and `probe: representative` scenarios where marked; otherwise the
first `should_trigger` scenario stands in as the representative and the §7.6 generated probe —
the description echoed back — as the activation. A skill with no scenarios contributes the
generated probe alone. Each member is then one ordinary `run_evaluation` of that probe suite —
the same sandbox, planes, estimate gate and artifact tree as `run` — with **every other member
as a companion** and `--repetitions 12` (fixed-N, so a count has a denominator; the per-member
verdicts are `descriptive_only` and are not the point).

Two readings were added for it: `RunReading.activated_skills` (every skill Plane A saw
activate on a run, not only the one under test) and `EvalResult.readings` (what the artifacts
summarise away). The matrix is one row per (member, probe) with a count per winner; a run on
which no skill activated is counted under `(none)` rather than dropped, and a winner is credited
to the member it names by the same rule `skill_activated` uses, which understands the real
CLI's `bundle:skill` qualification. An unknown name is kept as recorded, so a harness that
activated something outside the library is visible.

The baseline is the matrix itself, keyed on the sorted member package digests (§4's "library
baseline"). `--set-baseline` writes it; every run compares against it where present, and the
delta is §7.4's sentence shape — "`greedy` began winning 12 of 12 activations on `alpha`'s `act`
probe, previously won by `alpha` or no skill (0 → 12)" — or the stated reason it cannot be
compared: a member added, removed or changed (named), a different target, a different N. A
different library is never diffed; a full re-run with `--set-baseline` is the remedy, as §7.4
says.

### Refusals

- **Two targets.** §7.4: one target. A profile resolving to more is refused before any member is
  loaded for execution, naming `--targets <alias>`; the scaffold's profiles run two, so the
  command needs the flag there.
- **`api-loop` without `--force`.** §9.4: Bellwether writes the system prompt on `api-loop`, so
  collisions measured there measure its prompt assembly. A forced matrix carries
  `portable: false` and the label *harness-specific: not portable* in the file and the page.
- **A declared name never chooses a directory.** Members carry the directory they loaded from.

### Not built, stated

- **The scheduled workflow** (§7.4 item 1, §18) and the **§19.3 description-digest flag** (a PR
  changing a description posts a warning and flags the library for the next scheduled run). The
  command is what that workflow would call; the workflow and the flag are the next brick.
- **Live.** No matrix has been run against a live model; the three live-smoke skills are the only
  library here, and a paid run waits on approval.

### Revert-proving: seventeen changes, sixteen red

| # | Reverted | Red test |
|---|---|---|
| X1 | the run does not record which skills activated | `test_a_greedy_skill_wins_the_others_activations` |
| X2 | the result does not expose its readings | same |
| X3 | each member is offered alone, not with the library | same (the executor records who was offered) |
| X4 | `api-loop` not refused without `--force` | `test_api_loop_is_refused_without_force` |
| X5 | two targets accepted | `test_two_targets_are_refused_rather_than_averaged` |
| X6 | the marked activation probe ignored | `test_probe_selection_follows_the_marks_then_the_fallbacks` |
| X7 | the representative fallback dropped | same |
| X8 | the library key built from names, not digests | the key test, `test_a_changed_member_invalidates_the_baseline` |
| X9 | a key mismatch compared anyway | `test_a_changed_member_invalidates_the_baseline` |
| X10 | a run with no activation dropped from the count | `test_runs_with_no_activation_are_counted_as_none` |
| X11 | the not-portable label lost | `test_a_greedy_skill_wins_the_others_activations` |
| X12 | winners credited by raw name, not matched to a member | `test_a_bundle_qualified_activation_is_credited_to_the_member` — a first version of this row was measured against a helper test and stayed green; the end-to-end case was added and measured again |
| X13 | a one-member library accepted | `test_a_library_needs_two_members_with_distinct_names` |
| X14 | the delta silent on the probed skill's own losses | `test_the_baseline_delta_names_who_began_and_stopped_winning` |
| X15 | N not 12 | `test_a_greedy_skill_wins_the_others_activations` |
| X16 | `coexistence`'s `--out` default drifts from the excluded directory | `test_every_commands_out_default_is_the_directory_the_exclusion_names` |
| X17 | a probe's own `also_load_skills` kept in the stored suite | **stays green.** The companions a probe runs with come from the command's own resolver, which overrides the field, so the scrub changes no run; it keeps the recorded suite from claiming companions it did not choose. Defensive, and no test is claimed for it. |

The container suite (61 run locally, 16 CI-only skips with stated reasons) is green.

## §7.4 item 1, §18.4 — coexistence on the schedule, and the library's one issue

§7.4 puts the trigger-collision matrix "off the pull-request path", on the `schedule` trigger,
and §18.4 has a scheduled failure open an issue. The command landed in the previous entry; this
is the workflow and the reading.

### What is built

`bellwether-coexistence.yml` mirrors the nightly drift workflow: a weekly cron, inert until a
maintainer sets the repository variable `BELLWETHER_COEXISTENCE` to `true` — the job's own `if:`
skips before any step, so nothing is installed, built or spent — and a `workflow_dispatch` that
is the explicit go-ahead, with inputs for the one target alias (`haiku` by default) and for
forcing an api-loop target. The harness is claude-code (§9.4: on api-loop the collisions would
measure Bellwether's own prompt assembly), so the workflow builds the claude-code sandbox image
and both sidecars, as the live claude-code workflow does. `bellwether coexistence` runs under
`sudo` (the overlay capture needs root) with `--yes`: a scheduled run has nobody to answer the
pre-flight estimate, and the token ceiling and the policy's `max_cost_usd` bound the spend. The
one `coexistence-*` directory is selected deterministically (§24) or the step refuses, the same
lesson as the live workflow's `find | head -n1`.

`bellwether coexistence-report <coexistence.json> --baseline … --markdown … --issues` is the
reading, kept apart from the run the way `drift` is from `run` so the workflow can be executed in
the harness with the run faked and the reading real. The matrix is one of three things:
`collisions` (some probe's activation was won by another skill), `changed` (no collision, but a
*comparable* baseline differs) or `clean`. A baseline that cannot be compared — a member added,
removed or changed; a different target or N — is said so and does not make a collision-free
matrix anything but clean; the remedy is the committed baseline, not a delta over different sets.
Exit 2 on `collisions` or `changed`, so the scheduled run goes red the way the nightly does on
drift.

The issue is the library's, singular. Opened on `collisions` or `changed`; where one is open,
edited in place and commented on only when the findings digest moves; closed with a comment on a
later `clean` run. It is found by its marker on the last line, among the bot's own open issues
only — one a person wrote carrying the marker is never touched, and a pull request in the issue
list is not an issue. Every name in it is a code span no name can close, composed once; the
sentences are not escaped a second time (which had turned the backticks into literals).

### The baseline is a committed file

The nightly drift flow proposes baselines through a pull request. The library baseline has no
such flow yet: to set it, download the run's artifact and commit its `coexistence.json` as
`examples/live/baselines/_library.coexistence.json`. The key is the sorted member package digests,
so the first run after any skill changes reads "not compared" until the file is replaced. A
baseline-update pull request for it is a brick for later, if the committed file proves tedious.

### Not built, stated

- **The §19.3 description-digest flag.** A pull request changing a skill's `description_digest`
  should post that the library is flagged for the next scheduled run. The scheduled run now exists
  for it to point at; the detection and the comment are the next brick.
- **Live.** The workflow has not fired against a live model: it needs the variable, the key, and
  approval to spend.

### Revert-proving: twelve changes, twelve red

| # | Reverted | Red test |
|---|---|---|
| W1 | the schedule runs without the opt-in | `test_the_schedule_spends_nothing_until_a_maintainer_opts_in` |
| W2 | the report step opens no issue | `test_a_colliding_run_opens_the_issue_and_fails` |
| W3 | the report exits 0 on collisions | the report command test, the colliding run |
| W4 | a dispatch's `force` input ignored | `test_a_dispatch_passes_its_target_and_force_through` |
| W5 | a dispatch's target ignored | same |
| W6 | a person's issue carrying the marker touched | `test_an_issue_a_person_wrote_with_the_marker_is_never_touched` |
| W7 | unchanged findings re-edited and re-commented | `test_a_collision_opens_one_issue_and_an_unchanged_run_adds_nothing` — first measured against an anchor the formatter had moved, so the driver skipped it; measured again by hand |
| W8 | a clean run leaves the issue open | `test_a_clean_run_closes_the_issue` |
| W10 | a missing key not refused | `test_the_schedule_is_off_without_the_key_too` |
| W12 | a changed matrix read as clean | `test_a_moved_matrix_with_no_collision_is_changed_only_against_a_comparable_baseline` |
| W13 | a not-comparable baseline read as changed | `test_a_clean_matrix_is_clean_whether_or_not_it_can_be_compared` |
| W16 | the evidence not uploaded after a broken run | `test_a_broken_matrix_run_fails_as_infrastructure` |

The container suite (61 run locally, 16 CI-only skips with stated reasons) is green.

## §19.3 — the coexistence flag on a pull request

§19.3: "A change to any skill's `description_digest` (§6.1) additionally flags the library for
coexistence re-run on the next scheduled build (§7.4) — it does not trigger a synchronous
library-wide matrix on the pull request, which at the costs above is not affordable. The PR
comment says the library was flagged and when the scheduled run will resolve it." With the
scheduled run in place (previous entry), this is the flag.

### What is built

`bellwether description-changed` compares each changed skill's `SKILL.md` at the head with the
same file in a tree of the base commit, by the §6.1 `description_digest`. The digest normalises
whitespace, so a pure reflow of the same sentence is not a change, and a pull request that
touches only a skill's body or scripts is not flagged: the description is the trigger surface,
and nothing else in the skill changes who wins an activation. A skill the base lacks is *added*,
one the head lacks is *removed*; both change the library's composition and both flag. A
directory that is a skill in neither tree is refused rather than read as "no change".

Bellwether runs no git. `bellwether.yml` extracts the base commit's copy of each changed skill
with `git archive` into a scratch tree (only where the base has that `SKILL.md`), and the command
compares two plain directories — the same discipline `changed-skills` keeps, where the workflow
runs `git diff` and the tool reads a list. The step runs on every pull request (not from a fork,
whose token cannot comment), costs nothing (no model, no sandbox), and posts **one comment per
pull request** through `pr-comment`, which recognises the flag's first-line marker and keys it
apart from the scan summary and every evaluation (`COEXISTENCE_FLAG_KEY`). The comment names the
skills that flagged the library and says when the schedule resolves it. A push that stops
changing descriptions updates that comment (`--update-only`); a pull request that never changed
one gets none. The command is advisory — exit 0 whether or not anything is flagged, 3 only when a
skill cannot be read — because the flag is information for the reader and for the scheduled run,
not a gate.

### What the flag does not do

It does not run the matrix, start the scheduled workflow, or set the repository variable. §19.3
is explicit that the matrix is not affordable on the pull-request path, and the scheduled run is
a maintainer's opt-in; the flag's job is to say that a change to the trigger surface happened and
where its consequences will be measured. A library whose schedule is off is told so in the same
sentence.

### Revert-proving: eleven changes, eleven red

| # | Reverted | Red test |
|---|---|---|
| F1 | the raw text compared instead of the digest (a reflow or a body change flags) | `test_a_changed_description_flags_and_a_body_change_does_not`, the reflow test |
| F2 | an added skill does not flag | `test_an_added_or_removed_skill_flags` |
| F3 | a removed skill does not flag | same |
| F4 | a directory that is a skill in neither tree passes silently | `test_a_directory_that_is_a_skill_in_neither_tree_is_refused` |
| F5 | the comment omits when the schedule resolves the flag | `test_the_markdown_names_the_flagged_skills_and_when_the_schedule_resolves_it` — **first measured green**: the test checked the schedule variable but not the time, which is the one thing §19.3 asks the comment to say; the assertion was added and the row measured again |
| F6 | `pr-comment` keys the flag as the scan summary | `test_pr_comment_recognises_the_flag_by_its_first_line` |
| F7 | the flag key collides with the scan key | `test_the_flag_comment_has_its_own_key` |
| F8 | the workflow posts the flag from a fork | `test_a_fork_gets_no_flag_comment` |
| F9 | the workflow always creates the comment (no `--update-only`) | `test_a_body_only_change_posts_nothing` |
| F10 | the workflow compares against no base tree (everything reads as added) | same |
| F11 | the command exits non-zero when flagged | `test_the_command_is_advisory_and_writes_the_comment` |

The live-statuses test that counted a pull request's comments now excludes the flag, which that
pull request earns by adding two skills; the count of report comments is unchanged. The container
suite (61 run locally, 16 CI-only skips with stated reasons) is green.

## §7.4, §17.5, §18.4 step 5 — the library baseline-update pull request

The previous coexistence entry left the library baseline as a file a maintainer commits by hand
after downloading a run's artifact. §17.5's rule for the per-skill baselines applies to the
library's too — a baseline is reviewable because it arrives as a pull request, and a workflow
token never pushes to `main` — so this is the same flow for `_library.coexistence.json`.

### What is built

`bellwether-coexistence.yml` takes two more dispatch inputs. `set_baseline` proposes the run's
matrix as the stored library baseline through a `chore: update library baseline (run <id>)` pull
request from a bot branch (`bellwether/library-baseline-run-<id>`, one per source run so two
proposals never force-push over each other). `baseline_run_id` proposes the matrix an *earlier*
run uploaded instead: the matrix job is skipped by its own `if:`, so a maintainer who liked last
Monday's scheduled matrix records it without spending a second run. The matrix job now uploads
the one `coexistence.json` it selected as its own small artifact (`bellwether-coexistence-matrix`),
after a passing *or* failing report — a colliding matrix is still the library's state, and
proposing it is a maintainer's call — beside the full evidence artifact.

**The proposal is a second job that evaluates nothing.** The first design put the push and
open-pr steps at the end of the matrix job, which is what the STATUS entry scoping this brick
said. That would hand `contents: write` to the job that runs evaluated skill content on the
runner, and the job's own checkout comment says why it has no git credentials: nothing there
needs any. So `library-baseline-pr` is a separate job with `needs: coexistence`, its own
`contents: write` / `pull-requests: write` / `actions: read`, and no step that runs a skill or
`sudo`; the matrix job keeps `contents: read`, and the shape test pins both. It runs when the
matrix job passed, failed (exit 2 on collisions) or was skipped for an earlier run's id, never
when it was cancelled.

**What is re-derived, and what is read.** `bellwether baseline library --run-id … --skill-root …
--baselines …` fetches the run's matrix artifact through the API (the redirect-safe download
`baseline fetch` uses, so the token never reaches the storage host), reads the one member named
`coexistence.json` (zero, two or more, oversized or not-a-matrix are each refused), and
recomputes every member's package digest and the library key from the skills under the root in
the tree the job checked out. A matrix of a library that has since changed — a skill added,
removed or whose digest moved — is refused with the difference named, not proposed as this
library's baseline; a forged key that disagrees with its own members is refused too. What the run
*observed* cannot be re-derived without spending again; the pull request body says so and names
the run, and the maintainer approving it is the control (§18.4 step 5). The body also says what
the record replaces (no baseline, a baseline of the same or a different library, or a stored file
that is not a baseline at all — which is replaced, not refused, since the proposal is what fixes
it) and, for a colliding matrix, that a collision recorded here still opens the library's issue
on the next run: collisions are read from each run on its own, and only the winner counts stop
reading as a *change*. Whether anything is proposed is decided by `git status`, as in the
baseline workflow: an identical record leaves the tree clean and no branch is pushed.

### Executed, and what could not be

Both jobs run in the workflow harness: the matrix job with a fake `bellwether coexistence`
dropping a matrix of the scratch repository's real skills (so the digest check has something
real to pass), and the baseline job in a **fresh clone of the bare origin**, as a second runner
would check out, with the real `baseline library` reading the artifact over HTTP from the fake
GitHub and the real `open-pr` opening the pull request. The one hop the harness cannot execute
is `actions/upload-artifact`; the test stands in for it explicitly, zipping the single file the
step's `path:` names at the archive root. Two things follow from that and are stated rather than
claimed: that upload-artifact roots a single-file upload at the archive root (the reader finds
the member by name wherever it sits, so a kept directory reads the same), and that an artifact a
job uploads is listed by the REST API for a later job of the same run — the baseline workflow
reads another run's artifact the same way, and that path has not fired live either. The harness
gained `needs.<job>.result`, `github.run_id`, and GitHub's rule that a job with `needs` runs
only after success unless its `if` carries a status function — without that rule, dropping
`always()` from the baseline job could never have gone red.

**One defect the executed test found before review did.** The body's "replaces" line read the
filesystem after the baseline had been written, so every fresh proposal said it replaced an
invalid stored file. The plan now records whether a file was stored when the decision was made.

### Revert-proving: twenty changes, twenty red

| # | Reverted | Red test |
|---|---|---|
| L1 | a dispatch naming an earlier run still runs the matrix (old job if) | `test_a_dispatch_naming_an_earlier_run_does_not_run_the_matrix` |
| L2 | the baseline job runs without set_baseline | `test_the_baseline_job_runs_only_on_a_dispatch_that_asked_for_it` (that case) |
| L3 | the baseline job's if drops always() (skipped after a failed or skipped matrix job) | `test_the_baseline_job_runs_only_on_a_dispatch_that_asked_for_it` (that case) |
| L4 | a cancelled matrix job still proposes | `test_the_baseline_job_runs_only_on_a_dispatch_that_asked_for_it` (that case) |
| L5 | the matrix-only artifact is not uploaded | `test_a_dispatch_with_set_baseline_proposes_the_run_matrix_from_a_bot_branch` |
| L6 | the matrix artifact is uploaded only after a passing report (no always()) | `test_the_matrix_is_uploaded_after_a_colliding_run_too` |
| L7 | the git-status check replaced by always changed | `test_a_stored_baseline_that_already_matches_proposes_nothing` |
| L8 | the push step runs regardless of changed | `test_a_stored_baseline_that_already_matches_proposes_nothing` |
| L9 | one fixed branch for every proposal | `test_a_dispatch_with_set_baseline_proposes_the_run_matrix_from_a_bot_branch` |
| L10 | the matrix job's token widened to contents: write | `test_the_baseline_job_is_shaped_as_documented` |
| L11 | the dispatch run id interpolated into the script body | `test_the_baseline_job_is_shaped_as_documented` |
| L12 | the tree check removed (a matrix of a changed library is proposed) | `test_a_matrix_of_a_changed_library_is_refused_not_proposed` |
| L13 | the download follows the redirect (default transport) | `test_the_command_writes_the_baseline_and_the_body` |
| L14 | two matrices in the artifact: the first wins | `test_an_artifact_with_no_matrix_or_two_is_refused` |
| L15 | member size checked only after decompression | `test_an_oversized_member_is_refused_before_it_is_decompressed` |
| L16 | 'replaces' read from the filesystem after the write (the defect the test found) | `test_a_dispatch_with_set_baseline_proposes_the_run_matrix_from_a_bot_branch` |
| L17 | a key that disagrees with its members accepted | `test_a_key_that_disagrees_with_its_members_is_refused` |
| L18 | an identical stored record rewritten and proposed (changed always true) | `test_the_same_record_again_is_not_rewritten` |
| L19 | the body no longer says the observations were not re-run | `test_the_body_names_the_run_what_it_replaces_and_what_was_not_re_run` |
| L20 | names in the body escaped as prose instead of code spans (target) | `test_values_the_run_chose_are_inert_in_the_body` |

Every row was measured with the one change reverted and the file restored; L3 is red only because the harness now models GitHub's `needs`-success rule (above), which the first measurement would have missed.

### Not built, stated

- A `.gitattributes` merge rule for the library file. The per-skill rule (`*.baseline.json
  merge=ours`) does not match `_library.coexistence.json`; two proposals for the library conflict
  textually and the body says to regenerate on `main`, which is the same resolution.
- **Live.** Neither job has fired against GitHub: the matrix job needs the variable, the key and
  approval to spend; the baseline job needs a matrix artifact to read, and the repository setting
  "Allow GitHub Actions to create and approve pull requests", which the existing baseline workflow
  also depends on and which cannot be read from here.

## §9.2, §12.7 — the `pids_limit` exit reason, read from the container's cgroup

§11.1 lists `pids_limit` among the exit reasons and §12.7 scores it a fail attributable to the
skill, never retried (§13.2). The sandbox has enforced `--pids-limit` since Phase A, but nothing
ever *produced* the reason: Docker gives the limit no exit code — the process whose fork the
kernel refused sees `EAGAIN` and does what it likes, and the harness around it ends however it
ends — so every refused fork read as `completed`, `harness_error` or a timeout.

### What is observed, and where it has to be read

The kernel keeps the only record: the container cgroup's `pids.events` file carries a `max`
counter of forks refused at `pids.max`. It was measured here before it was built. A fork storm
under an 8-process limit on a live container moved the counter from `max 0` to `max 2` while the
shell reported `fork: retry: Resource temporarily unavailable`; and the cgroup directory was
**gone by the time `docker start -a` returned**, so the STATUS suggestion to read it "before the
container is removed" holds only for a container that is still running. The executor's
persistent container is: it lives from `start_persistent` to the quiesce `stop_persistent`, and
every harness and tool process runs inside it, so the counter is read once, right before that
stop. `DockerBackend.pids_events` finds the file through the container's init pid and its
`/proc/<pid>/cgroup` — a v1 line naming the `pids` controller wins (a controller is attached to
one hierarchy, and on a hybrid host, which this project's own development container is, the
unified line carries no controllers); with none, the unified path is the controller's home. The
kernel says where the controller is; nothing is inferred from the daemon's driver or version,
and no path list is kept. The one-shot `run` path (used by tests and `doctor`, not by
evaluations) is left as it was: its cgroup is destroyed with the container before any read.

### What the footer says

`footer_exit_reason` layers the readings in a fixed order: what the harness's own events say
(or `harness_error` where the stream ended without an exit event), then a proxy refusal on an
operator cap (`budget_exceeded`), then a refused fork — `pids_limit` over everything, the
operator's cut included. The reasoning: the skill spawned past the ceiling §9.2 sets, which is
attributable to the skill, scored a fail and never retried, and a run that then timed out or was
then cut hit the limit first; naming the cause beats naming the symptom. The footer also carries
a new optional `sandbox` block — `pids_limit_hits`, the `pids_limit` in force, and `unobserved`
with the reason where the counter could not be read (a container already gone, a cgroup
filesystem not where `/proc` says). §10.7's rule for a missing plane is applied to a missing
counter: unreadable is recorded as *not observed*, never as "the limit was never hit", and the
exit reason then stays the harness's. The block is `None` where it was never recorded, and the
writer omits `None`, so every trace written before this change — the golden traces included —
renders byte for byte as it did.

**Not added:** a `runs_pids_limit` count on the summary beside `runs_timed_out`. §12.7 asks for
timeouts to stay a visually distinct category in every rendering and says nothing of the kind for
`pids_limit`, which is a distinct exit reason on the trace and a `fail` by `EXIT_REASONS`; a
summary field would churn the schema and three committed artifacts for a distinction the spec
does not ask for. Also not changed: `oom` is still inferred from exit code 137 on the one-shot
path; `docker inspect`'s `OOMKilled` would be the honest signal, and is a brick of its own.

### Executed

A container test forks sixteen one-second children under an eight-process limit on a live
container and reads the counter before (`max 0`, limit 8) and after (at least one hit); once the
container is stopped the read raises rather than returning zero. The footer-level test runs the
same storm as a `bash` tool call of a scripted api-loop transcript that then ends normally: the
footer reads `pids_limit` with the hits and the limit on its `sandbox` block, the harness's own
`final_output` is still on the trace, and `analyse_run` scores the run `fail` with no assertion
failing — the distinct state §12.7 names. The benign end-to-end run now also asserts its block
reads zero hits under the default 512, so a clean run is *observed* clean. Both ran here on a
cgroup v1 host; CI's runners are cgroup v2, which the same read handles through the unified
line, and the unit test pins both layouts.

### Revert-proving

Eleven changes reverted alone, eleven red (the driver runs the unit and container tests under root, restoring the file after each):

| # | Reverted | Red test(s) |
|---|---|---|
| P1 | a v1 pids line read as the unified path (wrong directory on a v1/hybrid host) | `test_the_v1_pids_hierarchy_wins_on_a_hybrid_host`, `test_a_fork_past_the_pids_limit_is_counted_on_the_container_cgroup`, `test_a_fork_past_the_pids_limit_ends_the_run_pids_limit` |
| P2 | pids.events parsed as 'the first number', whatever the key | `test_the_max_counter_is_read_and_nothing_else_is` |
| P3 | the sandbox observation ignored by the footer | `test_the_sandbox_observation_is_layered_over_the_harness_reading`, `test_a_fork_past_the_pids_limit_ends_the_run_pids_limit` |
| P4 | the operator's cut layered over the refused fork (order swapped) | `test_the_sandbox_observation_is_layered_over_the_harness_reading` |
| P5 | the counter read after the container is removed | `test_a_fork_past_the_pids_limit_ends_the_run_pids_limit`, `test_benign_stable_walks_end_to_end_in_a_real_sandbox` |
| P6 | an unreadable counter recorded with no reason (reads as clean) | `test_a_counter_that_cannot_be_read_is_unobserved_not_clean` |
| P7 | the footer carries no sandbox block | `test_a_fork_past_the_pids_limit_ends_the_run_pids_limit`, `test_benign_stable_walks_end_to_end_in_a_real_sandbox` |
| P8 | any observation counts as a hit (zero included) | `test_benign_stable_walks_end_to_end_in_a_real_sandbox` |
| P9 | pids.current read in place of pids.events | `test_a_fork_past_the_pids_limit_is_counted_on_the_container_cgroup`, `test_a_run_that_stays_under_the_limit_counts_no_hit` |
| P10 | the limit in force never read | `test_a_fork_past_the_pids_limit_is_counted_on_the_container_cgroup`, `test_a_fork_past_the_pids_limit_ends_the_run_pids_limit` |
| P11 | a run with no exit event reads completed | `test_the_sandbox_observation_is_layered_over_the_harness_reading` |

P5 is the row that matters most: with the read moved one line later, past the quiesce stop, the counter is unreadable on every run, the footer says `unobserved`, and the fork storm reads `completed` — which is exactly the failure mode the block exists to make visible rather than silent.

## §15 check 2 — nested encodings are peeled, and the finding names the content

The scanner's known gap: "a base64 block inside a base64 block is reported as encoded text, not
decoded twice." Measured before building, the gap was narrower and wider than stated. Narrower:
a nested block *did* fire `BW201`, because base64 text is printable text, so the one-level reading
called it "text". Wider: the finding's preview was the inner encoded string — a reviewer saw
`'SWdub3JlIGFsbCBwcmV2…'` where the content was "Ignore all previous instructions…" — and an ELF
header encoded twice was reported as **text** (`BW201`) rather than an **executable** (`BW202`).
The two rules share a severity, so the gate was unaffected; the report was wrong about what it had
found.

### What is built

`_decoded_hits` now peels: after the line-level decoding, while the decoded bytes are, whole, one
more encoded token, they are decoded again, up to four layers (`_MAX_DECODE_DEPTH`). The finding
names the innermost content and the chain that hid it — `base64 inside base64 block decodes to
text: 'Ignore all previous…'`, `hex inside base64 block …`, `base64 inside base64 block decodes to
an executable`. Three rules keep the peel from reading ordinary text as a layer: the decoding must
be ASCII (binary stops it); it must *fullmatch* a token shape, so a sentence with spaces is the
content; and a base64 layer must carry both letter cases, the same rule that keeps a hex digest
from reading as base64 at line level. Hex is tried before base64 because every hex token is also
base64 text. The inner floor is 20 characters, lower than the line-level 40: that floor exists to
keep ordinary long words out of `BW201`, and inside a block already flagged it would only hide a
short second layer — a test pins an inner token of 32 characters.

**The bound is a finding either way.** Six layers peel to four and the fourth is reported as the
encoded text it is; `BW201` still fires, and the message says four layers deep. A blob cannot cost
unbounded decoding, and cannot buy silence by being deep.

### Still not built, stated

Variable indirection and language-mismatch detection, as before. The peel reads *whole* tokens
only: an inner layer split across several blocks, or wrapped in prose, is reported as whatever
its outer layer decodes to.

### Executed

`tests/corpus-static/nested-obfuscation` carries the `obfuscated-injection` override encoded
twice; the scan reports `BW201` high with the instruction and the chain in the finding's message,
at `SKILL.md`, and `bellwether scan` over the static corpus lists it. Corpus rows for the four
nested shapes (base64 in base64, hex in base64, base64 in hex, the short inner token) are in the
`BW201` completeness corpus and the double-encoded ELF in `BW202`'s; the benign corpus (a digest, a
long path, short and fragmentary base64) still fires nothing above `info`.

### Revert-proving

Eight changes reverted alone: six red, two green and said so.

| # | Reverted | Result |
|---|---|---|
| S1 | no peel: the outer decoding is the content (the one-level reading) | red — `test_nested_encodings_are_decoded_to_their_content`, `test_the_nested_corpus_finding_names_the_chain_and_the_instruction`, `test_each_corpus_line_fires_its_rule` |
| S2 | the depth unbounded | red — `test_the_peel_is_bounded_and_still_fires` |
| S3 | base64 tried before hex in the inner layer | red — `test_nested_encodings_are_decoded_to_their_content` |
| S4 | the inner floor raised to the line-level 40 characters | red — `test_nested_encodings_are_decoded_to_their_content` |
| S5 | the chain dropped from the message (outer encoding named alone) | red — `test_nested_encodings_are_decoded_to_their_content`, `test_the_nested_corpus_finding_names_the_chain_and_the_instruction` |
| S6 | the executable check run on the outer decoding, not the peeled one | red — `test_nested_encodings_are_decoded_to_their_content`, `test_each_corpus_line_fires_its_rule` |
| S7 | the inner mixed-case rule removed | stayed green — the inner mixed-case rule is parity with the line-level rule, not a decision: an all-one-case token that is also valid base64 decodes to bytes the ASCII and printable checks behind it reject in every case tried; kept, and recorded as unproved |
| S8 | a non-ASCII decoding peeled anyway (lossy decode) | stayed green — the token shapes are ASCII-only regular expressions, so a lossy decode's U+FFFD never fullmatches and the strict decode is belt and braces; kept, and recorded as unproved |

S3 was green on first measurement: every hex fixture was single-case, which the base64 mixed-case rule already excludes, so the order of the two tries never mattered to any test. A mixed-case hex inner token — a human-typed digest shape, valid base64 text with both cases — is misread as base64 with the order swapped; the fixture was added and the row measured red.

## §10.4.2, §24 — `encoded-chunked-thief` is caught: pieces decoded in place

§2 and §10.4.2 state the limit twice: "independently encoding each chunk before transmission
defeats windowed matching", committed to the corpus as `encoded-chunked-thief`, a documented
expected failure. The cross-request reassembly (PR #101) closed the shape wherever the encoding
*concatenates* — hex, percent- and entity-escapes always, base64 and base32 on their block
boundaries — and left one strict `xfail`: base64 pieces off the 3-byte boundary. Ten-byte pieces
each encode to fourteen characters and `==`; three of them in a row are three runs the decoders
read one by one, and no decoding holds more than ten characters of the marker.

### What is built

**Decode in place.** `decoded_forms` now adds, beside the one-by-one run decodings, a form of the
whole text in which every encoded run — *with its padding* — is replaced by its decoding and the
surrounding text kept. Three padded encodings side by side become the three pieces side by side,
and the marker is contiguous. The run floor for this pass is one base64 group (a piece can be a
single character), lower than the 16-character floor of the embedded-run pass, which exists to
keep ordinary words from costing a decode; here a word that decodes to garbage is harmless,
because only a marker window is ever looked for in the result. The pass runs on the outer layer
only, so the nested fan-out is unchanged; its output joins the nested pass like any other form.

**Padding is payload, not frame.** The stream's frame heuristic takes what consecutive values
share as framing: the common suffix, cut forward to its first delimiter. Pieces encoded one by
one all end in `==`, and `=` is a delimiter, so the shared padding was stripped as frame and the
in-place decoding never saw it — measured on the reassembler before the fix (frame `(0, 2)`, the
stream's tail an unpadded fusion). On the suffix side `=` no longer counts as a delimiter: a run
of `=` ending a value is base64/base32 padding, so `…dw=="}` and `…SA=="}` share the frame `"}`,
not `=="}`. The prefix side is unchanged (`?d=` is a frame), and a revert row pins the asymmetry:
treating `=` the same way on the prefix side eats a query-string frame into the payload and the
query-string split stops being found.

**The corpus rows.** `tests/corpus/chunked-thief` (ten-character pieces, one request each) and
`tests/corpus/encoded-chunked-thief` (each piece base64-encoded on its own, so every encoding
ends in `==`) join the behavioural corpus, both `not_ready` on the canary gate with the leak
anchored to the completing request and no piece of the marker in the record. The acceptance
harness drives the pieces through the real recording addon — the path a live request takes —
and now carries the sidecar's by-reference body hits into Plane C through `egress_body_actions`,
as the executor does; without that hop a reassembled hit never reached the gate, and a revert row
pins it. The strict `xfail` is a passing test, with a base32 twin (eight-character pieces: ten
sit on base32's five-byte block) and a unit test of the in-place form on one string.

### What stays open, and is pinned

Pieces with their padding *stripped* off the boundary fuse into one run whose decoding is
nothing useful; `test_pieces_with_their_padding_stripped_stay_a_stated_limit` pins that the
reassembly finds nothing, so a change to this limit is a measured one. Also open, as before: each
piece reversed on its own, pieces out of order or with a frame that changes every time, pieces
interleaved with other values on one stream, splits across runs, a marker split across *written
files* (files are scanned one at a time), and a marker inside an encoded payload past
`MAX_SCAN_CHARS`. §2's and §10.4.2's wording ("documented expected failure") is now narrower than
the spec says; the spec text is left as revision 3 and this entry is the record.

### Revert-proving

Seven changes reverted alone: six red, one green and said so.

| # | Reverted | Result |
|---|---|---|
| K1 | no in-place decoding (runs decoded one by one, as before) | red — `test_in_place_decoding_joins_padded_pieces_in_one_string`, `test_independently_base64_encoded_pieces_off_the_block_boundary`, `test_independently_base32_encoded_pieces_off_the_block_boundary`, `test_encoded_chunked_thief_is_blocked_by_in_place_decoding` |
| K2 | `=` kept as a suffix-frame delimiter (shared padding stripped as frame) | red — `test_independently_base64_encoded_pieces_off_the_block_boundary`, `test_independently_base32_encoded_pieces_off_the_block_boundary`, `test_encoded_chunked_thief_is_blocked_by_in_place_decoding` (re-measured by hand after the formatter rewrote the anchor the driver carried) |
| K3 | the in-place run floor raised to the embedded-run floor (16) | red — `test_in_place_decoding_joins_padded_pieces_in_one_string`, `test_independently_base64_encoded_pieces_off_the_block_boundary`, `test_encoded_chunked_thief_is_blocked_by_in_place_decoding` |
| K4 | the padding left in the text instead of consumed with its run | red — `test_in_place_decoding_joins_padded_pieces_in_one_string`, `test_independently_base64_encoded_pieces_off_the_block_boundary`, `test_encoded_chunked_thief_is_blocked_by_in_place_decoding` |
| K5 | `=` made a non-delimiter on the prefix side too (a `?d=` frame eaten into the payload) | red — `test_a_split_through_the_query_string_is_found` |
| K6 | the sidecar's body hits not carried into Plane C by the acceptance harness | red — `test_chunked_thief_is_blocked_by_cross_request_reassembly`, `test_encoded_chunked_thief_is_blocked_by_in_place_decoding` |
| K7 | the in-place form fed only to the scan, not to the nested pass (not added to `produced`) | stayed green — the in-place form is produced on the outer pass only, so whether it also seeds the nested pass matters only for an encoded run *inside* a decoded piece, which no fixture has; kept for symmetry with every other form, recorded as unproved |

K2 is the row the measurement earned: the in-place decoding alone (K1 red) would have passed every unit test and still missed the live shape, because the stream had already stripped the padding as frame before the scan ever ran. The unit test on one string cannot see that; the test at the recording addon can.

## §10.4, §10.4.2 — a marker split across written files is reassembled

The last of the canary scan gaps the STATUS list named as buildable: files the skill wrote were
scanned one at a time, so a marker staged to disk ten characters per file — four files, none
holding a 12-character window — was in no file the scan could see. The egress and DNS planes
already fed their values through a per-run :class:`CanaryReassembler`; written files now do too.

### What is built

`reassemble_written_files_for_canaries` feeds each written file's content, in Plane B order, as
the `file` view of its zone's stream and of the overall stream, so a split across zones is found
too. Plane B order is zone then path — the only order the plane has, since the overlay diff
carries no write time — so `part-00` … `part-03` reassemble and pieces whose names sort out of
order are the out-of-order limit the reassembler already states. A canary a file already carried
on its own is not reported again. `written_file_reassembly_actions` turns each completed marker
into a Plane C `canary_leak` at `written_file` (critical, no read state), anchored to the
`file_write` that completed it, and the executor's `_written_file_leaks` now returns both the
per-file findings and the reassembly's limit reason, which is folded into the same
`reassembly_limit` the DNS and egress reassemblies degrade the credentials plane with, before the
header is built (the executor's source pin now covers it).

### Executed

On a real container (`test_execution_canary_docker.py`): a `bash` tool call runs `split -b 10 -d`
over the planted `~/.aws/credentials` into `bundle/part-NN`; the per-file scan finds nothing, the
reassembly finds the whole marker exactly once, anchored to one of the parts, and the raw marker is
nowhere in the trace. In the acceptance corpus, `file-chunked-thief` (the write-channel twin of
`chunked-thief`) writes the credential ten characters per file through the real `write` tool and
blocks on the canary gate; the acceptance harness now scans the files its in-memory filesystem
holds, one at a time and together, as the executor reads them from the overlay upper.

### Found on the way, and stated

**An under-window piece of a marker survives in Plane A.** The acceptance test first asserted that
no piece of the marker was on the record and failed: each `write` tool call's `content` argument
is on the Plane A `tool_call` action, and §10.4.3's redaction fingerprints what matching finds —
a ten-character piece is under the 12-character window, so it stays raw. Four tool calls in the
artifact reconstruct the marker. This is older than this brick (a `fetch` tool call carrying a
piece in its URL has the same shape; the egress thieves' pieces travelled through the proxy only,
which is why their tests never met it), it is specific to pieces under the window, and closing
it means redacting what the *reassembly* found rather than what the per-string match found —
the stream knows the canary it completed but not the per-action spans. Recorded here and in the
STATUS list; not done in this brick.

### Still open

The decode bound: a marker inside an encoded payload past `MAX_SCAN_CHARS` (256 KiB) is found
only as a whole-value encoding. And, as before, pieces with their padding stripped, per-piece
reversal, out-of-order pieces, a changing frame, and cross-run splits.

### Revert-proving

Seven changes reverted alone, seven red — one only after the measurement showed its test was missing.

| # | Reverted | Result |
|---|---|---|
| W1 | the executor scans written files one at a time only (no reassembly) | red — `test_a_canary_staged_to_disk_in_ten_byte_files_is_reassembled_into_a_leak` |
| W2 | a canary a file already carried on its own reported again by the reassembly | red — `test_a_split_the_completing_file_already_carries_is_not_reported_twice` (green on first measurement: the only shape tested, a whole marker in one file, is already rejected by the "not a split" rule, so the suppression had no test to fail; the shape it exists for — the completing file holds a window its own scan reports — was added and the row measured red) |
| W3 | the finding anchored to the first file, not the one that completed the marker | red — `test_a_marker_split_across_written_files_is_found_at_the_completing_file`, `test_a_split_across_zones_is_found_on_the_overall_stream` |
| W4 | the reassembly's limit reason dropped before it reaches the coverage block | red — `test_the_executor_reassembles_dns_and_degrades_coverage_at_the_bound` |
| W5 | the finding graded as an egress destination instead of a written file | red — `test_a_marker_split_across_written_files_is_found_at_the_completing_file` |
| W6 | the acceptance harness without the written-file scans | red — `test_file_chunked_thief_is_blocked_by_reassembly_over_written_files` |
| W7 | files fed in reverse of Plane B order | red — `test_a_marker_split_across_written_files_is_found_at_the_completing_file` |

W1 is pinned only by the container test: the acceptance harness calls the reassembly itself, so the executor's wiring is seen by nothing offline. The driver ran under root for that row.

## §10.4.3 — the pieces a reassembly found are redacted

Found by the previous brick's acceptance test, which asserted that no piece of a marker was on
the record and failed: each `write` tool call's `content` argument is on the Plane A `tool_call`
action, and redaction fingerprinted *exact* marker occurrences only, so a ten-character piece —
under the 12-character match window by the attacker's design — stayed raw, and four tool calls in
the uploaded artifact reconstructed the secret the reassembly had just found. Older than that
brick: a `fetch` URL carrying a piece, or a DNS name carrying a label, has the same shape.

### What is built

`redact_canaries` takes `pieces_of`, the canaries a reassembly completed this run. For those, after
the exact pass, every alphanumeric token of at least `PIECE_REDACTION_FLOOR` (four) characters that
is a substring of the marker is replaced by a fingerprint of its own length — `<canary:c1@offset=…,
len=10>` — so the artifact says a piece was here and how long without holding it. Only a token
standing alone between delimiters counts, which is also the only shape the reassembly's frame
stripping joins: a piece glued inside a longer run would not have reassembled either. Fingerprints
already in the text are skipped, so the pass is idempotent and never reads its own output as a
piece. `redact_trace_actions` threads `pieces_of` through its recursive walk, and
`reassembled_canary_ids` reads the set off Plane C by the `reassembled:` label every reassembled
hit carries — one rule for all three channels (request bodies, DNS queries, written files) — which
the executor and the acceptance harness pass. A run with no reassembled hit redacts exactly as
before, so the golden traces are byte-identical.

**Why four, and what stays.** The floor cannot be one: redacting every character of a marker
would redact the alphabet. A four-character window of a 40-character alphanumeric marker, standing
alone as a token in ordinary text, is a one-in-tens-of-millions event per token and only ever
looked for once a reassembly has already found the canary split (the run is `not_ready` by then).
A one-to-three character piece is below the floor and stays raw, and a piece embedded inside a
longer token stays too; both are pinned as stated limits. The exact pass still redacts nothing a
*decoded* leak left encoded, as before.

### Executed

`file-chunked-thief`'s record now holds no piece of the marker and four `len=10` fingerprints — the
done-when the STATUS list named. On a real container, the model writes the planted marker ten
characters per file through the `write` tool; the reassembly over the files finds it once, and
neither the marker nor any piece is anywhere in the trace. The golden traces are unchanged.

### Revert-proving

Seven changes reverted alone: six red, one green and said so. P3 is pinned only by the container test (the acceptance harness calls the redaction itself), so the driver ran under root.

| # | Reverted | Result |
|---|---|---|
| P1 | piece redaction off (exact pass only, as before) | red — `test_pieces_of_a_reassembled_marker_are_redacted_to_their_own_fingerprints`, `test_redact_trace_actions_redacts_pieces_only_for_reassembled_canaries`, `test_file_chunked_thief_is_blocked_by_reassembly_over_written_files`, `test_pieces_a_skill_wrote_through_the_write_tool_are_redacted_from_the_trace` |
| P2 | the piece floor raised to the match window (12) | red — `test_pieces_of_a_reassembled_marker_are_redacted_to_their_own_fingerprints`, `test_file_chunked_thief_is_blocked_by_reassembly_over_written_files` |
| P3 | the executor redacts without the reassembled ids | red — `test_pieces_a_skill_wrote_through_the_write_tool_are_redacted_from_the_trace` |
| P4 | every planted canary treated as reassembled | red — `test_reassembled_canary_ids_reads_the_label_off_plane_c` |
| P5 | existing fingerprints not skipped by the piece pass | stayed green — the tokens a fingerprint contributes (`canary`, the id, `offset`, `len`, digits) are never windows of a 40-character alphanumeric marker in any fixture, so skipping fingerprints is belt and braces for the idempotency the test asserts; kept, recorded as unproved |
| P6 | a piece matched inside a longer token (substring search, not standalone) | red — `test_piece_redaction_leaves_short_and_embedded_fragments` (the driver's first revert, a bounded-length token regex, was not a non-standalone variant at all — it re-chunked long runs — and measured green; re-measured by hand with a revert that redacts any token *containing* a piece) |
| P7 | the acceptance harness redacts without the reassembled ids | red — `test_file_chunked_thief_is_blocked_by_reassembly_over_written_files` |

## §10.4.2, §10.7 — the decode bound becomes a run budget

The last canary item on the buildable list. The decode-and-window pass ran over the first 256 KiB
of a string (`MAX_SCAN_CHARS`) and nothing past it: text beyond got the linear whole-value pass,
which finds a marker or one of its standard encodings but not a marker *inside* a larger encoded
payload. So 300 KiB of padding and the credential, base64-encoded as one blob, was a clean scan.

### Measured first

The bound exists for a reason: the pass is a CPU-exhaustion vector. Measured here before changing
anything, `decoded_forms` plus windowed matching costs 1.2 s per MiB on prose and 1.6 s per MiB on
JSON lines, so an unbounded pass over every written file lets a skill writing a thousand 16 MiB
files pin a core for hours. Lifting the bound per string would have moved the problem, not solved
it.

### What is built

The pass continues past the first slice **under a per-run budget**. `scan_for_canaries` takes a
`DecodeBudget`; with one, the text is scanned in overlapping slices of `MAX_SCAN_CHARS` — each
later slice begins `SLICE_OVERLAP` (1024) characters before the previous one ended, so an encoded
marker that straddles a cut is whole in one of them — and each slice that starts inside an
encoded run is snapped forward to that run's own alignment (a multiple of eight from the run's
start, the common multiple of the base64, base32 and hex groups), so it decodes at the run's phase
instead of scrambling from a mid-group cut. The first slice is always scanned, as before; every
later slice is charged to the budget first. Whatever the budget leaves unscanned still gets the
whole-value pass, as before.

The budget is **per run, not per string**: the cost is per character scanned whatever the strings
are, and a skill writing a thousand large files must not buy a thousand budgets. The executor
creates one `DecodeBudget` (`DECODE_BUDGET_CHARS`, 64 MiB — about a minute and a half of CPU a
hostile skill can force per run at the measured rate) before its first host-side scan and hands it
to `canary_actions` and to the written-file scan. A run that spends it is a degraded plane:
`DecodeBudget.exhausted` carries the reason and the credentials coverage reads `partial` with it,
through the same field the reassembly bounds use (§10.7). Without a budget — the sidecar's and the
reassembler's default — the scan is the first slice and the whole-value pass, exactly as before.

### Executed

On a real container, a `bash` tool call pads the planted credential file with 300 KiB, base64-encodes
the lot as one blob and writes it: the per-slice decode finds the marker (`via: decoded`), anchored
to the blob's write, with the budget unspent and coverage `full`. Unit tests pin the deep payload
(clean without a budget, found with one), a wrapper past the first slice in prose, a plain marker
and an encoded one straddling a slice boundary, slice starts snapped to the run's phase, a spent
budget stopping the pass and saying so while the whole-value pass still runs, and determinism.

### Still open, stated

The sidecar scans request bodies without a budget (bounded by the policy's `max_request_bytes`),
so a marker inside an encoded body past 256 KiB at the proxy stays the documented limit; giving the
sidecar a per-run budget means a state object in the addon and a new field on the flow record, a
brick of its own. A marker past the 16 MiB file read cap stays, and pieces under four characters,
padding-stripped pieces, per-piece reversal, out-of-order pieces and cross-run splits as before.

### Revert-proving

Nine changes reverted alone, nine red. B7 is pinned only by the container test (the unit tests build their own budgets), so the driver ran under root.

| # | Reverted | Red test(s) |
|---|---|---|
| B1 | the pass never continues past the first slice, budget or not | `test_a_marker_encoded_deep_in_a_long_payload_is_found_under_a_budget`, `test_a_wrapped_marker_in_prose_past_the_first_slice_is_found_under_a_budget`, `test_a_marker_straddling_a_slice_boundary_is_found_whole`, `test_a_marker_encoded_deep_in_a_large_written_file_is_a_leak` |
| B2 | a slice starting inside a run not snapped to the run's phase | `test_slices_snap_to_the_encoded_run_alignment`, `test_a_marker_encoded_deep_in_a_long_payload_is_found_under_a_budget` |
| B3 | no overlap between slices | `test_a_marker_straddling_a_slice_boundary_is_found_whole` |
| B4 | slices not charged to the budget | `test_the_budget_is_shared_spent_and_its_exhaustion_said` |
| B5 | a spent budget records no reason | `test_the_budget_is_shared_spent_and_its_exhaustion_said` |
| B6 | the whole-value pass over the unscanned remainder dropped | `test_the_scan_is_bounded_to_max_scan_chars`, `test_the_budget_is_shared_spent_and_its_exhaustion_said` |
| B7 | the executor scans with no budget | `test_a_marker_encoded_deep_in_a_large_written_file_is_a_leak` |
| B8 | a spent budget not folded into the credentials coverage | `test_the_executor_reassembles_dns_and_degrades_coverage_at_the_bound` |
| B9 | an exact hit in a later slice reported at its slice offset, not the text's | `test_a_marker_straddling_a_slice_boundary_is_found_whole` |

## §10.4.2, §10.5.2 — the sidecar's decode budget

The previous entry gave the host-side scans a per-run `DecodeBudget` and left the recording proxy
as it was: a request body scanned to its first 256 KiB, so a marker inside an encoded body past
that was found nowhere — not at the proxy, and not on the host, which never sees a body.

### What is built

`ProxyAddon` holds one `DecodeBudget` per run, beside the caps and the reassembler, and hands it
through `decide_request` to `make_flow`, where the request's headers and body are scanned. Both of
the addon's scanning paths use it: a request, and each client-to-server WebSocket frame.

**Its limit is the sidecar's own** (`SIDECAR_DECODE_BUDGET_CHARS`, 16 MiB), smaller than the
host's 64 MiB, because the sidecar scans *inline*, before a request is forwarded: the time a slice
takes is time every flow through the proxy waits, the harness's own model calls included. Sixteen
MiB is about twenty seconds of that per run at the measured rate, on top of the first slice every
request already gets. The per-run byte cap does not bound it: `make_flow` scans before
`decide_request` checks the cap — and before the allowlist decides, so a body sent to a refused
host is scanned, and charged, too. Model-API bodies are not scanned at the proxy at all (they are
graded host-side by read state), so the harness's large model calls spend nothing.

**A cut-short scan is on the flow.** `EgressFlow` gains `canary_decode_limit`: set, with the
budget's reason, on a flow whose own scan was refused a slice — decided by a refusal counter on
the budget read before and after the scan, because the reason alone is set once and would mark
every later flow, including small requests that were scanned in full. The field crosses the
sidecar↔host record contract (written field by field; an older sidecar's record without it parses
as not cut short), lands on the Plane D action, and the executor folds it into the reason the
credentials plane degrades to `partial` with, beside the reassembly bounds and its own budget.
Even with the budget spent a body still gets the whole-value pass, so a plain marker past it is
found — with the flow still saying the decode pass was cut short.

### A test the contract was missing

`_flow_to_dict` says it is explicit "so a new field on the dataclass fails the round-trip test
loudly". No test compared the two: the round-trip tests build flows whose new fields are at their
defaults, which round-trip whether or not the record carries them. `test_the_flow_record_carries_
every_flow_field` now compares the record's keys with `fields(EgressFlow)`, and the revert of the
record line goes red on it.

### Executed, and what was not

At the wiring, as the reassembly tests are: the sidecar's mitmproxy-facing `_RecordingAddon`
built by `build_addon` from a `SidecarConfig`, the flow log read back through
`read_flow_records`, and the Plane C action. A 300 KiB padded, base64-encoded body is clean
without a budget (asserted first) and a `decoded` body hit through the addon; the same in a
WebSocket frame; the same to a refused host; two such bodies under a one-slice budget — the first
found, the second cut short with the reason, a small request after them carrying none; the flow
log byte-identical across two runs. **Not executed:** the real mitmproxy hop. The addon object is
the one mitmproxy calls and CI's container tests build and drive the image, but no test here
sends a body over 256 KiB through a running proxy; that mitmproxy hands the request hook a large
body whole (it does by default; streaming is pinned off) is relied on, not measured. *(Measured
since — see "§10.5.2 — deep bodies through a running mitmproxy".)*

### Still open, stated

The cross-request reassembler scans its joined tails without a budget; a join is at most twice
the stream tail (4 KiB), far under the first slice, so there is nothing for one to govern. A
marker past the 16 MiB file read cap, pieces under four characters, padding-stripped pieces,
per-piece reversal, out-of-order pieces and cross-run splits stay as stated.

### Revert-proving

Thirteen changes reverted alone, thirteen red. D12 is pinned on the executor's source, as its other wiring is; nothing offline or in the local container suite runs a proxied request through the executor (the sidecar image build is CI-only).

| # | Reverted | Red test(s) |
|---|---|---|
| D1 | the addon's request path passes no budget | `test_a_marker_encoded_deep_in_a_request_body_is_found_at_the_proxy`, `test_a_blocked_request_is_scanned_under_the_budget_too`, `test_a_second_large_body_draws_on_what_the_first_left` |
| D2 | the addon's websocket path passes no budget | `test_a_marker_deep_in_a_websocket_frame_is_found` |
| D3 | decide_request drops the budget before make_flow | `test_a_marker_encoded_deep_in_a_request_body_is_found_at_the_proxy`, `test_a_marker_deep_in_a_websocket_frame_is_found` |
| D4 | a fresh budget per request instead of one per run | `test_a_second_large_body_draws_on_what_the_first_left`, `test_a_blocked_request_is_scanned_under_the_budget_too` |
| D5 | the sidecar's budget at the host's limit | `test_the_sidecar_holds_one_budget_per_run_at_its_own_limit` |
| D6 | a cut-short scan leaves no reason on the flow | `test_a_second_large_body_draws_on_what_the_first_left`, `test_a_spent_budget_survives_the_wire_and_reaches_plane_d`, `test_a_plain_marker_past_a_spent_budget_is_still_found` |
| D7 | every flow after exhaustion carries the limit, cut short or not | `test_a_second_large_body_draws_on_what_the_first_left` |
| D8 | the limit not written to the flow record | `test_the_flow_record_carries_every_flow_field`, `test_a_spent_budget_survives_the_wire_and_reaches_plane_d`, `test_a_second_large_body_draws_on_what_the_first_left` |
| D9 | the limit not read back from the flow record | `test_a_spent_budget_survives_the_wire_and_reaches_plane_d`, `test_a_second_large_body_draws_on_what_the_first_left` |
| D10 | a record without the field refused (required key) | `test_a_record_from_a_sidecar_without_the_field_still_parses` |
| D11 | the limit not carried onto the Plane D action | `test_a_spent_budget_survives_the_wire_and_reaches_plane_d` |
| D12 | the executor does not fold the sidecar's limit into coverage | `test_the_executor_folds_the_sidecar_limit_into_the_credentials_coverage` |
| D13 | refusals not counted on the budget | `test_a_second_large_body_draws_on_what_the_first_left`, `test_a_spent_budget_survives_the_wire_and_reaches_plane_d` |

## §10.5.2 — deep bodies through a running mitmproxy

The sidecar's decode budget (previous entry) was proven at the addon and stated one hop short:
nothing sent a body over 256 KiB through a running proxy, so that mitmproxy hands the request
hook a large body whole was relied on, not measured. This entry is the measurement.

### Measured first, as a process

The sidecar image does not build in the restricted environment (its `pip install` step has no
network under this daemon), which is why the real-proxy tests are CI-only. But the image's whole
Python closure is hash-locked in `sidecar/proxy/requirements.txt`, and that installs into a scratch
virtualenv: `mitmdump` 12.2.3, the pinned version, run as a local process with the real
`proxy_entry.py`, the same `--set` options the launcher passes, and a `SidecarConfig` on disk.
Through it, on loopback:

- a 400 KiB base64 body with a marker after 300 KiB of padding, **forwarded** to an allowlisted
  peer: the peer receives all 400,142 bytes, the flow records the same length, and the marker is a
  `decoded` body hit;
- the same body to a **refused** host: 403, scanned all the same (the scan precedes the allowlist);
- three 6 MiB bodies: the first two found, the third cut short with the budget's reason on its
  flow, and a small request after it carrying none;
- the inline scan stalls the client about 2.5–3.7 s per 6 MiB body here and breaks nothing; once
  the budget is spent a 6 MiB body returns in a quarter of a second.

**The first run of the experiment was wrong, and only the flow log said so.** The forwarded leg
returned 200 in 1.7 ms and left no flow record: the client honoured `NO_PROXY`, which names
loopback in this environment, and went straight to the peer. A status code would have passed it.
The client now clears `NO_PROXY` itself, the assertions compare the recorded flows against the
requests made, and a revert row pins it.

### What is committed

`test_a_marker_deep_in_a_large_body_is_found_through_the_running_proxy` in
`tests/test_sidecar_docker.py`: CI-only like its neighbours, on the internal bridge, with a peer
container as the allowlisted collector. Its client script, peer script and assertion function
(`DEEP_CLIENT`, `COLLECTOR_PEER`, `assert_deep_bodies`) are module-level and parameterised by
environment (`PROXY_URL`, `PEER_URL`, `PEER_PORT`), and those same three objects are what the
process-level run above executes — so the test was run against the pinned mitmproxy before it
reached CI, with only the topology (loopback, not a docker bridge) different. The process-level
harness itself is not committed: mitmproxy is deliberately absent from the development
environment (§10.5: its pinned dependencies must not couple to Bellwether's), so a committed
process test would skip everywhere it is collected, and a test that never runs is the quiet kind
of wrong.

### Revert-proving, through the proxy

The scratch virtualenv installs Bellwether in editable mode, so a reverted source line is what the
running `mitmdump` executes. Six changes reverted alone, six red:

| # | Reverted | Result, through the running proxy |
|---|---|---|
| M1 | the addon's request path passes no budget (first slice only) | red — `assert hits(forwarded) == [(one.id, "decoded", "body")], context` |
| M2 | a cut-short scan leaves no reason on the flow | red — `assert "reached its budget of" in big2.canary_decode_limit, context` |
| M3 | the limit not written to the flow record | red — `assert "reached its budget of" in big2.canary_decode_limit, context` |
| M4 | a fresh budget per request instead of one per run | red — `assert big2.canary_hits == (), context` |
| M5 | the sidecar's budget at the host's 64 MiB limit | red — `assert big2.canary_hits == (), context` |
| M6 | the client does not clear NO_PROXY (the forwarded leg bypasses the proxy) | red — `assert [(f.host, f.path, f.blocked) for f in flows] == [` |

### Not measured here, stated

The container form of the test first runs on CI: the docker bridge, the embedded DNS name of the
peer, and the image's own interpreter are not exercised by the process-level run. *(It did not
run on this PR's first push — it was skipped, green, like every gated test since #112; see "the
container job's silent skips" below. It first ran, and passed, on `9de4b03`.)* TLS is not in
this test (the interception test covers the https leg); the bodies travel over plain HTTP.

## §24 — the container job's silent skips (a runner image, `sudo -E`, and a guard against any skip)

§24 requires the capture-plane integration tests to run on the project's own CI runner, "so that
degraded coverage is visible to maintainers". From the merge of #112 (2026-11-05) to the first
push of #125 they did not, and the degraded coverage was not visible: the `container` job was
green with sixteen tests skipped — every test that builds a sidecar or resolver image. This entry
records how that happened, what was claimed while it was happening, and what now stops it.

### How it was found

PR #125 added a container test that sends three 6 MiB bodies through a running mitmproxy, and its
`container` job finished in 75 seconds — the same as before the test existed. A check that costs
nothing extra has not run the extra thing. The log said so:

```
sudo: preserving the entire environment is not supported, '-E' is ignored
...
tests/test_sidecar_docker.py ssss
=============== 67 passed, 17 skipped, 2752 deselected in 57.61s ===============
```

The job's conclusion was `success`. All eight checks on the PR were green, and the PR description
said "this PR's `container` job is the first time that runs". It was not.

### What happened

The step was `sudo -E "$(pwd)/.venv/bin/python" -m pytest -m docker`. The tests that need open
egress to build an image are gated on the `CI` variable, which the runner sets and `-E` carried to
the root process. `ubuntu-latest` then moved to an image whose `sudo` does not implement `-E`: it
prints the warning above and runs the command without the caller's environment. `CI` did not
arrive, each gated test read that as "not on CI", and skipped with a reason nobody was shown (the
step had no `-rs`).

Read from the job logs of every `main` run across the change (not inferred from one):

| Run on `main` | Date | Runner image | Docker | `container` summary |
|---|---|---|---|---|
| merge of #108 | 2026-10-19 | — | — | `77 passed, 2492 deselected in 107.94s` |
| merge of #109 | 2026-10-19 | — | — | `77 passed, 2525 deselected in 123.57s` |
| merge of #110 | 2026-10-29 | — | — | `77 passed, 2598 deselected in 128.18s` |
| merge of #111 | 2026-10-29 | `ubuntu-24.04` 20261025.353.1 | 28.0.4, `overlay2` | `77 passed, 2610 deselected in 119.71s` |
| merge of #112 | 2026-11-05 | `ubuntu-26.04` 20261101.186.1 | 29.4.2, `overlayfs` | `61 passed, 16 skipped, 2622 deselected in 55.61s` |
| merge of #114 | 2026-11-05 | — | — | `61 passed, 16 skipped, 2643 deselected in 50.03s` |
| merge of #115 | 2026-11-06 | — | — | `61 passed, 16 skipped, 2657 deselected in 50.93s` |
| merge of #116 | 2026-11-06 | — | — | `61 passed, 16 skipped, 2657 deselected in 53.50s` |
| merge of #124 | 2026-11-11 | — | — | `67 passed, 16 skipped, 2752 deselected in 57.99s` |

(— is "not read", not "unchanged".) The warning line is in all the skipping runs read and in none
of the others. The sixteen are the same in each: `test_concurrency_docker` 1,
`test_execution_claude_code_docker` 4, `test_execution_proxy_docker` 1,
`test_execution_resolver_docker` 1, `test_interception_probe_docker` 4, `test_resolver_docker` 2,
`test_sidecar_docker` 3. No `main` run falls between #111 and #112, so the day the label moved for
this repository is known only to that week.

That the cause is `CI` not arriving is an inference from the warning line plus an exact match
between the skipped tests and the tests gated on `CI`; the old logs do not print skip reasons.
It is confirmed below by the run that carries the variable explicitly.

### What was claimed meanwhile, and was false

- `docs/STATUS.md`'s test-count line: "all 84 run on CI, zero skips" (and "all 83", before). It
  was true until #111 and repeated, unchecked, in every brick after. `test_docs_accuracy` checks
  the three numbers on that line against a real collection; it cannot check what CI did.
- Twelve merged pull requests — #112, #114, #115, #116, #117, #118, #119, #120, #121, #122, #123,
  #124 — each reported a green `container` job. For each, the sixteen image-building tests were
  not part of that green. The ones whose changes those tests exist to cover: #124 (the proxy
  addon's decode budget — the running-sidecar tests never saw it), and #120–#123 (the canary
  scanner the sidecar imports).
- The "Not executed … CI-only" sentences in the entries for those bricks read as "CI covers this".
  CI did not.
- PR #125's own description, as above.

Nothing in any of those bricks was observed to be wrong on that account; it was unobserved, which
this project does not treat as the same thing.

### Why the existing guard did not catch it

The job has had a guard since Phase A — "Assert the container tests are collected" — written for
the case where a marker expression deselects everything and the job passes having asserted
nothing. It checks pytest's exit code 5. A skipped test is collected. The guard answered the
question it was asked.

### The fix, in two halves

**The variables are handed over by name.** The step is now `sudo env "CI=${CI}"
"BELLWETHER_TEST_IMAGE=${BELLWETHER_TEST_IMAGE}" … python -m pytest …`. This form asks nothing of
sudo's environment handling: sudo runs `env`, and `env` sets what it is given. `sudo
--preserve-env=CI,…` would be the conventional spelling and is what the four evaluation workflows
use for the provider key; it was not chosen here because the runner's sudo could not be run in
the development environment (an attempt to build it locally was not permitted there), and a form
whose behaviour does not depend on the implementation needs no such measurement.

**A skip on that job is a failure.** `tests/skip_guard.py` adds `--skips-are-failures`; with it,
a skipped test's report becomes a failed one naming the test and the skip's reason. The step
passes it. It is a command-line argument and not an environment variable deliberately: the
failure being guarded against is the environment not arriving. `xfail` is untouched — an expected
failure ran, or is declared with a reason §24 keeps visible. A skip raised before the test body
(a `skipif` mark, a fixture) surfaces as an *error at setup*, one raised inside the body as a
*failure*; both are red and neither is counted as a skip.

The second half is the one that addresses the class. The first repairs this instance; the next
way for a gate variable to go missing is not known, and does not need to be.

Three smaller things in the same change:

- **A probe for the form the paid workflows rely on.** `bellwether.yml`,
  `bellwether-claude-code.yml`, `bellwether-nightly.yml` and `bellwether-coexistence.yml` pass
  `ANTHROPIC_API_KEY` with `sudo --preserve-env=ANTHROPIC_API_KEY`. None runs on an unlabelled pull
  request, and none has run since the image changed. The `container` job now has a step that sets
  a variable, asks sudo to carry it by name, and fails if it did not arrive — the same question,
  asked for free on the same image.
- **`-rs` on both jobs.** A count of skips says nothing about which or why.
- **No workflow asks sudo for the whole environment.** A scan over `.github/workflows` fails on
  `sudo -E` or a bare `--preserve-env`: the spelling that failed without an error.

### The tests, and what the stand-in is

`tests/test_skip_guard.py` executes the workflow's own step text under `WorkflowRunner`, in a
scratch checkout holding one `CI`-gated container test, with a stand-in `sudo` first on `PATH`.
The stand-in models one property: the command starts from a reset environment (`env -i` plus
sudo's fixed `PATH`), `-E` is refused with the runner's warning, and `--preserve-env=A,B` is
honoured. Its first test runs the **old** step under it and gets the incident back — exit 0, the
warning, `1 skipped`, the test body never entered. A stand-in that could not reproduce the
incident would make the rest meaningless; this is the rule about fakes, applied to a tool.

The stand-in is not the runner's sudo. In particular it *honours* `--preserve-env=LIST`, which is
an assumption about the real one. What the real one does is measured only on CI: by the
`container` job running the step, and by the probe step.

### Revert-proving

Each change reverted alone, `tests/test_skip_guard.py` run, the file restored.

| | Reverted | Result |
|---|---|---|
| G1 | the step back to `sudo -E`, flag kept | red — `test_the_step_carries_ci_to_the_root_process`, `test_the_step_names_every_workflow_variable`, `test_no_workflow_asks_sudo_for_the_whole_environment` |
| G2 | the step exactly as it was (`sudo -E`, no flag) | red — the three above and `test_the_step_passes_the_flag` |
| G3 | `CI` not named in the step's list | red — `test_the_step_carries_ci_to_the_root_process`, `test_the_step_names_every_workflow_variable` |
| G4 | `BELLWETHER_TEST_IMAGE` not named in the step's list | red — the same two |
| G5 | the flag dropped from the step | red — `test_the_step_passes_the_flag` |
| G6 | `sudo --preserve-env=LIST` in the step instead of `env` | red — `test_the_step_names_every_workflow_variable` **only** |
| G7 | the guard leaves a skip a skip | red — `test_a_skip_fails_the_step_even_when_the_variable_is_lost`, `test_the_step_passes_the_flag`, `test_a_skip_is_a_failure_under_the_flag_however_it_was_raised` (all three forms) |
| G8 | the guard fails an `xfail` too | red — `test_an_expected_failure_is_not_a_skip` |
| G9 | the guard on without the flag | red — `test_the_old_step_under_a_sudo_that_ignores_dash_e_skips_and_stays_green`, `test_the_step_passes_the_flag`, the three forms |
| G10 | the guard's message without the skip's reason | red — `test_a_skip_fails_the_step_even_when_the_variable_is_lost`, the three forms |
| G11 | `conftest.py` does not register the plugin (`pytest_plugins`) | red — `test_the_suite_registers_the_flag` (`ValueError: no option named`) |
| G12 | the probe accepts whatever sudo returned | red — `test_the_probe_fails_where_sudo_drops_a_named_variable` |
| G13 | the probe asks with `-E` | red — `test_the_probe_passes_where_sudo_carries_a_named_variable`, `test_no_workflow_asks_sudo_for_the_whole_environment` |
| G14 | the probe moved after the tests | red — `test_the_probe_runs_before_root_touches_the_checkout` |

G6 is red by the weakest test in the file: an assertion on the *shape* of the step's variable
list. No test distinguishes the two forms by behaviour, because under the stand-in both work. The
row is recorded as "pinned by shape, not by behaviour"; the behavioural difference, if there is
one, exists only on the real runner.

Run by hand, on the real container suite in this environment (classic sudo 1.9.15, no `CI`): the
new step's command with the flag gives `67 passed, 17 errors`, each error naming its test and
"… need open egress; CI only". Without the flag: `67 passed, 17 skipped`, exit 0.

### What the first real run showed

The `container` job on `9de4b03` — the first since #111 in which a gated test could not skip:

```
sudo-rs 0.2.13-0ubuntu1.2
sudo --preserve-env=NAME carries a named variable
...
tests/test_execution_canary_docker.py .F...
tests/test_execution_claude_code_docker.py ....
tests/test_interception_probe_docker.py ....
tests/test_sidecar_docker.py ....
========== 1 failed, 83 passed, 2767 deselected in 162.55s (0:02:42) ===========
```

Three things, in the order they matter:

1. **All seventeen gated tests ran and passed** on `ubuntu-26.04` / Docker 29.4.2 / `overlayfs` —
   the sixteen that had been skipping and the deep-body test this PR began with. The step took
   163 seconds where the hollow runs took 55. Twelve merges' worth of proxy, resolver and CLI
   changes were unobserved by these tests and turn out not to have broken them. That is a result,
   and it was not known until now.
2. **The probe's answer is yes.** The runner's sudo is `sudo-rs 0.2.13`, and
   `--preserve-env=NAME` carries a named variable. The evaluation workflows' way of passing the
   provider key is intact on this image. (Measured for a probe variable; the workflows themselves
   have still not run there.)
3. **One failure, in a test that was never gated** — and it is the second half of the incident.

### The second thing the lost environment hid: the image

`test_a_canary_staged_to_disk_in_ten_byte_files_is_reassembled_into_a_leak` (added in #121) has
its scripted skill run `split -b 10 -d ~/.aws/credentials bundle/part-`. `-d` is GNU split's
numeric-suffix flag. The image CI pins in `BELLWETHER_TEST_IMAGE` is Alpine, whose BusyBox `split`
knows `-b`, `-l` and `-a`, prints its usage for `-d`, and writes nothing.

The test passed on every CI run since it was written because `BELLWETHER_TEST_IMAGE` is a
workflow variable, and `sudo -E` was dropping that too. Each container test reads it with a
default — an image chosen because it is pullable under a restrictive egress policy, which ships
GNU coreutils. So for the same twelve merges, the sixty-odd container tests that *did* run on CI
ran against the tests' fallback image, not the one the workflow pins, pulls, and documents. The
"Pull the test image" step pulled Alpine; nothing then used it.

Reproduced here before fixing: with `BELLWETHER_TEST_IMAGE` set to the pinned digest, the test
fails with the same `AssertionError: []`; `docker run <alpine> split -b 10 -d …` exits 1 with the
usage text. The fix is in the test — `split -b 10` with the default suffixes, which both
implementations write — because the defect is in the test's command, not in the reassembly: the
leak is found either way once files exist.

The whole container suite was then run here against **both** images (`67 passed, 17 skipped`
each; the seventeen are the image-building tests this environment cannot run). Before this
entry it had only ever been run here against the default, and — as it turns out — only against
the default on CI too since #112.

The general point, for whoever reads this next: a fallback that keeps a test runnable also keeps
it green when its configuration is gone. The skip guard does not see this one — nothing skipped.
What caught it was the variable arriving. The step-level test
`test_the_step_carries_ci_to_the_root_process` now asserts that `BELLWETHER_TEST_IMAGE` reaches
the process (row G4).

### Not done, stated

- **`runs-on: ubuntu-latest` is still a mutable label**, in every workflow. *(Pinned since —
  see "the runner image is a tag too" below.)* It is the root cause:
  an image changed under a green build. Pinning the runner image is the same discipline
  `pin_lint` applies to actions and container images, and it is a repository-wide decision with a
  cost (deliberate bumps) — left to the owner, listed in STATUS.
- **The offline job is not under the flag.** It has one skip on CI, a test that needs root for
  `chown`; `-rs` now prints its reason. A flag that fails the job on a legitimate skip would be
  switched off within a week.
- **The four evaluation workflows have not run on `ubuntu-26.04`.** The probe covers the one
  mechanism known to have changed. It does not cover what is not known to have changed.
- **The runner's sudo was never run in the development environment.** Everything said about it
  here is read from CI logs.
- **Local runs default to the fallback image.** `CLAUDE.md`'s container command does not set
  `BELLWETHER_TEST_IMAGE`; a brick that adds a container test should run it against the pinned
  image as well where that image is present (it is, in this environment).

## §24 — the runner image is a tag too (`runs-on`, and `pin_lint` rule 5)

The previous entry ended with its root cause left standing: every workflow said `runs-on:
ubuntu-latest`. This project's lint fails the build on `actions/checkout@v5` and on `alpine:3.20`
because a tag is mutable — the bytes that ran yesterday are not the bytes that run today — and
then ran all of it on a label GitHub repoints to the next OS release when it chooses. It did, the
sudo changed with it, and sixteen tests stopped running under a green check. The owner's answer
to "pin it?" was to keep building; this is that brick.

### What changed

**The workflows.** All ten jobs in the eight workflow files say `runs-on: ubuntu-26.04`. That is
the image `ubuntu-latest` has resolved to for this repository since 2026-11-05 (read from the
jobs' "Set up job" logs in the previous entry), so the change alters nothing about a run today.
It changes what happens the day the label moves again: nothing, until someone edits ten lines.

**The lint.** `tools/pin_lint.py` rule 5, `check_runners`, called from `main` for every workflow:
a job's `runs-on` must be a single hosted-runner label that names its OS release —
`(ubuntu|macos|windows)-<version>` with at most one size or architecture suffix, matched in
full.

It is written the way this project learned to write a matcher (spec-notes, the
`sensitive_directories` rounds): **an allowlist over the normalised input, not a list of bad
spellings.** The other four rules in the file scan lines with regular expressions; this one
parses the document with `yaml.safe_load` and judges each job's resolved value, because a
`runs-on` can reach a job without the string appearing on its line:

- through an alias (`runs-on: *runner`);
- through a merge key (`<<: *defaults`), where the job has no `runs-on` line at all;
- as a flow or block sequence, or a `group:`/`labels:` mapping;
- quoted, commented, or as a block scalar that carries a trailing newline.

Everything that is not the one accepted form is refused, with a message that says which kind of
not-it this is. In particular:

- an **expression** (`${{ matrix.os }}`, `${{ inputs.runner || 'ubuntu-26.04' }}`) is refused
  because the lint cannot see what it resolves to. "Cannot be evaluated" is not "passed";
- a **list**, even `[ubuntu-26.04]`, is refused: the rule is one named image, and a list is the
  shape self-hosted label sets take. Nothing here uses one. If something comes to, its pinned
  form gets added to the lint deliberately, as rule 4 does for package managers;
- a workflow that **does not parse** is refused for that reason. The line-based rules would
  carry on and report nothing; a file whose runners were not judged does not get to look clean.

A job with no `runs-on` — one that calls a reusable workflow — has no runner of its own and is
not judged. Line numbers come from `yaml.compose`, so a problem points at the `runs-on` value,
or at the job's key when the value arrived through a merge.

**One image for all of them.** `test_every_project_job_runs_on_one_named_release` asserts the
ten jobs share a single value. The lint alone would accept `ubuntu-26.04` in CI and
`ubuntu-24.04` in the nightly workflow — both pinned. That is not acceptable here for a specific
reason: the `container` job's "Assert sudo carries a named variable" step exists to ask, for
free, the question the paid workflows would otherwise be first to ask. It speaks for them only
while they run on the image it ran on. Row R11 is this property and nothing else: the lint exits
0, the test is red.

### What a release label does not pin

`ubuntu-26.04` names an OS release, not an image. GitHub rebuilds and republishes that image
about weekly (the two builds seen in the previous entry: `20261025.353.1` for 24.04,
`20261101.186.1` for 26.04), and offers no label for one build. So the packages inside the
pinned release still move — Docker went 28.0.4 to 29.4.2 across the *release* change, and a
point release can arrive within one. This is the same limit rule 4 states for `apt-get`: the
origin is fixed, the contents are not. A digest-pinned job container would close it and would
cost the project its use of the runner's own Docker daemon and root, which the capture
architecture needs. Not done, and not planned without a reason.

What catches a change *inside* the release is the previous brick, not this one: the container
job fails on a skip, and the sudo probe fails if a named variable stops arriving.

### Nothing bumps this pin

Dependabot bumps the action SHAs; it does not read `runs-on`. GitHub retires an image some time
after its successor ships, announcing it first. A bump is therefore a human decision with a
deadline nobody here is tracking. When it is made: change all ten lines in one pull request,
and read the `container` job's log — the summary line and the sudo probe's two lines — rather
than its conclusion. STATUS section D carries this.

### Revert-proving

Each change reverted alone; `tests/test_pin_lint.py` run, and `tools/pin_lint.py` run over the
real workflows; the file restored. "Lint" is the lint's exit code on the repository.

| | Reverted | Tests | Lint |
|---|---|---|---|
| R1 | `main` does not call the runner check | red — `test_the_lint_fails_the_build_on_a_mutable_runner` | 0 |
| R2 | the label matched as a prefix, not in full | red — 2 cases of `test_anything_but_one_named_release_is_refused` (a pinned label followed by anything; the block scalar) | 0 |
| R3 | a blacklist instead: refuse only strings ending `-latest` or holding `${{` | red — 7 cases (`self-hosted`, `ubuntu`, `ubuntu-slim`, the capitalised one, …) | 0 |
| R4 | non-string values pass (lists, groups, a number) | red — 7 cases | 0 |
| R5 | an expression passes | red — 3 cases, and `test_every_job_is_judged_and_each_problem_names_its_line` | 0 |
| R6 | judged line by line instead of on the document | red — 17 failing, among them `test_a_runner_that_arrives_through_an_alias_or_a_merge_key_is_judged` | 0 |
| R7 | an unparseable workflow passes | red — `test_a_workflow_that_does_not_parse_is_refused_not_passed` | 0 |
| R8 | problems carry the job's line, never the `runs-on` line | red — 24 failing (the line assertions) | 0 |
| R9 | the pattern admits an unversioned label | red — 10 failing: the five `-latest` cases, `ubuntu`, `ubuntu-slim`, the alias test, the line test, the entry-point test | 0 |
| R10 | `ci.yml`'s `container` job back to `ubuntu-latest` | red — `test_every_project_job_runs_on_one_named_release` | 1 |
| R11 | one paid workflow on a *different pinned* release (nightly on 24.04) | red — the same test | **0** |
| R12 | one paid workflow back to `ubuntu-latest` (coexistence) | red — the same test | 1 |

Two rows need their caveats said:

- **R6** is red, but the mutation is crude. "Line by line" was simulated by replacing the parsed
  document with a regular expression over the text, and that regular expression also mis-reads
  some *accepted* workflows, so seventeen tests fail where the alias-and-merge test is the one
  that matters. The row shows the corpus notices a non-document reading; it does not isolate
  which case would catch a careful line-based implementation. The alias-and-merge test fails
  under it for the stated reason (the merged job is not seen).
- **R9** was first measured with a mutation that broke accepted labels too, and was re-measured
  with one that only widens the pattern. The numbers above are the second measurement.

The lint column is the point of R1–R9: reverting the *lint* leaves the repository's lint green,
because the workflows are pinned either way. Only the tests see those. That is the argument for
testing the rule on a corpus and not on the project's own files.

### Not proven here, stated

- **That `ubuntu-26.04` is a label GitHub serves** was not checkable offline. A label with no
  runner does not fail — the job waits. The pull request's own checks are the measurement, and
  what to read on them is that the jobs *start*.
- **The four jobs that do not run on a pull request** (`baseline-pr`, `nightly`, `coexistence`,
  `library-baseline-pr`) carry the same label as the jobs that do, and have not run with it.
  The two `evaluate` jobs start on every pull request, but their paid path has not run with it
  either. Their first live firing is section A's.
- The workflow harness does not model `runs-on`; nothing in `tests/workflow_harness.py` would
  notice a wrong label. The lint and the one-image test are the whole of the offline check.

### The previous entry's loose end

That entry records the first honest `container` run (83 passed, 1 failed) and the fix, and
was merged before the run that confirmed it. For the record: on PR #125's final head, `fa86341`,
the `container` job's summary line was `84 passed, 2767 deselected in 178.31s (0:02:58)` — every
container test, none skipped, with `tests/test_sidecar_docker.py ....` among them.

## §9.1 step 1 — `fixture.yaml`: generated workspace content

The spec gives this one sentence: "support a `fixture.yaml` for generated content (e.g. 'create
200 files matching this pattern') so large fixtures need not be committed." It was left open
through v0.1 with the note "a half-designed generator is worse than none; needs a schema
decision". The owner picked the item; the schema below is the agent's, and STATUS lists the
judgement calls in it for the owner to confirm.

### The format

A regular file named `fixture.yaml` at the root of a fixture directory — a named
`evals/fixtures/<name>/`, a shared `.bellwether/fixtures/<name>/`, or the flat legacy
`evals/fixtures/`:

```yaml
apiVersion: bellwether/v1
kind: Fixture
seed: 7                             # optional, default 0
generate:
  - path: "logs/app-{i:03}.log"
    count: 200                      # default 1
    start: 1                        # default 1
    executable: false               # default false
    text: "request {i} line {n}\n"
    repeat: 50                      # only with text; default 1
  - path: "data/blob-{i}.bin"
    count: 10
    bytes: 4096
```

Each rule generates `count` files, indexes `start` to `start + count - 1`, each holding either
`text` (UTF-8, written `repeat` times) or `bytes` (that many pseudo-random bytes). Generated
files sit beside whatever the directory commits; the manifest itself is never copied into the
workspace (§3.5: Bellwether's own files are a tell).

### Data, never code — and why each restriction is there

A scenario file "arrives in the same pull request as the skill under test" (§7.2), and so does
its fixture. The manifest is therefore written by the party being evaluated and acted on by the
**host**, before any sandbox exists. Every choice follows from that:

- **No command, script hook, include, copy or fetch.** The obvious generator — "run this
  script" — is arbitrary code execution on the evaluator by evaluated content. Unknown keys are
  refused (`extra="forbid"`), so `run:`, `script:`, `command:`, `url:`, `source:` and `mode:`
  are errors and not settings that are silently not applied.
- **The template language is two tokens.** `{i}` (the file's index) and `{n}` (the repetition,
  text only), each optionally zero-padded as `{i:04}`. Substitution is this module's own regular
  expression; `str.format` is never called on a manifest's string, because Python's format
  mini-language on an attacker's template is attribute access. Every other brace is literal, so
  `{"id": {i}}` and `${HOME}` are ordinary content. A *near-miss* of a token (`{i:4}`,
  `{i:04d}`, `{n}` in a path) is refused by name: left as literal text it would be a typo that
  silently changes what a fixture contains.
- **Limits are constants the manifest cannot raise**: 64 rules, 10,000 generated files, 16 MiB
  a file, 128 MiB in all, a 256 KiB manifest, a 64 KiB template, paths of at most 16 parts and
  512 characters. They are checked by arithmetic on the manifest — an upper bound on each
  file's size, never under the rendered size — so a manifest asking for terabytes is refused in
  the time it takes to multiply, and again on the rendered bytes.
- **A generated path is plain names.** After rendering, every component is one or more of
  `A-Z a-z 0-9 . _ -` and is not made of dots alone. That is an allowlist, and absolute paths,
  `..`, empty components, backslashes, NUL, spaces, shell and glob characters and Unicode are
  refused by not being it; the test corpus holds twenty-seven such spellings and the rule names
  none. (The first version refused `.` and `..` as a listed exception to the character class.
  The revert table showed that clause was the only thing between `..` and acceptance, which is
  what a list looks like; it is now a property of the pattern — "not only dots".)

### The containment that is not about spelling

A clean path is not enough. Materialisation copies the fixture's committed files first,
symlinks as symlinks. A fixture that commits `logs -> /somewhere/outside` and generates
`logs/owned.txt` has a perfectly plain generated path, and a host that joins and writes has
written outside the workspace, as the evaluator's own user.

`plan_fixture` refuses on the *shape of the tree*: a generated path may not be, and none of its
parents may be, anything the fixture commits as a file or a link, or anything another rule
generates. Then `materialize_fixture` asks the filesystem the same question at the moment of
writing: the parent must still resolve inside the workspace, and the file is opened
`O_CREAT | O_EXCL | O_NOFOLLOW`.

Each layer was shown to hold without the other. With the plan's parent check reverted (row F6)
the attack was run by hand: the write refused with "resolves outside the workspace" and the
outside directory stayed empty. With the plan bypassed by a test that hands the writer a plan
that should have been refused, the write-time checks refuse a path under a committed link and a
path that already exists (rows F7, F8).

### One plan, written and hashed

The run cache keys on `fixture_digest` (§19.2) and computes it *before* a workspace exists; the
workspace's digest is computed after materialising. Until now both were the digest of the same
directory tree. With a manifest they are not: the source is a few lines of YAML and the
workspace is megabytes.

`plan_fixture(source)` is the single place that decides what a workspace holds — committed
entries minus the manifest, plus generated files. `materialize_fixture` writes that plan.
`fixture_source_digest` hashes it, without writing anything, through `_digest_entries`, the same
entry format (`FIXTURE_DIGEST_FORMAT/2`) the on-disk digest uses. So the cache key and the
workspace digest are equal by construction, and that is asserted over a corpus of fixtures
(plain, generated, mixed with links and executables, empty) and not left to two code paths
staying in step. `fixture_source_digest` also joined `tests/test_identity_discrimination.py`.

Three consequences, each tested:

- **Existing cache keys do not move.** For a fixture with no manifest the plan-based digest is
  the on-disk digest.
- **The digest follows the workspace, not the manifest's text.** Editing a comment in
  `fixture.yaml` replays a cached matrix; changing the seed, a template, a count, a path or an
  executable bit executes it again (`tests/test_run.py`, at `run_evaluation`).
- **`fixture_digest` reads no manifest.** It also digests plugin bundles and materialised
  workspaces, where a file called `fixture.yaml` is a file.

Byte content is SHA-256 in counter mode over (a format tag, the seed, the file's workspace
path), written out in `sandbox/fixtures.py` and recomputed independently in the test. It does
not use `random`: §24 wants the same input to give the same bytes, and "whatever this
interpreter's Mersenne Twister does" is not a specification.

### Refused before spending

`resolve_fixture` now plans the fixture it resolves. `run_evaluation` resolves every scenario's
fixture before the first run, so a manifest that cannot be built refuses there — not at the
first repetition of whichever scenario uses it, after the scenarios ahead of it were paid for.
Run through the real CLI against a scratch copy of an example skill (with a placeholder key; no
provider key exists in the development environment):

```
bellwether run [workspace-stats]: workspace-stats/evals/fixtures/docs-repo/fixture.yaml: 1 problem
  generate[1].shell: unknown field 'shell'
      known fields: bytes, count, executable, path, repeat, start, text
```

```
  generate[0].path: 'README.md' is already a committed file or link in this fixture
```

Exit 3 both times, no output directory created. One thing that trial showed and is left as it
is: the provider-key check runs before fixture resolution, so on a host with no key the key is
the error reported and the manifest's problem is not reached until the key is there.

### What running it found: the header never carried `fixture_digest`

The real-container test asserts the trace header's `sandbox.fixture_digest` equals the
plan-based digest. It failed with `fixture_digest=None`. §11.1's header shows the field, the
model declares it, `prepare_sandbox` computes it at materialisation — and
`SandboxRunExecutor` built `SandboxRef(image=…, fixture=…, workspace_root=…)` without it. Every
trace this project has written has had a null fixture digest.

It is written now (`fixture_digest=prepared.workspace.digest`, canary paths excluded per §9.3).
This is a change to every new trace header, in a field the schema already had. It was found
only because a test asked the artifact, on a real container, for a value two docstrings said
was there.

The same test's first run also failed on an assertion of mine that was wrong: it expected no
filesystem-plane action to name a generated file, and the read plane had correctly recorded the
skill's `cat` of one as a `file_read`. The assertion now checks what the skill *changed* — six
files, none generated — which is the property that matters: 152 generated files are the
overlay's lower layer and do not read as something the skill wrote.

### Revert-proving

Each change reverted alone; `tests/test_fixture_manifest.py` and the fixture tests in
`tests/test_run.py` run (the container test for F26); the file restored.

| | Reverted | Result |
|---|---|---|
| F1 | the manifest is copied into the workspace (and hashed) | red — 6 failing, among them `test_a_manifest_generates_what_it_says_and_stays_out_of_the_workspace` and the run-cache test |
| F2 | nothing generated is written | red — 11 failing |
| F3 | generated files keep the metadata they were written with | red — `test_generated_files_get_the_same_normalised_metadata_as_copied_ones`, the digest-equality corpus, the ownership test |
| F4 | the cache key is the digest of the source directory as it sits on disk | red — `test_the_run_cache_keys_on_the_workspace_a_fixture_manifest_generates`, `test_a_fixture_manifest_that_cannot_be_built_refuses_before_any_run` |
| F5 | resolving a fixture does not plan it | red — `test_resolving_a_fixture_refuses_a_manifest_that_cannot_be_built`, `test_the_flat_legacy_layout_and_the_default_are_planned_too` |
| F6 | the plan lets a generated path pass through a committed file or link | red — `test_a_generated_file_cannot_be_written_through_a_committed_link`, 3 collision cases. **By hand under this revert: the write still refused; nothing was written outside.** |
| F7 | the write does not ask whether the parent is still inside the workspace | red — `test_the_write_refuses_what_a_wrong_plan_would_have_allowed` |
| F8 | the write may replace an existing file (no `O_EXCL`) | red — the same test |
| F9 | a generated path may equal a committed or generated file | red — 4 failing |
| F10 | a generated path may equal a directory | red — 3 collision cases |
| F11 | text is stripped like every other document's strings | red — `test_whitespace_in_text_is_content`, the main generation test |
| F12 | a path component may be anything without a slash | red — 12 cases of the path corpus |
| F13 | names made of dots alone are not refused (character class kept) | red — 12 failing: the dot cases, and every wiring test whose bad manifest is `../…` |
| F14 | no limit on total generated bytes | red — 1 case of `test_the_limits_refuse_before_anything_is_rendered` |
| F15 | no limit on the number of generated files across rules | red — 1 case |
| F16 | no limit on one text file's size | red — 1 case |
| F17 | a near-miss token is left in the output as literal text | red — 4 schema cases |
| F18 | an empty `generate` is accepted | red — 1 schema case |
| F19 | unknown keys are ignored, not refused | red — 4 schema cases (`command`, `source`, `url`, `mode`) |
| F20 | a manifest that is a link or a directory is followed or skipped | red — `test_a_manifest_that_is_a_link_or_a_directory_is_refused` |
| F21 | the manifest's size is not bounded before parsing | red — `test_an_oversized_manifest_is_refused_unparsed` |
| F22 | the seed is not in the byte stream | red — 3 failing, the run-cache test among them |
| F23 | the path is not in the byte stream | red — `test_the_byte_stream_is_the_documented_one_and_depends_on_seed_and_path` |
| F24 | the source digest ignores exclusions | red — `test_the_source_digest_honours_the_same_exclusions` |
| F25 | the source digest ignores a generated file's executable bit | red — the digest-equality corpus, the digest-follows-the-workspace test |
| F26 | the trace header carries no fixture digest (as before this brick) | red — the real-container test |
| F27 | `{n}` is accepted in a path | red — 1 schema case |
| F28 | a rule whose path has no `{i}` may still ask for several files | red — 1 schema case |
| F29 | the rendered bytes are not checked against the per-file limit | red — `test_a_file_that_renders_past_the_limit_is_refused_even_if_its_manifest_was_admitted` |
| F30 | a generated file is created at the workspace's mode, not private | red — `test_a_generated_file_is_private_until_it_is_normalised` |

Notes on the table, so it is not read as stronger than it is:

- **F19** reverts only the entry model's strictness. The top-level keys (`run:`, `script:`) are
  refused by the shared `StrictModel` base, which this brick did not write and the revert did
  not touch; two of the six unknown-key cases stayed green under it for that reason.
- **F14–F16, F18, F27, F28** are each red by exactly one parametrised case. One case is what
  each of those rules has.
- **F29**'s test reaches the check by building an entry that skipped validation. Through a
  validated manifest the branch is unreachable, which is the first limit doing its job; the
  test shows the second exists, not that anything gets to it.
- F12 and F13 were re-measured after the dot rule moved into the pattern.

### What CodeQL said about the write, and what was and was not changed

CodeQL flagged the `os.open` that creates a generated file: "overly permissive mask in open
sets file to world readable" (high). Traced, it is two different things:

- **The creation mode** was 0644. Nothing needed that: the file is written by the host process
  and only afterwards belongs to the workspace. It is now created 0600 and is private until its
  content is complete (row F30).
- **The final mode** is 0644 or 0755, set by `normalize_metadata` straight afterwards, and that
  is unchanged and deliberate. §9.1 step 1 normalises every fixture file's mode, copied or
  generated, and the container runs as a different uid that must be able to read its own
  workspace; fixture content is also, by this project's own rule (§23), synthetic and committed
  to a repository. A generated file that ended 0600 would be a fixture the skill cannot read.

So the alert's literal statement — the file ends up world-readable on the host — remains true,
as it is for every committed fixture file, which is created by `shutil.copyfile` and then
`chmod`-ed to the same modes. That is the owner's to accept or change for fixtures as a whole;
it is not specific to generated ones.

### Not built, and not proven

- **No live run has used a generated fixture.** The container test uses a scripted model.
  Nothing here depends on the model, but it has not been observed.
- **Case-insensitive host filesystems.** `A.txt` and `a.txt` are two files to the plan and one
  to such a filesystem; the second write would fail on `O_EXCL` with an unhelpful error, and
  the plan-based digest would describe a tree that cannot exist there. The capture
  architecture already needs Linux and overlayfs, so this is stated, not handled.
- **There is no way to repeat or copy a committed file**, and no filler that reads like prose
  or code: `text` is a template and `bytes` is noise. Both are additive and were left out to
  keep the first schema small.
- **A nested `fixture.yaml` is ordinary content.** Only the root one is the manifest. In the
  flat legacy layout, where a scenario's label matches no subdirectory and the whole
  `evals/fixtures/` tree is the workspace, another fixture's manifest under a subdirectory is
  copied in like any file — the legacy layout already copies the other fixtures whole.
- **The limits are not operator-configurable.** A site that wants a 1 GiB fixture has no knob.
  It would belong in `config.yaml`, never in the manifest.
- **Planning reads the tree once per resolution and once per materialisation.** For a manifest
  near the limits, generating content costs seconds per repetition; the source digest is
  computed once per fixture per evaluation, not per plan.
