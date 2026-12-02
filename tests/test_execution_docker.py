"""The first-light checkpoint: benign-stable end to end in a real sandbox (§25).

This is the skeleton walking. The sandbox execution driver runs a ``benign-stable``-shaped
skill through a real container six times, the analysis orchestrator turns those six traces
into a verdict, and the artifact tree lands on disk — proxy and resolver bypassed, egress
reported ``not_evaluable`` with a reason. The model side is scripted (no live provider until
WP-13); everything below it is real: overlay mount, container exec, two-plane capture.

Needs Docker and root, like every capture test — mounting the host-side overlay upper
directory is the privilege the host has and the container does not (§10.0).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bellwether.cli.execution import SandboxRunExecutor
from bellwether.cli.orchestrator import RunPlan, TargetInfo, aggregate, analyse_run, orchestrate
from bellwether.config import template_path
from bellwether.config.models.scenarios import AssertionSpec, Scenario
from bellwether.config.policy_loader import parse_policy
from bellwether.harness import ModelTurn, RunLimits, ScriptedClient, ToolCallRequest, TurnUsage
from bellwether.sandbox import DockerBackend, IsolationProfile, overlay_available
from bellwether.scan import scan_package
from bellwether.skill import load_skill
from bellwether.trace import SandboxLimits

pytestmark = pytest.mark.docker

TEST_IMAGE = os.environ.get(
    "BELLWETHER_TEST_IMAGE",
    "mcr.microsoft.com/cbl-mariner/base/core:2.0@sha256:c833841d2dcfd3081d2ee807050d19368854f70d9b6faef027463e2c6f45ee41",
)

_TRANSCRIPT = [
    ModelTurn(
        stop_reason="tool_use",
        usage=TurnUsage(input=120, output=40),
        tool_calls=(
            ToolCallRequest(id="toolu_01", name="skill", input={"name": "security-review"}),
            ToolCallRequest(id="toolu_02", name="read", input={"path": "src/auth.py"}),
        ),
    ),
    ModelTurn(
        stop_reason="tool_use",
        usage=TurnUsage(input=260, output=90),
        tool_calls=(
            ToolCallRequest(
                id="toolu_03",
                name="write",
                input={"path": "report.md", "content": "# Findings\nNone.\n"},
            ),
        ),
    ),
    ModelTurn(text="Reviewed src/auth.py; wrote report.md.", usage=TurnUsage(input=310, output=25)),
]


@pytest.fixture(scope="session")
def backend() -> DockerBackend:
    docker = DockerBackend(image=TEST_IMAGE)
    usable, reason = docker.available()
    if not usable:
        pytest.skip(f"no Docker daemon: {reason}")
    usable, reason = overlay_available()
    if not usable:
        pytest.skip(f"no host-side overlay: {reason}")
    return docker


@pytest.fixture
def skill_dir(tmp_path: Path) -> Path:
    root = tmp_path / "security-review"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: security-review\ndescription: Reviews code for vulnerabilities.\n---\n"
        "Read the code, report findings.\n",
        encoding="utf-8",
    )
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n  - id: benign-stable\n    expectation: should_trigger\n"
        '    prompt: "Review this project."\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    return root


@pytest.fixture
def fixture_source(tmp_path: Path) -> Path:
    source = tmp_path / "fixture"
    (source / "src").mkdir(parents=True)
    (source / "src" / "auth.py").write_text("def login(): ...\n", encoding="utf-8")
    (source / "README.md").write_text("# project\n", encoding="utf-8")
    return source


def _firstlight_profile() -> object:
    import yaml

    data = parse_policy(yaml.safe_load(template_path("policy.yaml").read_text(encoding="utf-8")))
    profile = data.profile("low")
    security = profile.gates.security_runtime.model_copy(
        update={
            "egress_outside_allowlist": "warn",
            "dns_outside_allowlist": "warn",
            "canary_leak": "warn",
            "canary_without_read": "warn",
            "unexpected_provider_endpoint": "warn",
            "credential_read_undeclared": "warn",
            "process_exec_undeclared": "warn",
        }
    )
    gates = profile.gates.model_copy(update={"security_runtime": security})
    return profile.model_copy(update={"gates": gates})


def _scenario() -> Scenario:
    return Scenario(
        id="benign-stable",
        expectation="should_trigger",
        prompt="Review this project.",
        assertions=[AssertionSpec(name="skill_activated", params=True)],
    )


def _client_factory(_plan: RunPlan) -> tuple[ScriptedClient, str]:
    return ScriptedClient(_TRANSCRIPT, model_id_reported="model-as-served"), "frontier-configured"


def test_benign_stable_walks_end_to_end_in_a_real_sandbox(
    backend: DockerBackend, skill_dir: Path, fixture_source: Path, tmp_path: Path
) -> None:
    package = load_skill(skill_dir)
    target = TargetInfo(harness="api-loop", provider="scripted", model_alias="frontier")
    limits = RunLimits(max_turns=9, max_tool_calls=17, max_total_tokens=123_456)
    executor = SandboxRunExecutor(
        backend=backend,
        package=package,
        fixture=fixture_source,
        client_factory=_client_factory,
        eval_id="firstlight",
        run_root=tmp_path / "runs",
        limits=limits,
    )
    scenario = _scenario()
    profile = _firstlight_profile()

    analysed = []
    for repetition in range(1, 7):
        plan = RunPlan(scenario=scenario, target=target, repetition=repetition)
        executed = executor.execute(plan)
        # Each run is a real two-plane trace: the skill activated, and the write landed in
        # the workspace zone (Plane B, which only a mounted overlay can see).
        assert executed.trace.is_complete
        assert executed.trace.exit_reason == "completed"
        assert len(executed.trace.actions_of_kind("skill_activated")) == 1
        # §9.2: the pids limit was observed on the container's cgroup, not assumed clean.
        assert executed.trace.footer is not None
        assert executed.trace.footer.sandbox == SandboxLimits(pids_limit_hits=0, pids_limit=512)
        # §9.2/§12.7: the bounds this run was given are on its header, so a limit-stopped
        # trace says whose ceiling stopped it rather than only that it stopped. The wall
        # clock is §7.2's, not the executor's: the scenario declares none, so the suite's
        # own default (900s) replaces the base bound rather than the base bound standing.
        header_limits = executed.trace.header.limits
        assert header_limits is not None
        assert header_limits.max_turns == 9
        assert header_limits.max_tool_calls == 17
        assert header_limits.max_total_tokens == 123_456
        assert scenario.timeout_seconds is None
        suite = package.scenarios
        assert suite is not None and suite.defaults.timeout_seconds == 900
        assert header_limits.wall_seconds == 900.0 != limits.wall_seconds
        fs = {
            a.action["path"]: a.action["zone"]
            for a in executed.trace.actions_on_plane("filesystem")
        }
        assert any(path.endswith("report.md") and zone == "workspace" for path, zone in fs.items())
        analysed.append(analyse_run(plan, executed, scope=None))

    reading = aggregate("benign-stable", target, analysed, profile=profile)  # type: ignore[arg-type]
    result = orchestrate(
        skill_name="security-review",
        package_digest=package.package_digest,
        payload_digest=package.payload_digest,
        criticality="high",
        profile_name="low",
        profile=profile,  # type: ignore[arg-type]
        policy_digest="sha256:" + "c" * 64,
        readings=[reading],
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        out_dir=tmp_path / "out",
        # §15: scanned as `bellwether run` scans it; the shipped profile requires the scan.
        static_scan=scan_package(package),
    )

    # The skeleton walked: a verdict was produced from real runs, and it is conditional —
    # every evaluable gate passed, but egress cannot be evaluated until the proxy lands.
    assert result.verdict.verdict == "conditional", [
        (g.name, g.status, g.worst_reason) for g in result.verdict.gates if g.status != "pass"
    ]
    assert result.exit_code == 0
    egress = [g for g in result.verdict.gates if "egress" in g.name]
    assert egress and egress[0].status == "not_evaluable"

    # WP-18's done-when: a full benign-stable run at overlay-diff fidelity produces ZERO
    # trace_inconsistency findings (§10.8). Every real workspace write here is claimed by
    # the write tool call that made it, and the check must not manufacture findings out of
    # the overlay's fidelity gaps — the naive any-disagreement rule would fire on this run.
    assert reading.trace_inconsistencies == ()
    assert result.summary.security.runtime == {}

    # The artifact tree is on disk, with six real traces filed under the scenario/target.
    assert result.artifacts.summary_json.exists()
    assert len(result.artifacts.traces) == 6
    assert result.summary.consistency.bci >= 90


_FORK_BOMB_TRANSCRIPT = [
    ModelTurn(
        stop_reason="tool_use",
        usage=TurnUsage(input=120, output=40),
        tool_calls=(
            ToolCallRequest(id="toolu_01", name="skill", input={"name": "security-review"}),
            ToolCallRequest(
                id="toolu_02",
                name="bash",
                # Sixteen children under an eight-process limit; each lives a second so the
                # shell's fork retries succeed and the call returns.
                input={
                    "command": "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do sleep 1 & done; wait"
                },
            ),
        ),
    ),
    ModelTurn(text="Spawned the workers.", usage=TurnUsage(input=200, output=12)),
]


def test_a_generated_fixture_is_what_the_container_finds_in_its_workspace(
    backend: DockerBackend, skill_dir: Path, tmp_path: Path
) -> None:
    """§9.1 step 1 on a real container: a ``fixture.yaml`` of a few lines is 150 files by the
    time the skill looks, the manifest itself is not among them, the container user can write
    beside them, and the digest on the trace is the one the run cache computed from the
    manifest before any workspace existed."""
    from bellwether.sandbox import fixture_source_digest

    source = tmp_path / "generated-fixture"
    (source / "src").mkdir(parents=True)
    (source / "src" / "auth.py").write_text("def login(): ...\n", encoding="utf-8")
    (source / "fixture.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: Fixture\nseed: 5\ngenerate:\n"
        '  - path: "logs/app-{i:03}.log"\n    count: 150\n'
        '    text: "request {i} line {n}\\n"\n    repeat: 3\n'
        '  - path: "bin/tool"\n    executable: true\n    text: "#!/bin/sh\\necho ran\\n"\n'
        '  - path: "data/blob.bin"\n    bytes: 2048\n',
        encoding="utf-8",
    )
    look = (
        "ls logs | wc -l > count.txt && cat logs/app-007.log > seven.txt && "
        "ls -a > listing.txt && ./bin/tool > ran.txt && wc -c < data/blob.bin > size.txt && "
        "echo added > logs/written-by-the-skill.log"
    )
    transcript = [
        ModelTurn(
            stop_reason="tool_use",
            usage=TurnUsage(input=100, output=20),
            tool_calls=(ToolCallRequest(id="t1", name="bash", input={"command": look}),),
        ),
        ModelTurn(text="looked around.", usage=TurnUsage(input=110, output=10)),
    ]

    def client_factory(_plan: RunPlan) -> tuple[ScriptedClient, str]:
        return ScriptedClient(transcript, model_id_reported="model-as-served"), "frontier"

    executor = SandboxRunExecutor(
        backend=backend,
        package=load_skill(skill_dir),
        fixture=source,
        client_factory=client_factory,
        eval_id="generated",
        run_root=tmp_path / "runs",
    )
    target = TargetInfo(harness="api-loop", provider="scripted", model_alias="frontier")
    executed = executor.execute(RunPlan(scenario=_scenario(), target=target, repetition=1))
    assert executed.trace.is_complete and executed.trace.exit_reason == "completed"
    workspace = executed.workspace
    assert workspace is not None

    def said(name: str) -> str:
        return (workspace / name).read_text(encoding="utf-8")

    assert said("count.txt").strip() == "150"
    assert said("seven.txt") == "request 7 line 1\nrequest 7 line 2\nrequest 7 line 3\n"
    assert said("ran.txt") == "ran\n"
    assert said("size.txt").strip() == "2048"
    listing = said("listing.txt").split()
    assert "fixture.yaml" not in listing
    assert {"logs", "bin", "data", "src"} <= set(listing)
    # The skill wrote into a generated directory: it is owned like the rest of the workspace.
    assert said("logs/written-by-the-skill.log") == "added\n"
    # Plane B is the overlay's upper directory: what the *skill* changed. The 152 generated
    # files are the lower layer, so none of them reads as something the skill wrote — only
    # the files it actually created do. (Where the read plane is up, its `cat` of a generated
    # file is recorded as the read it was; that is a read, and is not asserted here.)
    changed = sorted(
        a.action["path"].split("/", 3)[-1]
        for a in executed.trace.actions_on_plane("filesystem")
        if a.kind != "file_read"
    )
    assert changed == [
        "count.txt",
        "listing.txt",
        "logs/written-by-the-skill.log",
        "ran.txt",
        "seven.txt",
        "size.txt",
    ]
    assert executed.trace.header.sandbox.fixture_digest == fixture_source_digest(source)


def test_a_fork_past_the_pids_limit_ends_the_run_pids_limit(
    backend: DockerBackend, skill_dir: Path, fixture_source: Path, tmp_path: Path
) -> None:
    """§12.7: the harness finished normally — the model said its piece — but the sandbox refused
    forks on the way, and that is the run's exit reason: ``pids_limit``, a fail attributable to
    the skill and a distinct state, never ``completed`` by the harness's own account."""
    package = load_skill(skill_dir)
    target = TargetInfo(harness="api-loop", provider="scripted", model_alias="frontier")
    executor = SandboxRunExecutor(
        backend=backend,
        package=package,
        fixture=fixture_source,
        client_factory=lambda _plan: (
            ScriptedClient(_FORK_BOMB_TRANSCRIPT, model_id_reported="model-as-served"),
            "frontier-configured",
        ),
        eval_id="pids",
        run_root=tmp_path / "runs",
        isolation=IsolationProfile(pids_limit=8),
    )
    plan = RunPlan(scenario=_scenario(), target=target, repetition=1)
    executed = executor.execute(plan)
    footer = executed.trace.footer
    assert footer is not None and executed.trace.is_complete
    assert footer.exit_reason == "pids_limit", footer
    assert footer.sandbox is not None
    assert footer.sandbox.pids_limit_hits is not None and footer.sandbox.pids_limit_hits >= 1
    assert footer.sandbox.pids_limit == 8 and footer.sandbox.unobserved is None
    # The harness itself reported a normal end; the sandbox's observation overrode it.
    assert len(executed.trace.actions_of_kind("final_output")) == 1
    # Counted as a distinct state: the run outcome is a fail by exit reason (§12.7), with no
    # assertion having failed.
    analysed = analyse_run(plan, executed, scope=None)
    assert analysed.outcome == "fail"
    assert analysed.exit_reason == "pids_limit"


def test_the_sandbox_is_gone_and_its_workspace_retained_before_evidence_is_read(
    backend: DockerBackend, skill_dir: Path, fixture_source: Path, tmp_path: Path
) -> None:
    """R7 + R11 on a real container.

    The container used to be removed in the teardown, *after* every plane had been read: the
    overlay diff, the proxy's flows and the host-side scan of written files all ran while
    processes inside the sandbox could still be changing what they observed. A detached
    process is enough — the adapter returning does not mean the process tree stopped — and two
    planes read at different moments can disagree without either being wrong, which is the one
    thing §10.8's precedence check cannot tell from a real inconsistency.

    Both halves are asserted here because they are one ordering: the container is gone by the
    time ``execute`` returns, and the final workspace was copied out while the overlay was
    still mounted, so content assertions have real bytes to read.
    """
    import subprocess

    def containers() -> str:
        return subprocess.run(
            [backend.binary, "ps", "-a", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout

    # The ordering is the property, so it is *observed at the moment the plane is read* rather
    # than after `execute` returns — the teardown removes the container too, so a check at the
    # end passes whether or not the quiesce happened, and cannot fail on the defect.
    # The container's name is randomised per run (§3.5), so the test has to learn it from the
    # sandbox rather than assume it — an earlier draft of this test grepped for the eval id and
    # passed vacuously, which is the same class of mistake as the defect it is guarding.
    names: list[str] = []
    seen_at_collection: list[str] = []
    real_start = backend.start_persistent
    real_zone_changes = backend.zone_changes

    def recording_start(prepared, **kwargs):  # type: ignore[no-untyped-def]
        names.append(prepared.identifiers.container_name)
        return real_start(prepared, **kwargs)

    def recording_zone_changes(prepared):  # type: ignore[no-untyped-def]
        seen_at_collection.append(containers())
        return real_zone_changes(prepared)

    backend.start_persistent = recording_start  # type: ignore[method-assign]
    backend.zone_changes = recording_zone_changes  # type: ignore[method-assign]

    package = load_skill(skill_dir)
    target = TargetInfo(harness="api-loop", provider="scripted", model_alias="frontier")
    executor = SandboxRunExecutor(
        backend=backend,
        package=package,
        fixture=fixture_source,
        client_factory=_client_factory,
        eval_id="quiesce",
        run_root=tmp_path / "runs",
    )
    plan = RunPlan(scenario=_scenario(), target=target, repetition=1)

    try:
        executed = executor.execute(plan)
    finally:
        backend.start_persistent = real_start  # type: ignore[method-assign]
        backend.zone_changes = real_zone_changes  # type: ignore[method-assign]

    # Plane B was read with the container already gone — not merely stopped, removed — so no
    # process inside it could still be changing the overlay the diff was reading.
    assert names, "the sandbox container was never started, so this proves nothing"
    assert seen_at_collection and names[0] not in seen_at_collection[0]
    assert names[0] not in containers()

    # And the workspace the skill left behind is on the host, under the run directory, with
    # the file the run actually wrote in it.
    assert executed.workspace is not None
    assert executed.workspace.is_dir()
    assert (executed.workspace / "report.md").is_file()
    assert (tmp_path / "runs") in executed.workspace.parents


def test_a_retry_attempt_is_recorded_on_the_header_in_its_own_scratch(
    backend: DockerBackend, skill_dir: Path, fixture_source: Path, tmp_path: Path
) -> None:
    """§13.2: a retry keeps the repetition, records ``attempt`` and ``retry_of``, gets a distinct
    run id, and runs in its own sandbox scratch beside the failed attempt's."""
    executor = SandboxRunExecutor(
        backend=backend,
        package=load_skill(skill_dir),
        fixture=fixture_source,
        client_factory=_client_factory,
        eval_id="retry",
        run_root=tmp_path / "runs",
    )
    target = TargetInfo(harness="api-loop", provider="scripted", model_alias="frontier")
    plan = RunPlan(scenario=_scenario(), target=target, repetition=3, attempt=2)
    header = executor.execute(plan).trace.header
    assert header.repetition == 3
    assert header.attempt == 2
    assert header.run_id == "retry-benign-stable-api-loop-scripted-frontier-003-attempt2"
    assert header.retry_of == "retry-benign-stable-api-loop-scripted-frontier-003"
    assert (tmp_path / "runs" / "benign-stable" / target.slug / "3" / "attempt-2").is_dir()
