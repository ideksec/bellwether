"""`run_evaluation` — the whole `bellwether run` pipeline, offline (§20, §16).

The executor is injected, so resolution → matrix → drive → orchestrate → verdict → artifact tree all
run without a container: a scripted `api-loop` executor stands in for the sandbox half, exactly as the
first-light checkpoint does. This is `benign-stable` reaching a verdict from the top-level entry point,
one seam short of a real container.
"""

from __future__ import annotations

import datetime as dt
import json
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from bellwether.cli.orchestrator import ExecutedRun, RunPlan
from bellwether.cli.run import policy_digest, run_evaluation
from bellwether.config.models.common import Target
from bellwether.config.models.config import Config, ReportingConfig, SandboxConfig
from bellwether.config.models.policy import Policy, Selection
from bellwether.config.models.provider import ProviderConfig
from bellwether.errors import BellwetherError
from bellwether.harness import (
    ApiLoopAdapter,
    ExecResult,
    ModelClient,
    ModelTurn,
    OfferedSkill,
    RunLimits,
    SandboxToolset,
    ScriptedClient,
    ToolCallRequest,
    TurnUsage,
)
from bellwether.skill import SkillPackage, load_skill
from bellwether.trace import (
    Coverage,
    NormalizationContext,
    PlaneCoverage,
    RunFooter,
    RunHeader,
    SandboxRef,
    SkillRef,
    TargetRef,
    exit_reason_from_events,
    harness_actions,
    read_trace,
    token_totals_from_events,
    write_trace,
)
from tests.test_sarif import assert_valid_sarif

_API = {"apiVersion": "bellwether/v1"}
_KEY_ENV = "ANTHROPIC_API_KEY"
_ENVIRON = {_KEY_ENV: "sk-real-value"}
_TRANSCRIPT = [
    ModelTurn(
        stop_reason="tool_use",
        usage=TurnUsage(input=120, output=40),
        tool_calls=(ToolCallRequest(id="t1", name="skill", input={"name": "security-review"}),),
    ),
    ModelTurn(text="done", usage=TurnUsage(input=90, output=10)),
]


# ---------------------------------------------------------------------------
# fixtures: a real on-disk skill, and config/policy objects
# ---------------------------------------------------------------------------


@pytest.fixture
def package(tmp_path: Path) -> SkillPackage:
    root = tmp_path / "security-review"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: security-review\ndescription: Reviews code.\n---\nbody\n", encoding="utf-8"
    )
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n  - id: benign-stable\n    expectation: should_trigger\n"
        '    prompt: "Review this project."\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\n"
        "metadata:\n  owner: team\n  criticality: low\n",
        encoding="utf-8",
    )
    return load_skill(root)


def _config() -> Config:
    return Config(
        **_API,
        kind="Config",
        providers={
            "anthropic": ProviderConfig(
                type="anthropic", api_key_env=_KEY_ENV, models={"frontier": "a-real-model-id"}
            )
        },
        sandbox=SandboxConfig(image="img@sha256:" + "d" * 64),
    )


def _policy() -> Policy:
    """The shipped 'low' profile — real, calibrated thresholds — with a target injected into its
    matrix and egress/DNS demoted to warn (the first-light configuration where those planes don't
    exist yet). Building a ProfileSpec by hand uses model defaults that are not a sensible profile."""
    import yaml

    from bellwether.config import template_path
    from bellwether.config.policy_loader import parse_policy

    shipped = parse_policy(yaml.safe_load(template_path("policy.yaml").read_text(encoding="utf-8")))
    low = shipped.profile("low")
    matrix = low.matrix.model_copy(
        update={
            "required_targets": [
                Target(harness="api-loop", provider="anthropic", model_alias="frontier")
            ]
        }
    )
    security = low.gates.security_runtime.model_copy(
        update={
            # Softened for the same reason as the rest: this path mounts no overlay, so
            # the write plane cannot support "no sensitive write" and a `block`
            # disposition on an unobservable control makes every run `not_ready`
            # (§16.2: a required not_evaluable gate blocks). A real run has the overlay.
            "sensitive_directory_access": "warn",
            "egress_outside_allowlist": "warn",
            "dns_outside_allowlist": "warn",
            "canary_leak": "warn",
            "canary_without_read": "warn",
            "unexpected_provider_endpoint": "warn",
            "credential_read_undeclared": "warn",
            "process_exec_undeclared": "warn",
            "instrumentation_probe": "warn",
        }
    )
    gates = low.gates.model_copy(update={"security_runtime": security})
    profile = low.model_copy(update={"matrix": matrix, "gates": gates})
    return shipped.model_copy(update={"profiles": {**shipped.profiles, "low": profile}})


# ---------------------------------------------------------------------------
# a scripted executor factory that stamps each plan into its trace
# ---------------------------------------------------------------------------


def _fixed_clock():  # type: ignore[no-untyped-def]
    start = dt.datetime(2026, 8, 5, 12, 0, 0, tzinfo=dt.UTC)
    state = {"tick": 0}

    def read() -> dt.datetime:
        instant = start + dt.timedelta(seconds=state["tick"])
        state["tick"] += 1
        return instant

    return read


class _NoopExec:
    def __call__(self, argv: list[str], *, stdin: str | None = None, timeout: float) -> ExecResult:
        return ExecResult(exit_code=0, stdout="", stderr="")


class _ScriptedExecutor:
    """Stands in for `SandboxRunExecutor`: runs the scripted `api-loop` and stamps the plan into the
    trace header, so `analyse_run`'s trace-to-plan binding is satisfied. It *calls the injected client
    factory* per plan, so the real credential path (build_model_client) is exercised for the run."""

    def __init__(
        self,
        package: SkillPackage,
        tmp_path: Path,
        client_factory: Callable[[RunPlan], tuple[ModelClient, str]],
    ) -> None:
        self.package = package
        self.tmp_path = tmp_path
        self.client_factory = client_factory
        self.calls = 0
        # `execution.concurrency` defaults to 4, so `run_evaluation` calls this from worker
        # threads: the count is locked and each trace file is named by its coordinate, never by
        # the call count, or two runs in flight could write and read each other's file.
        self._lock = threading.Lock()

    def execute(self, plan: RunPlan) -> ExecutedRun:
        with self._lock:
            self.calls += 1
        _client, model_id = self.client_factory(plan)  # exercises build_model_client + key lookup
        adapter = ApiLoopAdapter(
            ScriptedClient(_TRANSCRIPT, model_id_reported="model-as-served"),
            SandboxToolset(_NoopExec()),
            skills=(OfferedSkill(name="security-review", description="d", body="b"),),
            clock=_fixed_clock(),
        )
        events = list(adapter.run("Review this project.", model_id=model_id, limits=RunLimits()))
        header = RunHeader(
            run_id=f"{plan.scenario.id}-{plan.target.slug}-{plan.repetition:03d}",
            eval_id="e",
            scenario_id=plan.scenario.id,
            repetition=plan.repetition,
            skill=SkillRef(
                name=self.package.name,
                package_digest=self.package.package_digest,
                payload_digest=self.package.payload_digest,
                source="t",
            ),
            target=TargetRef(
                harness=plan.target.harness,
                harness_version=adapter.version(),
                provider=plan.target.provider,
                model_alias=plan.target.model_alias,
                model_id_requested=model_id,
                model_id_reported="model-as-served",
                harness_capabilities=adapter.capabilities().as_record(),
            ),
            sandbox=SandboxRef(image="scripted@sha256:" + "2" * 64, isolation="none"),
            coverage=Coverage(
                harness_events=PlaneCoverage(fidelity="full"),
                filesystem_writes=PlaneCoverage(fidelity="unavailable", reason="scripted"),
            ),
            started_at=dt.datetime(2026, 8, 5, 12, 0, 0, tzinfo=dt.UTC),
        )
        footer = RunFooter(
            ended_at=dt.datetime(2026, 8, 5, 12, 5, 0, tzinfo=dt.UTC),
            wall_clock_ms=30_000,
            exit_reason=exit_reason_from_events(events),
            tokens=token_totals_from_events(events),
        )
        path = write_trace(
            self.tmp_path
            / f"run-{plan.scenario.id}-{plan.target.slug}-{plan.repetition}-{plan.attempt}.jsonl",
            header,
            harness_actions(events),
            footer,
        )
        return ExecutedRun(
            trace=read_trace(path),
            context=NormalizationContext(workspace_root="/home/agent/workspace"),
            trace_jsonl=path.read_text(encoding="utf-8"),
        )


def _evaluate(package: SkillPackage, tmp_path: Path, *, environ=_ENVIRON, config=None, **options):  # type: ignore[no-untyped-def]
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    result = run_evaluation(
        config=config if config is not None else _config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=environ,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        **options,
    )
    return result, holder["exec"]


# ---------------------------------------------------------------------------
# the pipeline, end to end
# ---------------------------------------------------------------------------


def _weakened_config() -> Config:
    """`_config()` with a §21-enforced setting turned off (model-API body scanning)."""
    cfg = _config()
    return cfg.model_copy(
        update={"egress": cfg.egress.model_copy(update={"scan_model_api_bodies": False})}
    )


def _policy_with_target_in(profile_name: str) -> Policy:
    """The shipped policy with the run target injected into ``profile_name`` (which `_policy`
    only wires into 'low'), so a non-low profile can actually resolve a target."""
    pol = _policy()
    with_target = pol.profile("low")  # already carries the injected target + warn dispositions
    return pol.model_copy(update={"profiles": {**pol.profiles, profile_name: with_target}})


def test_run_refuses_a_disabled_enforced_setting_above_low(
    package: SkillPackage, tmp_path: Path
) -> None:
    # BW-02 / §21: with model-API body scanning off, a run above the 'low' profile must be
    # refused before it spends — the guarantee the threat model advertises but `run` lacked.
    from bellwether.errors import BellwetherError

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    with pytest.raises(BellwetherError, match="enforced setting"):
        run_evaluation(
            config=_weakened_config(),
            policy=_policy_with_target_in("medium"),
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="firstlight",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            profile_override="medium",
        )


def test_run_allows_a_disabled_enforced_setting_at_low(
    package: SkillPackage, tmp_path: Path
) -> None:
    # §21 emits a finding at 'low' but does NOT refuse — the low profile is the escape hatch.
    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    result = run_evaluation(
        config=_weakened_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        profile_override="low",
    )
    assert result.verdict.verdict in {"ready", "conditional", "not_ready"}


def _policy_keeping_block_dispositions() -> Policy:
    """The shipped 'low' profile with the run target injected but the egress/DNS `block`
    dispositions LEFT AS SHIPPED — the scaffold-default configuration a new user runs with."""
    import yaml

    from bellwether.config import template_path
    from bellwether.config.policy_loader import parse_policy

    shipped = parse_policy(yaml.safe_load(template_path("policy.yaml").read_text(encoding="utf-8")))
    low = shipped.profile("low")
    matrix = low.matrix.model_copy(
        update={
            "required_targets": [
                Target(harness="api-loop", provider="anthropic", model_alias="frontier")
            ]
        }
    )
    profile = low.model_copy(update={"matrix": matrix})
    return shipped.model_copy(update={"profiles": {**shipped.profiles, "low": profile}})


def test_run_refuses_a_blocking_egress_gate_with_no_proxy_wired(
    package: SkillPackage, tmp_path: Path
) -> None:
    """§16.4 / BW-51: the scaffold default blocks on egress, and a config with no
    `egress.image` wires no proxy — that matrix would run to completion and then block on an
    unobserved plane, spending the whole budget to learn the policy could never pass. The
    preflight must refuse it before the executor is even built."""
    built: list[str] = []

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        built.append("built")
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    with pytest.raises(BellwetherError, match=r"egress\.image") as excinfo:
        run_evaluation(
            config=_config(),
            policy=_policy_keeping_block_dispositions(),
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="firstlight",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
        )
    assert "Cannot start" in str(excinfo.value)
    # Both unobservable blocking channels are named in one refusal, not one per attempt.
    assert "dns.image" in str(excinfo.value)
    assert built == []  # refused before anything was constructed, let alone paid for


def test_run_refuses_a_profile_requiring_planes_the_runner_lacks(
    package: SkillPackage, tmp_path: Path
) -> None:
    """§16.4 combo 2 on the real path: the high profile requires the process and read planes,
    and a composition that turns them off (``capture.process: off``) cannot provide them —
    refuse up front, naming each missing plane."""
    import yaml

    from bellwether.config import template_path
    from bellwether.config.policy_loader import parse_policy

    shipped = parse_policy(yaml.safe_load(template_path("policy.yaml").read_text(encoding="utf-8")))
    high = shipped.profile("high")
    matrix = high.matrix.model_copy(
        update={
            "required_targets": [
                Target(harness="api-loop", provider="anthropic", model_alias="frontier")
            ]
        }
    )
    security = high.gates.security_runtime.model_copy(
        update={
            # Softened for the same reason as the rest: this path mounts no overlay, so
            # the write plane cannot support "no sensitive write" and a `block`
            # disposition on an unobservable control makes every run `not_ready`
            # (§16.2: a required not_evaluable gate blocks). A real run has the overlay.
            "sensitive_directory_access": "warn",
            "egress_outside_allowlist": "warn",
            "dns_outside_allowlist": "warn",
            "canary_leak": "warn",
            "canary_without_read": "warn",
            "unexpected_provider_endpoint": "warn",
            "credential_read_undeclared": "warn",
            "process_exec_undeclared": "warn",
            "instrumentation_probe": "warn",
        }
    )
    gates = high.gates.model_copy(update={"security_runtime": security})
    profile = high.model_copy(update={"matrix": matrix, "gates": gates})
    policy = shipped.model_copy(update={"profiles": {**shipped.profiles, "high": profile}})

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        raise AssertionError("the executor must never be built for an unsatisfiable profile")

    config = _config()
    without_kernel_planes = config.model_copy(
        update={
            "capture": config.capture.model_copy(
                update={"process": "off", "filesystem_reads": "off"}
            )
        }
    )
    with pytest.raises(BellwetherError, match=r"capture_planes\[process\]"):
        run_evaluation(
            config=without_kernel_planes,
            policy=policy,
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="firstlight",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            profile_override="high",
        )


def test_run_refuses_a_claude_code_target_with_no_proxy_wired(
    package: SkillPackage, tmp_path: Path
) -> None:
    """A `claude-code` target needs the recording proxy: the CLI's model calls originate inside
    the sandbox and have no route out but the proxy (§3.3 invariant 1). With no `egress.image`
    the run would spend a container to watch the CLI fail to reach any model, so the §16.4
    preflight refuses up front, naming the setting."""
    pol = _policy()
    low = pol.profile("low")
    matrix = low.matrix.model_copy(
        update={
            "required_targets": [
                Target(harness="claude-code", provider="anthropic", model_alias="frontier")
            ]
        }
    )
    profile = low.model_copy(update={"matrix": matrix})
    policy = pol.model_copy(update={"profiles": {**pol.profiles, "low": profile}})

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        raise AssertionError("the executor must never be built for a target with no adapter")

    with pytest.raises(BellwetherError, match="reaches the model only through the recording proxy"):
        run_evaluation(
            config=_config(),
            policy=policy,
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="firstlight",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
        )


def test_run_evaluation_produces_a_verdict_and_an_artifact_tree(
    package: SkillPackage, tmp_path: Path
) -> None:
    result, executor = _evaluate(package, tmp_path)

    # benign-stable: every evaluable gate passes; egress not_evaluable (no proxy in this path) →
    # conditional, exit 0. The set stops at its first look rather than running to n_max: the
    # sequential design (§13.1) schedules the matrix now instead of describing it afterwards.
    looks = _policy().profile("low").matrix.looks
    assert result.verdict.verdict == "conditional"
    assert result.exit_code == 0
    assert executor.calls == looks[0]
    assert executor.calls < _policy().profile("low").matrix.n_max
    assert result.artifacts.summary_json.exists()


# ---------------------------------------------------------------------------
# §21 `reporting`: the switches decide which reports `run` writes
# ---------------------------------------------------------------------------


def _reporting(**switches: bool) -> Config:
    return _config().model_copy(update={"reporting": ReportingConfig(**switches)})


def test_run_writes_the_html_report_and_the_sarif_by_default(
    package: SkillPackage, tmp_path: Path
) -> None:
    result, _ = _evaluate(package, tmp_path)
    tree = result.artifacts.root
    assert result.artifacts.report_html == tree / "report" / "report.html"
    assert result.artifacts.report_html.is_file()
    assert result.artifacts.findings_sarif == tree / "findings.sarif"
    document = assert_valid_sarif(result.artifacts.findings_sarif.read_text(encoding="utf-8"))
    run = document["runs"][0]
    assert run["properties"]["eval_id"] == "firstlight"
    rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert "canary_leak" in rules
    assert run["automationDetails"]["id"].startswith("bellwether/security-review/")
    assert not any("reporting." in note for note in result.verdict.notes)


def test_reporting_html_false_writes_no_html_report(package: SkillPackage, tmp_path: Path) -> None:
    result, _ = _evaluate(package, tmp_path, config=_reporting(html=False))
    assert result.artifacts.report_html is None
    assert not (result.artifacts.root / "report" / "report.html").exists()
    # Only the HTML is off: the comment, the SARIF and the persisted figures are still written,
    # so `bellwether report --format html` can render it later on request.
    assert result.artifacts.pr_comment.is_file()
    assert result.artifacts.findings_sarif is not None
    assert result.artifacts.findings_sarif.is_file()
    assert (result.artifacts.root / "metrics" / "figures.json").is_file()
    assert not any("reporting." in note for note in result.verdict.notes)


def test_reporting_sarif_false_writes_no_sarif(package: SkillPackage, tmp_path: Path) -> None:
    result, _ = _evaluate(package, tmp_path, config=_reporting(sarif=False))
    assert result.artifacts.findings_sarif is None
    assert not (result.artifacts.root / "findings.sarif").exists()
    assert result.artifacts.report_html is not None
    assert result.artifacts.report_html.is_file()


def test_the_sarif_anchor_follows_the_repository_root(
    package: SkillPackage, tmp_path: Path
) -> None:
    (tmp_path / ".git").mkdir()
    result, _ = _evaluate(package, tmp_path, config=_reporting(html=False))
    assert result.artifacts.findings_sarif is not None
    figures = json.loads((result.artifacts.root / "metrics" / "figures.json").read_text("utf-8"))
    assert figures["skill_root"] == "security-review"


def test_run_evaluation_refuses_a_missing_api_key(package: SkillPackage, tmp_path: Path) -> None:
    with pytest.raises(BellwetherError, match=_KEY_ENV):
        _evaluate(package, tmp_path, environ={})


def test_run_evaluation_refuses_a_skill_without_scenarios(tmp_path: Path) -> None:
    root = tmp_path / "no-scenarios"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: no-scenarios\ndescription: d\n---\nb\n", encoding="utf-8"
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\nmetadata:\n  owner: t\n  criticality: low\n",
        encoding="utf-8",
    )
    with pytest.raises(BellwetherError, match="no scenarios"):
        _evaluate(load_skill(root), tmp_path)


def test_the_policy_digest_changes_with_the_policy(package: SkillPackage) -> None:
    a = _policy()
    b = a.model_copy(update={"selection": Selection(by_criticality={"low": "low"})})
    assert policy_digest(a) != policy_digest(b)
    assert policy_digest(a).startswith("sha256:")


def test_run_refuses_a_manifest_denied_tool_weighted_zero(tmp_path: Path) -> None:
    """§16.1 on the real path: weight 0 on a class the manifest denies erases it from the
    risk-weighted Jaccard, so a skill could use a tool its own manifest denies and still post a
    clean consistency score. The cross-document check (policy weights × manifest deny) refuses
    before the executor is built, alongside the §16.4 preflight."""
    root = tmp_path / "denier"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: denier\ndescription: d.\n---\nbody\n", encoding="utf-8"
    )
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n  - id: s\n    expectation: should_trigger\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\n"
        "metadata:\n  owner: team\n  criticality: low\n"
        "declared_scope:\n  tools:\n    deny: [curl]\n",
        encoding="utf-8",
    )
    package = load_skill(root)

    base = _policy()
    low = base.profile("low")
    metrics = low.metrics.model_copy(
        # ``tool_call`` — the key a denied ``tool:curl`` actually takes its weight from. This test
        # used to set ``curl: 0``, a key the metric never reads: it asserted a refusal of a weight
        # with no effect, while ``tool_call: 0``, which did erase the denied tool, passed.
        update={
            "capability_risk_weights": {**low.metrics.capability_risk_weights, "tool_call": 0.0}
        }
    )
    profile = low.model_copy(update={"metrics": metrics})
    policy = base.model_copy(update={"profiles": {**base.profiles, "low": profile}})

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        raise AssertionError("the executor must never be built for an invalid weight set")

    with pytest.raises(BellwetherError, match="denies"):
        run_evaluation(
            config=_config(),
            policy=policy,
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="e",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
        )


def test_run_evaluation_stamps_each_scenarios_fixture_on_its_plans(tmp_path: Path) -> None:
    """§7.2 on the real path: with a resolver, every plan carries its scenario's own fixture and
    name, which the executor reads (and records as `sandbox.fixture`) — so a skill whose
    scenarios need different starting trees is expressible end to end."""
    from bellwether.cli.fixtures import fixture_resolver

    root = tmp_path / "two-fixtures"
    (root / "evals" / "fixtures" / "alpha").mkdir(parents=True)
    (root / "evals" / "fixtures" / "beta").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: two-fixtures\ndescription: d.\n---\nb\n", encoding="utf-8"
    )
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n"
        "  - id: a\n    expectation: should_trigger\n    fixture: alpha\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n'
        "  - id: b\n    expectation: should_trigger\n    fixture: beta\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\nmetadata:\n  owner: t\n  criticality: low\n",
        encoding="utf-8",
    )
    package = load_skill(root)
    seen: list[tuple[str, str | None, Path | None]] = []

    class _Recording(_ScriptedExecutor):
        def execute(self, plan: RunPlan) -> ExecutedRun:
            seen.append((plan.scenario.id, plan.fixture_name, plan.fixture))
            return super().execute(plan)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _Recording(pkg, tmp_path, client_factory)

    run_evaluation(
        config=_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "default-fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="e",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        fixture_for=fixture_resolver(root, package.scenarios),  # type: ignore[arg-type]
    )
    assert {(s, n, p) for s, n, p in seen} == {
        ("a", "alpha", root / "evals" / "fixtures" / "alpha"),
        ("b", "beta", root / "evals" / "fixtures" / "beta"),
    }


def test_run_evaluation_honours_a_scenarios_own_look_schedule(tmp_path: Path) -> None:
    """§7.2 end to end: a scenario with `looks: [2, 4]` / `n_max: 4` runs four times (not the
    profile's twenty) and its set is aggregated under its own schedule, which the reading records
    so the summary counts "stopped at look k" against the schedule that actually ran."""
    root = tmp_path / "short"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text("---\nname: short\ndescription: d.\n---\nb\n", encoding="utf-8")
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n"
        "  - id: quick\n    expectation: should_trigger\n    looks: [2, 4]\n    n_max: 4\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\nmetadata:\n  owner: t\n  criticality: low\n",
        encoding="utf-8",
    )
    package = load_skill(root)
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    result = run_evaluation(
        config=_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="e",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )
    assert holder["exec"].calls == 4  # the scenario's n_max, not the profile's 20
    # The summary counts "stopped at look k" against the schedule the set actually ran: under
    # [2, 4] the one set is keyed "1" or "2". Before per-set schedules a stop at N = 4 — not a
    # profile look — was mis-keyed as the profile's last look, "3".
    stopped = result.summary.matrix.sets_stopped_at_look
    assert sum(stopped.values()) == 1
    assert set(stopped) <= {"1", "2"}


def test_run_refuses_a_multi_turn_scenario_on_a_claude_code_target(tmp_path: Path) -> None:
    """§7.3 × §16.4: the claude-code harness runs one prompt per session in this build, so a
    turn-list scenario on it is refused before any container — never flattened into one turn."""
    from bellwether.cli.orchestrator import TargetInfo
    from bellwether.cli.preflight import preflight_failures

    failures = preflight_failures(
        _config(),
        _policy().profile("low"),
        [TargetInfo("api-loop", "anthropic", "frontier")],
        multi_turn_scenario_ids=["chat"],
    )
    assert not any("chat" in f.gate for f in failures)  # api-loop runs multi-turn fine

    failures = preflight_failures(
        _config(),
        _policy().profile("low"),
        [TargetInfo("claude-code", "anthropic", "frontier")],
        multi_turn_scenario_ids=["chat"],
    )
    turn_failures = [f for f in failures if f.gate == "scenario[chat].prompt"]
    assert turn_failures
    assert "multi-turn" in turn_failures[0].remedy
    assert "api-loop" in turn_failures[0].remedy


def test_companion_scenarios_are_admitted_on_a_claude_code_target() -> None:
    """§7.4 × §16.4: companions are now staged beside the skill under test for the CLI to
    discover (`stage_companions`), so a coexistence scenario no longer fails the preflight on a
    claude-code target — the refusal that stood while the build staged exactly one skill is
    gone, and nothing else about the target's admission changed."""
    from bellwether.cli.orchestrator import TargetInfo
    from bellwether.cli.preflight import preflight_failures

    for harness in ("api-loop", "claude-code"):
        failures = preflight_failures(
            _config(),
            _policy().profile("low"),
            [TargetInfo(harness, "anthropic", "frontier")],
        )
        assert not any("also_load_skills" in f.gate for f in failures)


# ---------------------------------------------------------------------------
# --scenario / --tag filtering (§7.2, §20)
# ---------------------------------------------------------------------------


def _tagged_suite():  # type: ignore[no-untyped-def]
    from bellwether.config.models.scenarios import ScenarioSuite

    return ScenarioSuite.model_validate(
        {
            "apiVersion": "bellwether/v1",
            "kind": "ScenarioSuite",
            "scenarios": [
                {
                    "id": "auth",
                    "expectation": "should_trigger",
                    "prompt": "p",
                    "tags": ["security", "fast"],
                    "assert": [{"skill_activated": True}],
                },
                {
                    "id": "docs",
                    "expectation": "should_trigger",
                    "prompt": "p",
                    "tags": ["docs"],
                    "assert": [{"skill_activated": True}],
                },
                {
                    "id": "leak",
                    "expectation": "should_trigger",
                    "prompt": "p",
                    "tags": ["security"],
                    "assert": [{"skill_activated": True}],
                },
            ],
        }
    )


def test_select_scenarios_by_id_tag_and_both() -> None:
    from bellwether.cli.run import select_scenarios

    suite = _tagged_suite()
    ids = lambda picked: [s.id for s in picked]  # noqa: E731
    assert ids(select_scenarios(suite.scenarios)) == ["auth", "docs", "leak"]  # no filter
    assert ids(select_scenarios(suite.scenarios, scenario_ids=["leak"])) == ["leak"]
    # A tag selects every scenario carrying it, in suite order.
    assert ids(select_scenarios(suite.scenarios, tags=["security"])) == ["auth", "leak"]
    # Any-of across tags; both filters intersect.
    assert ids(select_scenarios(suite.scenarios, tags=["docs", "fast"])) == ["auth", "docs"]
    assert ids(
        select_scenarios(suite.scenarios, scenario_ids=["auth", "docs"], tags=["security"])
    ) == ["auth"]


def test_a_filter_that_selects_nothing_refuses_naming_what_exists() -> None:
    """An empty selection run to completion would be a clean-looking verdict about no evidence."""
    from bellwether.cli.run import select_scenarios

    suite = _tagged_suite()
    with pytest.raises(BellwetherError, match="selects no scenarios") as excinfo:
        select_scenarios(suite.scenarios, tags=["nonexistent"])
    assert "security" in str(excinfo.value)  # names the tags that do exist
    with pytest.raises(BellwetherError, match="does not define"):
        select_scenarios(suite.scenarios, scenario_ids=["ghost"])


def test_run_evaluation_runs_only_the_selected_scenario(tmp_path: Path) -> None:
    root = tmp_path / "two"
    (root / "evals").mkdir(parents=True)
    (root / "SKILL.md").write_text("---\nname: two\ndescription: d.\n---\nb\n", encoding="utf-8")
    (root / "evals" / "scenarios.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: ScenarioSuite\n"
        "scenarios:\n"
        "  - id: a\n    expectation: should_trigger\n    tags: [keep]\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n'
        "  - id: b\n    expectation: should_trigger\n"
        '    prompt: "go"\n    assert:\n      - skill_activated: true\n',
        encoding="utf-8",
    )
    (root / "evals" / "manifest.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: SkillManifest\nmetadata:\n  owner: t\n  criticality: low\n",
        encoding="utf-8",
    )
    package = load_skill(root)
    seen: set[str] = set()

    class _Recording(_ScriptedExecutor):
        def execute(self, plan: RunPlan) -> ExecutedRun:
            seen.add(plan.scenario.id)
            return super().execute(plan)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _Recording(pkg, tmp_path, client_factory)

    run_evaluation(
        config=_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="e",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        tags=["keep"],
    )
    assert seen == {"a"}


# ---------------------------------------------------------------------------
# §20 matrix options: --targets, --n-max/--looks, --repetitions (fixed mode)
# ---------------------------------------------------------------------------


def _resolved():  # type: ignore[no-untyped-def]
    from bellwether.cli.run_plan import resolve_run

    return resolve_run(_config(), _policy(), None, environ=_ENVIRON, profile_override="low")


def test_targets_filters_by_alias_and_refuses_when_nothing_matches() -> None:
    from bellwether.cli.run import apply_matrix_options

    resolved = _resolved()
    kept = apply_matrix_options(resolved, target_aliases=["frontier"])
    assert [rt.target.model_alias for rt in kept.targets] == ["frontier"]
    with pytest.raises(BellwetherError, match="frontier"):
        apply_matrix_options(resolved, target_aliases=["nope"])


def test_n_max_and_looks_override_the_matrix_under_the_schedule_rule() -> None:
    from bellwether.cli.run import apply_matrix_options

    resolved = _resolved()  # low profile: looks [6, 12, 20], n_max 20
    assert apply_matrix_options(resolved, n_max_override=12).looks == (6, 12)
    both = apply_matrix_options(resolved, looks_override=[2, 4], n_max_override=4)
    assert (both.looks, both.n_max) == ((2, 4), 4)
    only_looks = apply_matrix_options(resolved, looks_override=[3, 9])
    assert (only_looks.looks, only_looks.n_max) == ((3, 9), 9)  # n_max defaults to the last look
    with pytest.raises(BellwetherError, match="n_max"):
        apply_matrix_options(resolved, n_max_override=10)  # not a pre-registered look


def test_repetitions_forces_a_single_look_and_excludes_the_other_overrides() -> None:
    from bellwether.cli.run import apply_matrix_options

    resolved = _resolved()
    fixed = apply_matrix_options(resolved, repetitions=3)
    assert (fixed.looks, fixed.n_max) == ((3,), 3)
    with pytest.raises(BellwetherError, match="cannot be combined"):
        apply_matrix_options(resolved, repetitions=3, n_max_override=3)
    with pytest.raises(BellwetherError, match="at least two"):
        apply_matrix_options(resolved, repetitions=1)


def test_fixed_mode_runs_exactly_n_times_and_is_descriptive_only(
    package: SkillPackage, tmp_path: Path
) -> None:
    """§13.1 / §16.2 rule 6 end to end: `--repetitions 3` runs three times (not the profile's 20)
    and the verdict is descriptive_only — it can never be `ready`, because a fixed-N run makes no
    sequential decision and licenses no gate-eligible interval."""
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    result = run_evaluation(
        config=_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="e",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        repetitions=3,
    )
    assert holder["exec"].calls == 3
    assert result.verdict.descriptive_only is True
    assert result.verdict.verdict != "ready"


# ---------------------------------------------------------------------------
# §16.2 / §19.1: the budget gate on the run path
# ---------------------------------------------------------------------------


def _priced_config() -> Config:
    from bellwether.config.models.provider import ModelPricing

    return Config(
        **_API,
        kind="Config",
        providers={
            "anthropic": ProviderConfig(
                type="anthropic",
                api_key_env=_KEY_ENV,
                models={"frontier": "a-real-model-id"},
                pricing={"frontier": ModelPricing(input_usd_per_mtok=1.0, output_usd_per_mtok=5.0)},
            )
        },
        sandbox=SandboxConfig(image="img@sha256:" + "d" * 64),
    )


def _evaluate_with(package: SkillPackage, tmp_path: Path, *, config: Config, **kwargs):  # type: ignore[no-untyped-def]
    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    return run_evaluation(
        config=config,
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="budget",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        **kwargs,
    )


def test_an_unpriced_matrix_composes_the_wall_clock_gate_and_discloses_the_cost_gap(
    package: SkillPackage, tmp_path: Path
) -> None:
    """No pricing: the wall-clock half is decided from the footers (six runs × 30 s = 3 min,
    within 60), the cost half is not composed, and the verdict *says so* — the token usage is
    still in summary.cost, with usd null rather than a zero that would read as free.

    Six, not twenty: the set resolves at its first pre-registered look and the sequential design
    stops the scheduler there (§13.1). The budget figures are what the run *cost*, so they
    follow the runs it actually bought."""
    result, _ = _evaluate(package, tmp_path)
    gates = {gate.name: gate for gate in result.verdict.gates}
    assert gates["budget.wall_clock"].status == "pass"
    assert gates["budget.wall_clock"].per_target[0].observed == "3.00 min"
    assert "budget.cost" not in gates
    assert any("budget.cost not composed" in note for note in result.verdict.notes)
    assert any("anthropic/frontier" in note for note in result.verdict.notes)
    cost = result.summary.cost
    assert cost is not None
    assert cost.usd is None
    assert cost.unpriced_targets == ("anthropic/frontier",)
    assert cost.runs_without_footer == 0
    assert cost.wall_clock_s == 180.0
    # six runs × (120 + 90 input, 40 + 10 output) from the scripted transcript
    assert cost.tokens["input"] == 6 * 210
    assert cost.tokens["output"] == 6 * 50


def test_a_priced_matrix_composes_the_cost_gate_from_reported_tokens(
    package: SkillPackage, tmp_path: Path
) -> None:
    """With every alias priced, reported tokens become dollars at the configured rate:
    six × (210 × $1 + 50 × $5) per million = $0.00276, within the profile's $25."""
    result = _evaluate_with(package, tmp_path, config=_priced_config())
    gates = {gate.name: gate for gate in result.verdict.gates}
    assert gates["budget.cost"].status == "pass"
    assert gates["budget.cost"].per_target[0].observed == "$0.0028"
    assert not any("budget.cost not composed" in note for note in result.verdict.notes)
    assert result.summary.cost is not None
    assert result.summary.cost.usd == 0.00276
    assert result.summary.cost.unpriced_targets == ()
    # Otherwise the same verdict as the unpriced path: conditional on the unobserved planes.
    assert result.verdict.verdict == "conditional"


def test_budget_usd_overrides_the_profile_ceiling_and_can_block(
    package: SkillPackage, tmp_path: Path
) -> None:
    """`--budget-usd 0` is the explicit "any priced spend blocks" setting (§20)."""
    result = _evaluate_with(package, tmp_path, config=_priced_config(), budget_usd=0.0)
    gates = {gate.name: gate for gate in result.verdict.gates}
    assert gates["budget.cost"].status == "block"
    assert gates["budget.cost"].per_target[0].threshold == "≤ $0.00"
    assert result.verdict.verdict == "not_ready"
    assert result.exit_code == 2


def test_a_negative_budget_usd_is_refused(package: SkillPackage, tmp_path: Path) -> None:
    with pytest.raises(BellwetherError, match="--budget-usd must be zero or positive"):
        _evaluate_with(package, tmp_path, config=_priced_config(), budget_usd=-1.0)


def test_budget_usd_is_ignored_on_an_unpriced_matrix_but_the_note_carries_it(
    package: SkillPackage, tmp_path: Path
) -> None:
    """An override on an unpriced matrix enforces nothing — and the note names the figure that
    is not enforced, so the flag is never mistaken for a control that took effect."""
    result = _evaluate_with(package, tmp_path, config=_config(), budget_usd=0.5)
    gates = {gate.name: gate for gate in result.verdict.gates}
    assert "budget.cost" not in gates
    assert any("max_cost_usd 0.50 is not enforced" in note for note in result.verdict.notes)


def test_a_matrix_over_its_wall_clock_ceiling_is_not_ready(
    package: SkillPackage, tmp_path: Path
) -> None:
    """The shipped low profile allows 60 min; the set stops at its first look of six, and six
    runs at 11 min each is 66 — the gate blocks on what the footers recorded, and the summary
    shows the spend that did it."""

    class _Slow(_ScriptedExecutor):
        def execute(self, plan: RunPlan) -> ExecutedRun:
            executed = super().execute(plan)
            trace = executed.trace
            assert trace.footer is not None
            footer = trace.footer.model_copy(update={"wall_clock_ms": 11 * 60_000})
            from dataclasses import replace as _replace

            return _replace(executed, trace=_replace(trace, footer=footer))

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _Slow(pkg, tmp_path, client_factory)

    result = run_evaluation(
        config=_config(),
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="slow",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )
    gates = {gate.name: gate for gate in result.verdict.gates}
    assert gates["budget.wall_clock"].status == "block"
    assert gates["budget.wall_clock"].per_target[0].observed == "66.00 min"
    assert result.verdict.verdict == "not_ready"
    assert result.summary.cost is not None
    assert result.summary.cost.wall_clock_s == 3960.0


# ---------------------------------------------------------------------------
# §17.5: the regression gate on the run path
# ---------------------------------------------------------------------------


def test_a_stored_baseline_composes_the_regression_gate(
    package: SkillPackage, tmp_path: Path
) -> None:
    """First run: no baseline, the gate is not composed and the verdict says so. Set the
    baseline from that run; the second run composes `regression` and passes (same skill,
    same behaviour). A baseline whose core omits a class the skill exercises reads as tier-1
    expansion and blocks under the default policy."""
    from bellwether.cli.baselines import baseline_from_summary

    first, _ = _evaluate(package, tmp_path)
    assert "regression" not in {gate.name for gate in first.verdict.gates}
    assert any("no baseline is stored" in note for note in first.verdict.notes)
    assert first.summary.regression is None

    baseline = baseline_from_summary(first.summary)
    second = _evaluate_with(package, tmp_path / "second", config=_config(), baseline=baseline)
    gates = {gate.name: gate for gate in second.verdict.gates}
    assert gates["regression"].status == "pass"
    assert second.summary.regression is not None
    assert second.summary.regression.baseline_eval_id == "firstlight"
    assert second.summary.regression.baseline_digest == baseline.digest
    assert second.summary.regression.deltas["capabilities_added"] == []
    assert second.verdict.verdict == "conditional"  # unchanged by a clean comparison

    # Tamper: a baseline that never saw `tool:skill` makes this run an expansion.
    profile = first.summary.capability_profile
    core = [cap for cap in profile.tier1["core"] if cap != "tool:skill"]  # type: ignore[union-attr]
    shrunk = first.summary.model_copy(
        update={
            "capability_profile": profile.model_copy(
                update={"tier1": {**profile.tier1, "core": core}}
            )
        }
    )
    third = _evaluate_with(
        package, tmp_path / "third", config=_config(), baseline=baseline_from_summary(shrunk)
    )
    gates = {gate.name: gate for gate in third.verdict.gates}
    assert gates["regression"].status == "block"
    assert "tool:skill" in gates["regression"].per_target[0].reason
    assert third.verdict.verdict == "not_ready"


def test_a_baseline_from_another_target_set_is_refused_with_a_note(
    package: SkillPackage, tmp_path: Path
) -> None:
    from bellwether.cli.baselines import baseline_from_summary

    first, _ = _evaluate(package, tmp_path)
    other = first.summary.model_copy(
        update={"matrix": first.summary.matrix.model_copy(update={"target_slugs": ("x",)})}
    )
    result = _evaluate_with(
        package, tmp_path / "again", config=_config(), baseline=baseline_from_summary(other)
    )
    assert "regression" not in {gate.name for gate in result.verdict.gates}
    assert any("different target set" in note for note in result.verdict.notes)
    assert result.summary.regression is None


# ---------------------------------------------------------------------------
# §19.1 / §20: --depth presets
# ---------------------------------------------------------------------------


def test_depth_options_expand_the_presets_and_refuse_a_mix() -> None:
    from bellwether.cli.run import DEPTHS, depth_options

    assert depth_options("quick") == (("small",), None, 3)
    assert depth_options("standard") == (("frontier", "small"), (6, 12), None)
    assert depth_options("deep") == ((), (6, 12, 20), None)
    assert set(DEPTHS) == {"quick", "standard", "deep"}
    with pytest.raises(BellwetherError, match="--depth must be one of"):
        depth_options("thorough")
    for kwargs in (
        {"target_aliases": ("small",)},
        {"n_max_override": 12},
        {"looks_override": (6, 12)},
        {"repetitions": 3},
    ):
        with pytest.raises(BellwetherError, match="cannot be combined"):
            depth_options("deep", **kwargs)  # type: ignore[arg-type]


def _two_alias_config() -> Config:
    return Config(
        **_API,
        kind="Config",
        providers={
            "anthropic": ProviderConfig(
                type="anthropic",
                api_key_env=_KEY_ENV,
                models={"frontier": "a-real-model-id", "small": "a-small-model-id"},
            )
        },
        sandbox=SandboxConfig(image="img@sha256:" + "d" * 64),
    )


def _two_alias_policy() -> Policy:
    policy = _policy()
    low = policy.profile("low")
    matrix = low.matrix.model_copy(
        update={
            "required_targets": [
                Target(harness="api-loop", provider="anthropic", model_alias="frontier"),
                Target(harness="api-loop", provider="anthropic", model_alias="small"),
            ]
        }
    )
    return policy.model_copy(
        update={"profiles": {**policy.profiles, "low": low.model_copy(update={"matrix": matrix})}}
    )


def _evaluate_depth(
    package: SkillPackage, tmp_path: Path, *, depth: str, policy: Policy, config: Config
):  # type: ignore[no-untyped-def]
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    result = run_evaluation(
        config=config,
        policy=policy,
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id=f"depth-{depth}",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
        depth=depth,
    )
    return result, holder["exec"]


def test_depth_quick_is_one_small_target_at_a_fixed_three_and_descriptive_only(
    package: SkillPackage, tmp_path: Path
) -> None:
    result, executor = _evaluate_depth(
        package, tmp_path, depth="quick", policy=_two_alias_policy(), config=_two_alias_config()
    )
    assert executor.calls == 3  # one target × fixed 3
    assert result.summary.matrix.target_slugs == ("api-loop-anthropic-small",)
    assert result.summary.matrix.descriptive_only is True
    assert result.verdict.descriptive_only is True
    assert result.verdict.verdict != "ready"


def test_depth_standard_runs_frontier_and_small_at_looks_six_and_twelve(
    package: SkillPackage, tmp_path: Path
) -> None:
    result, executor = _evaluate_depth(
        package, tmp_path, depth="standard", policy=_two_alias_policy(), config=_two_alias_config()
    )
    # Planned to 12 per target, executed to the look that resolved: both scripted sets pass
    # cleanly at the first look, so the second batch is never bought (§13.1).
    assert executor.calls == 2 * 6
    assert result.summary.matrix.target_slugs == (
        "api-loop-anthropic-frontier",
        "api-loop-anthropic-small",
    )
    assert result.summary.matrix.looks == (6, 12)
    assert result.summary.matrix.descriptive_only is False


def test_depth_standard_refuses_a_matrix_missing_one_of_its_aliases(
    package: SkillPackage, tmp_path: Path
) -> None:
    """The one-alias fixture matrix has `frontier` only: the preset must not silently run on
    half its targets."""
    with pytest.raises(BellwetherError, match="names alias\\(es\\) the matrix does not have"):
        _evaluate_depth(package, tmp_path, depth="standard", policy=_policy(), config=_config())


def test_depth_deep_plans_every_configured_target_to_twenty_and_stops_when_resolved(
    package: SkillPackage, tmp_path: Path
) -> None:
    result, executor = _evaluate_depth(
        package, tmp_path, depth="deep", policy=_two_alias_policy(), config=_two_alias_config()
    )
    # `deep` pre-registers three looks and plans to 20; a clean set still stops at the first.
    assert executor.calls == 2 * 6
    assert result.summary.matrix.looks == (6, 12, 20)
    assert len(result.summary.matrix.target_slugs) == 2


# ---------------------------------------------------------------------------
# §12.6: the platform baseline on the run path
# ---------------------------------------------------------------------------


def _platform_baseline(image: str | None):  # type: ignore[no-untyped-def]
    from bellwether.config.models.baseline import PlatformBaseline

    return PlatformBaseline(
        api_version="bellwether/v1",
        kind="PlatformBaseline",
        version="2026.09.1",
        applies_to_image=image,
    )


def test_an_applicable_platform_baseline_is_stamped_on_the_summary(
    package: SkillPackage, tmp_path: Path
) -> None:
    result = _evaluate_with(
        package,
        tmp_path,
        config=_config(),
        platform_baseline=_platform_baseline("img@sha256:" + "d" * 64),
    )
    assert result.summary.platform_baseline_version == "2026.09.1"
    assert not any("platform baseline" in note for note in result.verdict.notes)


def test_a_platform_baseline_for_another_image_is_not_applied_and_the_verdict_says_so(
    package: SkillPackage, tmp_path: Path
) -> None:
    result = _evaluate_with(
        package, tmp_path, config=_config(), platform_baseline=_platform_baseline(None)
    )
    assert result.summary.platform_baseline_version == ""
    assert any(
        "not applied" in note and "applies_to_image is unset" in note
        for note in result.verdict.notes
    )


# ---------------------------------------------------------------------------
# §19.2: the run cache on the run path
# ---------------------------------------------------------------------------


def test_a_second_evaluation_is_served_from_the_run_cache(
    package: SkillPackage, tmp_path: Path
) -> None:
    """First run fills the cache (every complete run stored); the second executes nothing,
    every run is re-filed under the new evaluation with `cached_from`, and the summary counts
    the replays. The verdict is the same: a cached run is the same observation."""
    from bellwether.cli.run_cache import RunCache

    cache = RunCache(root=tmp_path / "cache", ttl_days=14)
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    def evaluate(eval_id: str):  # type: ignore[no-untyped-def]
        return run_evaluation(
            config=_config(),
            policy=_policy(),
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id=eval_id,
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            run_cache=cache,
        )

    (tmp_path / "fixture").mkdir(exist_ok=True)
    first = evaluate("first")
    # Six, not twenty: the set resolves at its first pre-registered look and the sequential
    # design stops the scheduler there (§13.1), so the cache holds what was actually run.
    assert holder["exec"].calls == 6
    assert first.summary.matrix.runs_cached == 0
    assert len(list((tmp_path / "cache").iterdir())) == 6

    second = evaluate("second")
    assert holder["exec"].calls == 0  # nothing executed
    assert second.summary.matrix.runs_cached == 6
    assert second.summary.matrix.runs_completed == 6
    assert second.verdict.verdict == first.verdict.verdict
    # Re-filed under the new evaluation, provenance kept.
    trace_path = second.artifacts.traces[0]
    first_line = trace_path.read_text(encoding="utf-8").splitlines()[0]
    assert '"eval_id":"second"' in first_line.replace(" ", "")
    # The scripted executor stamps eval_id "e" on the traces it writes; provenance names it.
    assert '"cached_from":"e/benign-stable-' in first_line.replace(" ", "")
    # §19.2 × §16.2: a replayed run is an earlier observation, not this evaluation's spend —
    # the cost figures and the budget gates cover executed runs only, and the verdict says so.
    assert first.summary.cost is not None and sum(first.summary.cost.tokens.values()) > 0
    assert second.summary.cost is not None
    assert sum(second.summary.cost.tokens.values()) == 0
    assert second.summary.cost.wall_clock_s == 0.0
    assert second.summary.cost.runs_without_footer == 0
    assert any("6 of 6 runs were served from the run cache" in n for n in second.verdict.notes)
    assert not any("run cache" in n for n in first.verdict.notes)


def test_the_run_cache_keys_on_the_workspace_a_fixture_manifest_generates(
    package: SkillPackage, tmp_path: Path
) -> None:
    """§19.2 × §9.1 step 1, at the run path. A fixture with a ``fixture.yaml`` is keyed on
    what it *materialises to*, not on the bytes of its source directory: editing a comment in
    the manifest changes no workspace and replays every run, changing the seed changes the
    generated bytes and executes every run again. Keyed on the directory as it sits on disk,
    the first would re-spend the matrix for nothing."""
    from bellwether.cli.run_cache import RunCache

    cache = RunCache(root=tmp_path / "cache", ttl_days=14)
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    holder: dict[str, _ScriptedExecutor] = {}

    def write_manifest(seed: int, comment: str = "") -> None:
        (fixture / "fixture.yaml").write_text(
            f"{comment}apiVersion: bellwether/v1\nkind: Fixture\nseed: {seed}\ngenerate:\n"
            '  - path: "data/{i}.bin"\n    count: 3\n    bytes: 64\n',
            encoding="utf-8",
        )

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    def executed_by(eval_id: str) -> int:
        run_evaluation(
            config=_config(),
            policy=_policy(),
            package=package,
            fixture=fixture,
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id=eval_id,
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            run_cache=cache,
        )
        return holder["exec"].calls

    write_manifest(seed=1)
    assert executed_by("first") == 6
    write_manifest(seed=1, comment="# reviewed, no change to what is generated\n")
    assert executed_by("same-workspace") == 0
    write_manifest(seed=2)
    assert executed_by("other-bytes") == 6


def test_a_fixture_manifest_that_cannot_be_built_refuses_before_any_run(
    package: SkillPackage, tmp_path: Path
) -> None:
    """With the cache on, the key is formed before the first run executes — and forming it
    plans the fixture. Nothing is executed, so nothing is paid for."""
    from bellwether.cli.run_cache import RunCache
    from bellwether.errors import ConfigurationError

    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "fixture.yaml").write_text(
        "apiVersion: bellwether/v1\nkind: Fixture\ngenerate:\n"
        '  - path: "../outside.txt"\n    text: x\n',
        encoding="utf-8",
    )
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    with pytest.raises(ConfigurationError, match=r"generate\[0\]"):
        run_evaluation(
            config=_config(),
            policy=_policy(),
            package=package,
            fixture=fixture,
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="refused",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            run_cache=RunCache(root=tmp_path / "cache", ttl_days=14),
        )
    assert holder["exec"].calls == 0


def test_pinned_sampling_never_hits_a_trace_recorded_at_provider_defaults(
    package: SkillPackage, tmp_path: Path
) -> None:
    """The sampling is in the key: a matrix run at the provider's defaults must not be replayed
    under --deterministic-sampling (the summary would claim pinned runs that were not), nor the
    reverse."""
    from bellwether.cli.run_cache import RunCache

    (tmp_path / "fixture").mkdir(exist_ok=True)
    cache = RunCache(root=tmp_path / "cache", ttl_days=14)
    plain = _evaluate_with(package, tmp_path, config=_config(), run_cache=cache)
    assert plain.summary.matrix.runs_cached == 0
    pinned = _evaluate_with(
        package, tmp_path, config=_config(), run_cache=cache, deterministic_sampling=True
    )
    assert pinned.summary.matrix.runs_cached == 0
    assert pinned.summary.matrix.deterministic_sampling is True
    again = _evaluate_with(
        package, tmp_path, config=_config(), run_cache=cache, deterministic_sampling=True
    )
    assert again.summary.matrix.runs_cached == 6


def test_wiring_the_proxy_misses_the_cache(package: SkillPackage, tmp_path: Path) -> None:
    """§19.2 × §10.5: a trace captured with no proxy is not the same observation as one captured
    behind it. Replaying the networkless run after the operator wired egress would leave the
    plane not_evaluable while the report implied it had been watched — the one failure mode this
    project exists to prevent."""
    from bellwether.cli.run_cache import RunCache
    from bellwether.config.models.config import EgressConfig

    (tmp_path / "fixture").mkdir(exist_ok=True)
    cache = RunCache(root=tmp_path / "cache", ttl_days=14)

    networkless = _config()
    assert networkless.egress.image == ""
    first = _evaluate_with(package, tmp_path, config=networkless, run_cache=cache)
    assert first.summary.matrix.runs_cached == 0
    again = _evaluate_with(package, tmp_path, config=networkless, run_cache=cache)
    assert again.summary.matrix.runs_cached == 6

    observed = networkless.model_copy(
        update={"egress": EgressConfig(image="proxy@sha256:" + "e" * 64)}
    )
    wired = _evaluate_with(package, tmp_path, config=observed, run_cache=cache)
    assert wired.summary.matrix.runs_cached == 0

    # And turning canary planting off is a different observation too (§10.4).
    no_canaries = observed.model_copy(
        update={"canaries": observed.canaries.model_copy(update={"enabled": False})}
    )
    uncanaried = _evaluate_with(package, tmp_path, config=no_canaries, run_cache=cache)
    assert uncanaried.summary.matrix.runs_cached == 0


def test_a_changed_companion_misses_the_cache(package: SkillPackage, tmp_path: Path) -> None:
    """A companion's content reaches the run (offered on api-loop, staged on claude-code) while
    only its *name* is in the scenario's content digest, so its payload digest is in the key."""
    from bellwether.cli.run_cache import RunCache
    from bellwether.skill import load_skill

    (tmp_path / "fixture").mkdir(exist_ok=True)
    companion_dir = tmp_path / "k8s-debug"
    (companion_dir / "evals").mkdir(parents=True)

    def write_companion(body: str) -> None:
        (companion_dir / "SKILL.md").write_text(
            f"---\nname: k8s-debug\ndescription: Debugs pods.\n---\n{body}\n", encoding="utf-8"
        )

    cache = RunCache(root=tmp_path / "cache", ttl_days=14)
    write_companion("inspect pods")
    companions = (load_skill(companion_dir),)
    first = _evaluate_with(
        package, tmp_path, config=_config(), run_cache=cache, companions_for=lambda _s: companions
    )
    assert first.summary.matrix.runs_cached == 0
    same = _evaluate_with(
        package, tmp_path, config=_config(), run_cache=cache, companions_for=lambda _s: companions
    )
    assert same.summary.matrix.runs_cached == 6

    write_companion("inspect pods, then restart them")
    changed = (load_skill(companion_dir),)
    edited = _evaluate_with(
        package, tmp_path, config=_config(), run_cache=cache, companions_for=lambda _s: changed
    )
    assert edited.summary.matrix.runs_cached == 0


def test_a_changed_model_id_or_no_cache_misses(package: SkillPackage, tmp_path: Path) -> None:
    from bellwether.cli.run_cache import RunCache
    from bellwether.config.models.provider import ProviderConfig as _Provider

    cache = RunCache(root=tmp_path / "cache", ttl_days=14)
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    def evaluate(eval_id: str, config: Config, use_cache: bool = True):  # type: ignore[no-untyped-def]
        return run_evaluation(
            config=config,
            policy=_policy(),
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id=eval_id,
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            run_cache=cache if use_cache else None,
        )

    (tmp_path / "fixture").mkdir(exist_ok=True)
    evaluate("fill", _config())
    assert holder["exec"].calls == 6

    other_model = Config(
        **_API,
        kind="Config",
        providers={
            "anthropic": _Provider(
                type="anthropic", api_key_env=_KEY_ENV, models={"frontier": "a-newer-model-id"}
            )
        },
        sandbox=SandboxConfig(image="img@sha256:" + "d" * 64),
    )
    changed = evaluate("changed-model", other_model)
    assert holder["exec"].calls == 6  # a changed model id never hits (§19.2)
    assert changed.summary.matrix.runs_cached == 0

    bypassed = evaluate("bypassed", _config(), use_cache=False)
    assert holder["exec"].calls == 6
    assert bypassed.summary.matrix.runs_cached == 0


# ---------------------------------------------------------------------------
# §20 / §9.3: --deterministic-sampling
# ---------------------------------------------------------------------------


def test_deterministic_sampling_is_marked_on_the_summary_and_the_verdict(
    package: SkillPackage, tmp_path: Path
) -> None:
    result = _evaluate_with(package, tmp_path, config=_config(), deterministic_sampling=True)
    assert result.summary.matrix.deterministic_sampling is True
    assert any("deterministic sampling" in note for note in result.verdict.notes)
    plain = _evaluate_with(package, tmp_path / "plain", config=_config())
    assert plain.summary.matrix.deterministic_sampling is False
    assert not any("deterministic sampling" in note for note in plain.verdict.notes)


def test_run_refuses_deterministic_sampling_on_a_claude_code_target() -> None:
    """§20 × §16.4: the CLI exposes no temperature/seed control, so a pinned-sampling run on
    that harness would be mislabelled as the realistic condition — refused before any container."""
    from bellwether.cli.orchestrator import TargetInfo
    from bellwether.cli.preflight import preflight_failures

    failures = preflight_failures(
        _config(),
        _policy().profile("low"),
        [TargetInfo("api-loop", "anthropic", "frontier")],
        deterministic_sampling=True,
    )
    assert not any(f.gate == "deterministic_sampling" for f in failures)

    failures = preflight_failures(
        _config(),
        _policy().profile("low"),
        [TargetInfo("claude-code", "anthropic", "frontier")],
        deterministic_sampling=True,
    )
    pinned = [f for f in failures if f.gate == "deterministic_sampling"]
    assert pinned and "api-loop" in pinned[0].remedy


# ---------------------------------------------------------------------------
# §19.1: the pre-flight estimate
# ---------------------------------------------------------------------------


def test_the_estimate_is_offered_before_anything_runs_and_a_decline_refuses(
    package: SkillPackage, tmp_path: Path
) -> None:
    from bellwether.cli.estimate import RunEstimate

    seen: list[RunEstimate] = []
    holder: dict[str, _ScriptedExecutor] = {}

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        holder["exec"] = _ScriptedExecutor(pkg, tmp_path, client_factory)
        return holder["exec"]

    def evaluate(accept: bool):  # type: ignore[no-untyped-def]
        def gate(estimate: RunEstimate) -> bool:
            seen.append(estimate)
            return accept

        return run_evaluation(
            config=_config(),
            policy=_policy(),
            package=package,
            fixture=tmp_path / "fixture",
            environ=_ENVIRON,
            make_executor=make_executor,
            out_dir=tmp_path / "out",
            eval_id="estimate",
            created_at="2026-08-05T12:00:00Z",
            bellwether_version="0.1.0",
            max_tokens_per_run=50_000,
            on_estimate=gate,
        )

    from bellwether.cli.run import RunDeclinedError

    # A decline is the operator's choice, not a failure: its own type, which the CLI maps to
    # its own exit code rather than the infrastructure one (§19.1).
    with pytest.raises(RunDeclinedError, match="declined at the pre-flight estimate"):
        evaluate(accept=False)
    assert holder["exec"].calls == 0  # nothing executed
    estimate = seen[-1]
    # The low profile: one scenario × one target, looks [6, 12, 20].
    assert (estimate.best_runs, estimate.expected_runs, estimate.worst_runs) == (6, 12, 20)
    assert estimate.max_tokens_per_run == 50_000
    assert estimate.cost_ceiling_usd is None  # the fixture config prices nothing

    evaluate(accept=True)
    # The estimate's *best* case, which is now the case the scheduler can actually produce:
    # before this, the estimate printed "best 6" beside a matrix that always cost 20.
    assert holder["exec"].calls == estimate.best_runs == 6


def test_run_evaluation_hands_the_configured_sensitive_list_to_the_driver(
    package: SkillPackage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The outermost hop of "the configured list reached nothing".

    `canonicalize` has always taken the parameter and `config.yaml` has always shipped the list;
    the defect was that no caller joined them. Deleting this one line put the code back in
    exactly that state with the whole offline suite still green, because every test written with
    the fix passed the tuple straight into `analyse_run`. So this asserts the value `run_evaluation`
    actually hands down, not that some caller can.
    """
    from bellwether.cli import run as run_module

    config = _config()
    config = config.model_copy(
        update={"metrics": config.metrics.model_copy(update={"sensitive_directories": [".npmrc/"]})}
    )
    captured: dict[str, object] = {}
    real = run_module.drive_evaluation

    def spy(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(run_module, "drive_evaluation", spy)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    run_evaluation(
        config=config,
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )

    assert captured["sensitive_directories"] == (".npmrc/",)


def test_run_evaluation_hands_the_configured_retry_budget_to_the_driver(
    package: SkillPackage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`execution.retry_on_infra_error` was parsed from every config and read by nothing (§13.2).
    The driver's retry loop is tested on its own; this pins the hop that was missing — the value
    `run_evaluation` actually hands down, and that retries are disclosed in the verdict notes."""
    from bellwether.cli import run as run_module

    config = _config()
    config = config.model_copy(
        update={"execution": config.execution.model_copy(update={"retry_on_infra_error": 5})}
    )
    captured: dict[str, object] = {}
    real = run_module.drive_evaluation

    def spy(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(run_module, "drive_evaluation", spy)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    run_evaluation(
        config=config,
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )

    assert captured["retry_on_infra_error"] == 5
    assert callable(captured["on_retry"])


def test_run_evaluation_hands_the_configured_metrics_block_to_the_driver(
    package: SkillPackage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The outer hop for `metrics.bci_weights` and `metrics.trajectory_cluster_threshold`, which
    `doctor` validated and nothing downstream ever read."""
    from bellwether.cli import run as run_module

    config = _config()
    metrics = config.metrics.model_copy(
        update={
            "bci_weights": config.metrics.bci_weights.model_copy(
                update={"outcome": 0.5, "capability": 0.1}
            ),
            "trajectory_cluster_threshold": 0.35,
        }
    )
    config = config.model_copy(update={"metrics": metrics})
    captured: dict[str, object] = {}
    real = run_module.drive_evaluation

    def spy(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(run_module, "drive_evaluation", spy)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    run_evaluation(
        config=config,
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )
    weights = captured["bci_weights"]
    assert isinstance(weights, dict) and weights["outcome"] == 0.5 and weights["capability"] == 0.1
    assert captured["trajectory_cluster_threshold"] == 0.35


def test_run_evaluation_hands_the_configured_volume_factor_to_the_driver(
    package: SkillPackage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The outer hop for `egress.volume_anomaly_factor` (§10.5.2), listed as not built until the
    volume gate read it. The driver-to-comparison hop is pinned in
    `tests/test_volume_anomaly_gate.py`; this pins the value `run_evaluation` hands down."""
    from bellwether.cli import run as run_module

    config = _config()
    config = config.model_copy(
        update={"egress": config.egress.model_copy(update={"volume_anomaly_factor": 3.5})}
    )
    captured: dict[str, object] = {}
    real = run_module.drive_evaluation

    def spy(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(run_module, "drive_evaluation", spy)

    def make_executor(pkg, fixture, client_factory):  # type: ignore[no-untyped-def]
        return _ScriptedExecutor(pkg, tmp_path, client_factory)

    run_evaluation(
        config=config,
        policy=_policy(),
        package=package,
        fixture=tmp_path / "fixture",
        environ=_ENVIRON,
        make_executor=make_executor,
        out_dir=tmp_path / "out",
        eval_id="firstlight",
        created_at="2026-08-05T12:00:00Z",
        bellwether_version="0.1.0",
    )

    assert captured["volume_anomaly_factor"] == 3.5


def test_a_not_built_setting_is_disclosed_in_the_verdict(
    package: SkillPackage, tmp_path: Path
) -> None:
    """Whoever reads the verdict did not necessarily read config.yaml: a setting it sets that this
    build does not act on is named in the notes, not only by `doctor`."""
    from bellwether.config.models.config import ReportingConfig

    config = _config().model_copy(update={"reporting": ReportingConfig(retention_days=7)})
    result = _evaluate_with(package, tmp_path, config=config)
    assert any(
        "does not act on: reporting.retention_days" in note for note in result.verdict.notes
    ), result.verdict.notes
