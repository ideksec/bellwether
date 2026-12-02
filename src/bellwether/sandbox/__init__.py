"""Sandbox lifecycle: containers, mounts, fixtures, payload staging, teardown (§9).

Responsibility
    The eleven steps of §9.1: materialise a fixture with normalized mtimes, modes and
    ownership; plant canaries; install the skill payload by **allowlist** so ``evals/``
    never enters the container; mount the overlay with a host-side upper directory;
    start the capture planes and the proxy and resolver sidecars; run; read the overlay
    diff by zone; tear down.

MUST NOT
    Know about models. Anything model-shaped belongs to :mod:`bellwether.harness`.

WP-4 built the host-side half — zones, fixture materialisation, payload staging,
identifiers, and the isolation profile as data — all of which is testable without a
container daemon. The backend that starts containers, mounts the overlay and reads the
upper directory is the remaining half.

The isolation profile of §9.2 (``--cap-drop=ALL``, ``--read-only``, ``--pids-limit 512``,
``no-new-privileges``, 900s default timeout) is achievable only because no capture code
runs inside the container (§10.0). Keep it that way.
"""

from __future__ import annotations

from bellwether.sandbox.docker import ContainerResult, DockerBackend, PidsEvents
from bellwether.sandbox.fixtures import (
    DIRECTORY_MODE,
    EXECUTABLE_MODE,
    FILE_MODE,
    NORMALIZED_MTIME,
    FixturePlan,
    GeneratedFile,
    MaterializedFixture,
    fixture_digest,
    fixture_source_digest,
    materialize_fixture,
    normalize_metadata,
    plan_fixture,
)
from bellwether.sandbox.identifiers import (
    STABLE_SINK_CONTAINER_PATH,
    SandboxIdentifiers,
    derive_identifiers,
)
from bellwether.sandbox.isolation import IsolationProfile, PinnedEnvironment
from bellwether.sandbox.overlay import (
    ChangeKind,
    OverlayMount,
    PathChange,
    mount_overlay,
    overlay_available,
    read_overlay_diff,
)
from bellwether.sandbox.session import (
    PreparedSandbox,
    SandboxBackend,
    ZoneOverlay,
    prepare_sandbox,
)
from bellwether.sandbox.staging import (
    StagedBundle,
    StagedPayload,
    plugin_bundle_digest,
    stage_companions,
    stage_payload,
    stage_plugin_bundle,
    staged_exclusion,
)
from bellwether.sandbox.zones import (
    ZONE_RULES,
    Zone,
    ZonedPath,
    ZoneMap,
    ZoneRules,
    normalize_container_path,
    tidy_container_spelling,
)

__all__ = [
    "DIRECTORY_MODE",
    "EXECUTABLE_MODE",
    "FILE_MODE",
    "NORMALIZED_MTIME",
    "STABLE_SINK_CONTAINER_PATH",
    "ZONE_RULES",
    "ChangeKind",
    "ContainerResult",
    "DockerBackend",
    "FixturePlan",
    "GeneratedFile",
    "IsolationProfile",
    "MaterializedFixture",
    "OverlayMount",
    "PathChange",
    "PidsEvents",
    "PinnedEnvironment",
    "PreparedSandbox",
    "SandboxBackend",
    "SandboxIdentifiers",
    "StagedBundle",
    "StagedPayload",
    "Zone",
    "ZoneMap",
    "ZoneOverlay",
    "ZoneRules",
    "ZonedPath",
    "derive_identifiers",
    "fixture_digest",
    "fixture_source_digest",
    "materialize_fixture",
    "mount_overlay",
    "normalize_container_path",
    "normalize_metadata",
    "overlay_available",
    "plan_fixture",
    "plugin_bundle_digest",
    "prepare_sandbox",
    "read_overlay_diff",
    "stage_companions",
    "stage_payload",
    "stage_plugin_bundle",
    "staged_exclusion",
    "tidy_container_spelling",
]
