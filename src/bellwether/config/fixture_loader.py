"""Loading a fixture's ``fixture.yaml`` (§9.1 step 1).

Its own module, like the policy and provider loaders, so that :mod:`bellwether.sandbox` — which
materialises fixtures and may not know about models or providers (§8.1) — can read a manifest
without importing the loaders for documents it has no business with.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bellwether.config.document import load_yaml_mapping, validate_document
from bellwether.config.models.fixture import MAX_MANIFEST_BYTES, FixtureManifest
from bellwether.errors import ConfigurationError, UserFacingProblem

__all__ = ["load_fixture_manifest", "parse_fixture_manifest"]


def parse_fixture_manifest(
    data: dict[str, Any], source: Path | str = "fixture.yaml"
) -> FixtureManifest:
    return validate_document(FixtureManifest, data, source)


def load_fixture_manifest(path: Path) -> FixtureManifest:
    """Read and validate one manifest. The file is written by the party under evaluation and
    parsed on the host, so its size is bounded before a byte of it reaches the YAML parser."""
    try:
        size = path.stat().st_size
    except OSError:
        size = 0  # load_yaml_mapping reports the unreadable file in its own words
    if size > MAX_MANIFEST_BYTES:
        raise ConfigurationError(
            path,
            [
                UserFacingProblem(
                    "",
                    f"is {size} bytes; a fixture manifest may be at most {MAX_MANIFEST_BYTES}",
                    "a manifest describes content to generate; it does not carry it",
                )
            ],
        )
    return parse_fixture_manifest(load_yaml_mapping(path), path)
