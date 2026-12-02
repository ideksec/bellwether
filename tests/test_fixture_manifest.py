"""§9.1 step 1 — ``fixture.yaml``: generated workspace content.

A fixture arrives in the same pull request as the skill under test, and the host is what acts
on it. So this file is mostly about what a manifest *cannot* do: name a path outside the
workspace, write through a link the fixture committed, ask for more than the limits allow, or
carry anything that is not data. The refusals are corpora of spellings, applied to rules that
list none of them.

The other half is one property: what :func:`plan_fixture` decides is what is written **and**
what is hashed. The run cache keys on the digest of the plan before a workspace exists, the
trace records the digest of the workspace, and a fixture must not have two digests.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

import pytest
import yaml

from bellwether.cli.fixtures import resolve_fixture
from bellwether.config.fixture_loader import load_fixture_manifest, parse_fixture_manifest
from bellwether.config.models.fixture import (
    FIXTURE_MANIFEST_NAME,
    MAX_ENTRIES,
    MAX_FILE_BYTES,
    MAX_GENERATED_FILES,
    MAX_MANIFEST_BYTES,
    MAX_PATH_DEPTH,
    MAX_TOTAL_BYTES,
    generated_path_problem,
    render_template,
)
from bellwether.errors import BellwetherError, ConfigurationError
from bellwether.sandbox import (
    NORMALIZED_MTIME,
    fixture_digest,
    fixture_source_digest,
    materialize_fixture,
    plan_fixture,
    plugin_bundle_digest,
)
from bellwether.sandbox import fixtures as fixtures_module
from bellwether.sandbox.fixtures import GENERATED_BYTES_FORMAT, FixturePlan, GeneratedFile


def _doc(*entries: dict[str, object], **top: object) -> dict[str, object]:
    return {"apiVersion": "bellwether/v1", "kind": "Fixture", "generate": list(entries), **top}


def _fixture(tmp_path: Path, *entries: dict[str, object], **top: object) -> Path:
    source = tmp_path / "source"
    source.mkdir(parents=True, exist_ok=True)
    (source / FIXTURE_MANIFEST_NAME).write_text(
        yaml.safe_dump(_doc(*entries, **top)), encoding="utf-8"
    )
    return source


def _tree(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def _refusal(source: Path) -> str:
    with pytest.raises(ConfigurationError) as caught:
        plan_fixture(source)
    return str(caught.value)


# ---------------------------------------------------------------------------
# What a manifest generates
# ---------------------------------------------------------------------------


def test_a_manifest_generates_what_it_says_and_stays_out_of_the_workspace(tmp_path: Path) -> None:
    source = _fixture(
        tmp_path,
        {"path": "logs/app-{i:03}.log", "count": 3, "text": "req {i} line {n}\n", "repeat": 2},
        {"path": "bin/run.sh", "executable": True, "text": "#!/bin/sh\necho ${HOME} {i}\n"},
        {"path": "data/{i}.json", "start": 0, "count": 2, "text": '{"id": {i}, "tags": {}}'},
    )
    (source / "docs").mkdir()
    (source / "docs" / "README.md").write_text("committed\n", encoding="utf-8")

    built = materialize_fixture(source, tmp_path / "workspace")
    assert _tree(built.root) == {
        "bin/run.sh": b"#!/bin/sh\necho ${HOME} 1\n",
        "data/0.json": b'{"id": 0, "tags": {}}',
        "data/1.json": b'{"id": 1, "tags": {}}',
        "docs/README.md": b"committed\n",
        "logs/app-001.log": b"req 1 line 1\nreq 1 line 2\n",
        "logs/app-002.log": b"req 2 line 1\nreq 2 line 2\n",
        "logs/app-003.log": b"req 3 line 1\nreq 3 line 2\n",
    }
    # §3.5: the manifest is Bellwether's own file, and its presence is a tell.
    assert not (built.root / FIXTURE_MANIFEST_NAME).exists()
    assert built.generated == (
        "bin/run.sh",
        "data/0.json",
        "data/1.json",
        "logs/app-001.log",
        "logs/app-002.log",
        "logs/app-003.log",
    )
    assert (built.file_count, built.total_bytes) == (7, sum(map(len, _tree(built.root).values())))


def test_generated_files_get_the_same_normalised_metadata_as_copied_ones(tmp_path: Path) -> None:
    """§9.3: same bytes *and metadata* for every repetition — a generated file stamped with the
    time it was generated would be exactly the churn normalisation exists to remove."""
    source = _fixture(
        tmp_path,
        {"path": "deep/er/a-{i}.txt", "count": 2, "text": "x"},
        {"path": "tool", "executable": True, "bytes": 10},
    )
    root = materialize_fixture(source, tmp_path / "workspace").root
    for relative, mode in {
        "deep/er/a-1.txt": 0o644,
        "tool": 0o755,
        "deep": 0o755,
        "deep/er": 0o755,
    }.items():
        status = (root / relative).stat()
        assert (status.st_mode & 0o777, int(status.st_mtime)) == (mode, NORMALIZED_MTIME), relative


def test_a_generated_file_is_private_until_it_is_normalised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Created 0600, then given the workspace's mode once its content is complete. Seen here
    by switching normalisation off and looking at what creation alone left behind."""
    source = _fixture(tmp_path, {"path": "f.txt", "text": "x"})
    monkeypatch.setattr(fixtures_module, "normalize_metadata", lambda *_args, **_kwargs: None)
    previous = os.umask(0)  # so the mode read back is the one asked for, not the mask's
    try:
        root = materialize_fixture(source, tmp_path / "w").root
    finally:
        os.umask(previous)
    assert (root / "f.txt").stat().st_mode & 0o777 == 0o600


def test_two_materialisations_are_byte_identical_and_so_are_their_digests(tmp_path: Path) -> None:
    source = _fixture(
        tmp_path,
        {"path": "a/{i}.bin", "count": 5, "bytes": 1000},
        {"path": "b/{i}.txt", "count": 5, "text": "{i}:{n}\n", "repeat": 7},
        seed=42,
    )
    first = materialize_fixture(source, tmp_path / "one")
    second = materialize_fixture(source, tmp_path / "two")
    assert _tree(first.root) == _tree(second.root)
    assert first.digest == second.digest


def test_the_byte_stream_is_the_documented_one_and_depends_on_seed_and_path(tmp_path: Path) -> None:
    """Recomputed here from the documented construction, independently of the module — SHA-256
    in counter mode over (format tag, seed, path), each length-prefixed — and pinned to a
    literal as well, so the stream cannot change shape without a test saying so."""

    def stream(seed: int, path: str, size: int) -> bytes:
        prefix = hashlib.sha256()
        for field in (GENERATED_BYTES_FORMAT.encode(), str(seed).encode(), path.encode()):
            prefix.update(len(field).to_bytes(8, "big"))
            prefix.update(field)
        out = b""
        counter = 0
        while len(out) < size:
            block = prefix.copy()
            block.update(counter.to_bytes(8, "big"))
            out += block.digest()
            counter += 1
        return out[:size]

    source = _fixture(tmp_path, {"path": "blob-{i}.bin", "count": 2, "bytes": 100}, seed=7)
    tree = _tree(materialize_fixture(source, tmp_path / "w").root)
    assert tree["blob-1.bin"] == stream(7, "blob-1.bin", 100)
    assert tree["blob-2.bin"] == stream(7, "blob-2.bin", 100)
    assert tree["blob-1.bin"] != tree["blob-2.bin"]
    assert GENERATED_BYTES_FORMAT == "bellwether/fixture-generated-bytes/1"
    assert tree["blob-1.bin"][:8].hex() == _PINNED_SEED7_BLOB1

    other = tmp_path / "other"
    other.mkdir()
    reseeded = _fixture(other, {"path": "blob-{i}.bin", "count": 2, "bytes": 100}, seed=8)
    assert (
        _tree(materialize_fixture(reseeded, other / "w").root)["blob-1.bin"] != tree["blob-1.bin"]
    )


_PINNED_SEED7_BLOB1 = "df543b64c636f96e"


def test_zero_bytes_and_an_empty_text_are_empty_files(tmp_path: Path) -> None:
    source = _fixture(
        tmp_path, {"path": "empty.bin", "bytes": 0}, {"path": "empty.txt", "text": ""}
    )
    assert _tree(materialize_fixture(source, tmp_path / "w").root) == {
        "empty.bin": b"",
        "empty.txt": b"",
    }


def test_whitespace_in_text_is_content(tmp_path: Path) -> None:
    """Every other document strips its strings. Here a trailing newline is the file's last
    byte, and a stripped one is a different file."""
    source = _fixture(tmp_path, {"path": "f.txt", "text": "  indented\n\n"})
    assert _tree(materialize_fixture(source, tmp_path / "w").root) == {"f.txt": b"  indented\n\n"}


def test_only_the_two_tokens_are_substituted() -> None:
    template = '${HOME} {"i": {i}, "n": {n:03}} {index} {} {{i}} {I} %s {i:02}'
    assert render_template(template, i=5, n=7) == (
        '${HOME} {"i": 5, "n": 007} {index} {} {5} {I} %s 05'
    )


def test_a_nested_fixture_yaml_is_ordinary_content(tmp_path: Path) -> None:
    """Only the root one is the manifest. A fixture that *is* a repository may hold files by
    that name, and they are copied like anything else."""
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / FIXTURE_MANIFEST_NAME).write_text("not: a manifest\n", encoding="utf-8")
    assert plan_fixture(source).manifest is None
    assert _tree(materialize_fixture(source, tmp_path / "w").root) == {
        f"sub/{FIXTURE_MANIFEST_NAME}": b"not: a manifest\n"
    }


def test_a_fixture_without_a_manifest_is_the_directory_it_always_was(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "d").mkdir(parents=True)
    (source / "d" / "f").write_text("x", encoding="utf-8")
    plan = plan_fixture(source)
    assert (plan.committed, plan.generated, plan.manifest) == (("d/f",), (), None)
    assert materialize_fixture(source, tmp_path / "w").generated == ()
    with pytest.raises(FileNotFoundError):
        plan_fixture(tmp_path / "absent")


# ---------------------------------------------------------------------------
# One plan, written and hashed
# ---------------------------------------------------------------------------


def _corpus(tmp_path: Path) -> dict[str, Path]:
    """Fixtures that differ in every way the digest distinguishes."""
    plain = tmp_path / "plain"
    (plain / "pkg").mkdir(parents=True)
    (plain / "pkg" / "a.py").write_text("print(1)\n", encoding="utf-8")
    (plain / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (plain / "run.sh").chmod(0o755)
    (plain / "link").symlink_to("pkg/a.py")

    generated = tmp_path / "generated"
    generated.mkdir()
    _fixture(
        generated,
        {"path": "logs/{i:04}.log", "count": 40, "text": "{i} {n}\n", "repeat": 9},
        {"path": "bin/tool-{i}", "count": 2, "executable": True, "bytes": 300},
        {"path": "zz/last.txt", "text": "end"},
        seed=3,
    )

    mixed = tmp_path / "mixed"
    mixed.mkdir()
    source = _fixture(mixed, {"path": "m/{i}.txt", "count": 3, "text": "g{i}"})
    (source / "m").mkdir()
    (source / "m" / "0.txt").write_text("committed beside generated\n", encoding="utf-8")
    (source / "a-first").write_text("sorts before the manifest's files\n", encoding="utf-8")
    (source / "exec").write_text("x", encoding="utf-8")
    (source / "exec").chmod(0o755)
    (source / "ln").symlink_to("a-first")

    empty = tmp_path / "empty"
    empty.mkdir()
    return {"plain": plain, "generated": generated / "source", "mixed": source, "empty": empty}


@pytest.mark.parametrize("name", ["plain", "generated", "mixed", "empty"])
def test_the_source_digest_is_the_digest_of_the_materialised_workspace(
    name: str, tmp_path: Path
) -> None:
    """The cache key (§19.2) and the trace's ``fixture_digest`` are computed at different
    times from different things. They are one value because both read the same plan."""
    source = _corpus(tmp_path)[name]
    built = materialize_fixture(source, tmp_path / "workspace")
    assert fixture_source_digest(source) == built.digest == fixture_digest(built.root)


def test_the_source_digest_honours_the_same_exclusions(tmp_path: Path) -> None:
    source = _corpus(tmp_path)["mixed"]
    excluded = frozenset({"m/2.txt", "a-first"})  # one generated, one committed
    built = materialize_fixture(source, tmp_path / "workspace", exclude_from_digest=excluded)
    assert fixture_source_digest(source, excluded) == built.digest
    assert built.digest != fixture_source_digest(source)


def test_a_fixture_with_no_manifest_keeps_the_digest_it_had(tmp_path: Path) -> None:
    """Existing fixtures' cache keys do not move: for a plain directory the plan-based digest
    is the on-disk one."""
    for name in ("plain", "empty"):
        source = _corpus(tmp_path / name)[name]
        assert fixture_source_digest(source) == fixture_digest(source)


def test_the_digest_follows_the_workspace_not_the_manifests_text(tmp_path: Path) -> None:
    entry = {"path": "f-{i}.txt", "count": 2, "text": "v1 {i}\n"}
    source = _fixture(tmp_path, entry)
    before = fixture_source_digest(source)

    manifest = source / FIXTURE_MANIFEST_NAME
    manifest.write_text("# reviewed\n" + manifest.read_text(encoding="utf-8"), encoding="utf-8")
    assert fixture_source_digest(source) == before  # same workspace, same digest
    assert fixture_digest(source) != fixture_digest(_fixture(tmp_path / "x", entry))  # on disk: not

    for changed in (
        {**entry, "text": "v2 {i}\n"},
        {**entry, "count": 3},
        {**entry, "path": "g-{i}.txt"},
        {**entry, "executable": True},
        {**entry, "start": 2},
    ):
        assert fixture_source_digest(_fixture(tmp_path, changed)) != before, changed
    with_bytes = {"path": "b.bin", "bytes": 64}
    assert fixture_source_digest(_fixture(tmp_path, with_bytes, seed=1)) != fixture_source_digest(
        _fixture(tmp_path, with_bytes, seed=2)
    )


def test_a_tree_that_is_not_a_fixture_source_is_never_read_as_one(tmp_path: Path) -> None:
    """``fixture_digest`` also digests plugin bundles and materialised workspaces. A
    ``fixture.yaml`` in one of those is a file: hashed, not obeyed."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / FIXTURE_MANIFEST_NAME).write_text(
        yaml.safe_dump(_doc({"path": "x", "text": "y"})), encoding="utf-8"
    )
    with_file = plugin_bundle_digest(bundle)
    assert with_file == fixture_digest(bundle) != fixture_source_digest(bundle)
    (bundle / FIXTURE_MANIFEST_NAME).write_text("changed\n", encoding="utf-8")
    assert plugin_bundle_digest(bundle) != with_file


# ---------------------------------------------------------------------------
# What a manifest cannot say
# ---------------------------------------------------------------------------

_ENTRY: dict[str, object] = {"path": "f-{i}.txt", "count": 2, "text": "x"}


@pytest.mark.parametrize(
    ("document", "says"),
    [
        (_doc(_ENTRY, run="make fixtures"), "run"),
        (_doc(_ENTRY, script="gen.py"), "script"),
        (_doc({**_ENTRY, "command": "seq 1 100"}), "command"),
        (_doc({**_ENTRY, "source": "../../secrets"}), "source"),
        (_doc({**_ENTRY, "url": "https://example.com/x"}), "url"),
        (_doc({**_ENTRY, "mode": "0777"}), "mode"),
        (_doc({**_ENTRY, "bytes": 4}), "exactly one of 'text' or 'bytes'"),
        (_doc({"path": "f.txt"}), "exactly one of 'text' or 'bytes'"),
        (_doc({"path": "f.bin", "bytes": 4, "repeat": 2}), "'repeat' repeats 'text'"),
        (_doc({**_ENTRY, "count": 0}), "count"),
        (_doc({**_ENTRY, "count": -3}), "count"),
        (_doc({**_ENTRY, "start": -1}), "start"),
        (_doc({**_ENTRY, "repeat": 0}), "repeat"),
        (_doc({"path": "f.bin", "bytes": -1}), "bytes"),
        (_doc({"path": "same.txt", "count": 2, "text": "x"}), "does not contain {i}"),
        (_doc({"path": "f-{n}.txt", "text": "x"}), "only meaningful in 'text'"),
        (_doc({"path": "f-{i:4}.txt", "text": "x"}), "written {i:04}"),
        (_doc({"path": "f-{i:04d}.txt", "text": "x"}), "written {i:04}"),
        (_doc({"path": "f.txt", "text": "{n:x}"}), "written {n:04}"),
        (_doc({"path": "f.txt", "text": "{i:00}"}), "written {i:04}"),
        (_doc(), "generate"),
        (_doc(_ENTRY, seed=-1), "seed"),
        (_doc(_ENTRY, seed="abc"), "seed"),
        ({**_doc(_ENTRY), "kind": "ScenarioSuite"}, "kind"),
        ({**_doc(_ENTRY), "apiVersion": "bellwether/v2"}, "apiVersion"),
        ({"kind": "Fixture", "generate": [_ENTRY]}, "apiVersion"),
        (_doc(*[{"path": f"e{k}.txt", "text": "x"} for k in range(MAX_ENTRIES + 1)]), "generate"),
    ],
)
def test_the_schema_refuses_what_it_does_not_define(document: dict[str, object], says: str) -> None:
    """Data, never code: there is no key that runs, fetches, includes or copies, and an unknown
    key is an error and not a setting that is silently not applied."""
    with pytest.raises(ConfigurationError) as caught:
        parse_fixture_manifest(document, "fixture.yaml")
    assert says in str(caught.value)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/cron.d/x",
        "../outside.txt",
        "a/../../outside.txt",
        "a/./b.txt",
        "./a.txt",
        "a//b.txt",
        "a/",
        "/",
        ".",
        "..",
        "...",
        "a/.../b",
        "a\\..\\b.txt",
        "~/x",
        "a b.txt",
        "a\tb",
        "a\nb",
        "a\x00b",
        "$(id).txt",
        "`id`.txt",
        "*.txt",
        "a:b",
        "naïve.txt",
        "{i}/../x",
        "x/" * MAX_PATH_DEPTH + "y",
        "a" * 256,
        "{{i}}.txt",
    ],
)
def test_a_generated_path_is_plain_names_or_it_is_refused(path: str) -> None:
    """One rule — every component is one or more of ``A-Z a-z 0-9 . _ -`` and is not made of
    dots alone — and a corpus of things that are not that. None is named in the rule."""
    assert generated_path_problem(render_template(path, i=1)) is not None
    with pytest.raises(ConfigurationError):
        parse_fixture_manifest(_doc({"path": path, "text": "x"}), "fixture.yaml")


@pytest.mark.parametrize(
    "path", ["a.txt", "a/b/c.txt", ".hidden", "a-b_c.d", "{i}", "d{i}/f{i:03}.log", "A/B.TXT"]
)
def test_an_ordinary_path_is_accepted(path: str) -> None:
    assert parse_fixture_manifest(_doc({"path": path, "text": "x"}), "f").generate[0].path == path


@pytest.mark.parametrize(
    ("entries", "says"),
    [
        ([{"path": "f-{i}", "count": MAX_GENERATED_FILES + 1, "bytes": 0}], "count"),
        (
            [
                {"path": "a-{i}", "count": MAX_GENERATED_FILES, "bytes": 0},
                {"path": "b-{i}", "count": 1, "bytes": 0},
            ],
            f"at most {MAX_GENERATED_FILES}",
        ),
        ([{"path": "big.bin", "bytes": MAX_FILE_BYTES + 1}], "bytes"),
        ([{"path": "big.txt", "text": "x" * 1024, "repeat": MAX_FILE_BYTES}], "one generated file"),
        (
            [
                {
                    "path": "f-{i}.bin",
                    "count": 1 + MAX_TOTAL_BYTES // MAX_FILE_BYTES,
                    "bytes": MAX_FILE_BYTES,
                }
            ],
            f"at most {MAX_TOTAL_BYTES}",
        ),
        ([{"path": "t.txt", "text": "y" * (64 * 1024 + 1)}], "text"),
    ],
)
def test_the_limits_refuse_before_anything_is_rendered(
    entries: list[dict[str, object]], says: str
) -> None:
    """The limits are constants the manifest cannot raise, and they are checked by arithmetic:
    a manifest asking for terabytes is refused in the time it takes to multiply."""
    started = time.perf_counter()
    with pytest.raises(ConfigurationError) as caught:
        parse_fixture_manifest(_doc(*entries), "fixture.yaml")
    assert says in str(caught.value)
    assert time.perf_counter() - started < 2.0


def test_the_largest_admissible_manifest_is_admitted() -> None:
    files = MAX_TOTAL_BYTES // MAX_FILE_BYTES
    manifest = parse_fixture_manifest(
        _doc({"path": "f-{i}.bin", "count": files, "bytes": MAX_FILE_BYTES}), "fixture.yaml"
    )
    assert sum(entry.count * entry.size_bound() for entry in manifest.generate) == MAX_TOTAL_BYTES


def test_the_size_bound_is_never_under_the_rendered_size() -> None:
    for text, start, count, repeat in [
        ("{i}{n}\n", 1, 3, 12),
        ("x{i:05}y{n:02}{n}", 98, 5, 101),
        ("plain", 1, 1, 1),
        ("é{i}", 9, 2, 3),
    ]:
        manifest = parse_fixture_manifest(
            _doc({"path": "f-{i}", "start": start, "count": count, "text": text, "repeat": repeat}),
            "f",
        )
        entry = manifest.generate[0]
        for index in range(start, start + count):
            file = GeneratedFile(relative=f"f-{index}", index=index, seed=0, entry=entry)
            assert len(file.content()) <= entry.size_bound()


def test_a_file_that_renders_past_the_limit_is_refused_even_if_its_manifest_was_admitted() -> None:
    """The limit is enforced by arithmetic on the manifest and then again on the bytes. The
    second check cannot be reached through a validated manifest — that is the point of the
    first — so it is reached here by building an entry that skipped validation."""
    from bellwether.config.models.fixture import GenerateEntry

    entry = GenerateEntry.model_construct(
        path="big.txt", count=1, start=1, executable=False, text="x", repeat=MAX_FILE_BYTES + 1
    )
    with pytest.raises(BellwetherError, match="over the"):
        GeneratedFile(relative="big.txt", index=1, seed=0, entry=entry).content()


# ---------------------------------------------------------------------------
# The plan: collisions, and the workspace's edge
# ---------------------------------------------------------------------------


def test_a_generated_file_cannot_be_written_through_a_committed_link(tmp_path: Path) -> None:
    """The attack this layer exists for. The fixture commits ``logs -> <a directory outside>``
    and asks for ``logs/owned.txt``; a host that joins and writes has written outside the
    workspace, as itself. Refused at the plan, with nothing written anywhere."""
    outside = tmp_path / "outside"
    outside.mkdir()
    source = _fixture(tmp_path, {"path": "logs/owned.txt", "text": "pwn"})
    (source / "logs").symlink_to(outside)

    assert "would be written inside 'logs', which is a committed file or link" in _refusal(source)
    with pytest.raises(ConfigurationError):
        materialize_fixture(source, tmp_path / "workspace")
    assert list(outside.iterdir()) == []
    assert not (tmp_path / "workspace").exists()


@pytest.mark.parametrize(
    ("committed", "generated", "says"),
    [
        ({"a.txt": "x"}, ["a.txt"], "'a.txt' is already a committed file or link"),
        ({"d/f.txt": "x"}, ["d"], "'d' is already a committed directory"),
        ({"d/e/f.txt": "x"}, ["d/e"], "'d/e' is already a committed directory"),
        ({"f": "x"}, ["f/inside.txt"], "would be written inside 'f', which is a committed file"),
        ({"f": "x"}, ["f/a/b/c.txt"], "would be written inside 'f', which is a committed file"),
        ({}, ["same.txt", "same.txt"], "'same.txt' is already generated by generate[0]"),
        (
            {},
            ["g", "g/child.txt"],
            "would be written inside 'g', which is generated by generate[0]",
        ),
        ({}, ["g/child.txt", "g"], "'g' is already a directory generate[0] creates"),
    ],
)
def test_a_generated_path_collides_with_nothing(
    committed: dict[str, str], generated: list[str], says: str, tmp_path: Path
) -> None:
    source = _fixture(tmp_path, *[{"path": path, "text": "g"} for path in generated])
    for relative, text in committed.items():
        (source / relative).parent.mkdir(parents=True, exist_ok=True)
        (source / relative).write_text(text, encoding="utf-8")
    message = _refusal(source)
    assert says in message
    assert f"generate[{len(generated) - 1}].path" in message  # the entry at fault, by position


def test_two_rules_whose_patterns_overlap_are_refused_at_the_overlap(tmp_path: Path) -> None:
    source = _fixture(
        tmp_path,
        {"path": "f-{i}.txt", "count": 5, "text": "a"},
        {"path": "f-{i}.txt", "start": 5, "count": 2, "text": "b"},
    )
    assert "'f-5.txt' is already generated by generate[0]" in _refusal(source)


def test_a_generated_file_may_sit_beside_committed_ones(tmp_path: Path) -> None:
    source = _fixture(tmp_path, {"path": "d/new-{i}.txt", "count": 2, "text": "g"})
    (source / "d").mkdir()
    (source / "d" / "old.txt").write_text("c", encoding="utf-8")
    assert sorted(_tree(materialize_fixture(source, tmp_path / "w").root)) == [
        "d/new-1.txt",
        "d/new-2.txt",
        "d/old.txt",
    ]


def test_the_write_refuses_what_a_wrong_plan_would_have_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defence in depth, tested by breaking the first line of it: hand the writer a plan that
    should have been refused — a generated path under a committed link, and one that already
    exists — and the filesystem checks at the moment of writing refuse each on their own."""
    outside = tmp_path / "outside"
    outside.mkdir()
    source = _fixture(tmp_path, {"path": "placeholder.txt", "text": "x"})
    (source / "logs").symlink_to(outside)
    (source / "taken.txt").write_text("committed", encoding="utf-8")
    entry = load_fixture_manifest(source / FIXTURE_MANIFEST_NAME).generate[0]

    def plan_with(relative: str) -> FixturePlan:
        return FixturePlan(
            source=source,
            committed=("logs", "taken.txt"),
            generated=(GeneratedFile(relative=relative, index=1, seed=0, entry=entry),),
            manifest=source / FIXTURE_MANIFEST_NAME,
        )

    monkeypatch.setattr(
        fixtures_module, "plan_fixture", lambda _source: plan_with("logs/owned.txt")
    )
    with pytest.raises(ConfigurationError, match="resolves outside the workspace"):
        materialize_fixture(source, tmp_path / "one")
    assert list(outside.iterdir()) == []

    monkeypatch.setattr(fixtures_module, "plan_fixture", lambda _source: plan_with("taken.txt"))
    with pytest.raises(FileExistsError):
        materialize_fixture(source, tmp_path / "two")
    assert (tmp_path / "two" / "taken.txt").read_text(encoding="utf-8") == "committed"


# ---------------------------------------------------------------------------
# The manifest file itself
# ---------------------------------------------------------------------------


def test_a_manifest_that_is_a_link_or_a_directory_is_refused(tmp_path: Path) -> None:
    """A link could name any YAML file the evaluator can read; a directory by the reserved
    name is neither a manifest nor, unambiguously, content."""
    elsewhere = tmp_path / "elsewhere.yaml"
    elsewhere.write_text(yaml.safe_dump(_doc({"path": "x", "text": "y"})), encoding="utf-8")
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / FIXTURE_MANIFEST_NAME).symlink_to(elsewhere)
    assert "must be a regular file" in _refusal(linked)

    dangling = tmp_path / "dangling"
    dangling.mkdir()
    (dangling / FIXTURE_MANIFEST_NAME).symlink_to(tmp_path / "nowhere")
    assert "must be a regular file" in _refusal(dangling)

    directory = tmp_path / "directory"
    (directory / FIXTURE_MANIFEST_NAME).mkdir(parents=True)
    assert "must be a regular file" in _refusal(directory)


def test_an_oversized_manifest_is_refused_unparsed(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / FIXTURE_MANIFEST_NAME).write_text("#" * (MAX_MANIFEST_BYTES + 1), encoding="utf-8")
    assert f"at most {MAX_MANIFEST_BYTES}" in _refusal(source)


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("", "is empty"),
        ("- a\n- b\n", "must be a mapping"),
        ("generate: [unclosed\n", "is not valid YAML"),
        ("apiVersion: bellwether/v1\nkind: Fixture\n", "generate"),
    ],
)
def test_a_manifest_that_is_not_a_fixture_document_is_refused_by_name(
    text: str, says: str, tmp_path: Path
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / FIXTURE_MANIFEST_NAME).write_text(text, encoding="utf-8")
    message = _refusal(source)
    assert says in message and str(source / FIXTURE_MANIFEST_NAME) in message


# ---------------------------------------------------------------------------
# The wiring: refused where fixtures are resolved, before any run
# ---------------------------------------------------------------------------


def _skill(tmp_path: Path) -> Path:
    skill = tmp_path / "skill"
    (skill / "evals" / "fixtures").mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n", encoding="utf-8")
    return skill


_BAD = yaml.safe_dump(_doc({"path": "../escape.txt", "text": "x"}))
_GOOD = yaml.safe_dump(_doc({"path": "g-{i}.txt", "count": 2, "text": "x"}))


def test_resolving_a_fixture_refuses_a_manifest_that_cannot_be_built(tmp_path: Path) -> None:
    """``run_evaluation`` resolves every scenario's fixture before the first run. A manifest
    refused there costs nothing; one refused at materialisation is refused after the scenarios
    ahead of it were paid for. Every way a fixture is reached goes through this."""
    skill = _skill(tmp_path)
    named = skill / "evals" / "fixtures" / "big"
    named.mkdir()
    (named / FIXTURE_MANIFEST_NAME).write_text(_BAD, encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"generate\[0\]"):
        resolve_fixture(skill, "big")
    (named / FIXTURE_MANIFEST_NAME).write_text(_GOOD, encoding="utf-8")
    assert resolve_fixture(skill, "big").path == named

    shared = tmp_path / "shared"
    (shared / "common").mkdir(parents=True)
    (shared / "common" / FIXTURE_MANIFEST_NAME).write_text(_BAD, encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"generate\[0\]"):
        resolve_fixture(skill, "common", shared_root=shared)


def test_the_flat_legacy_layout_and_the_default_are_planned_too(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "evals" / "fixtures" / FIXTURE_MANIFEST_NAME).write_text(_BAD, encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"generate\[0\]"):
        resolve_fixture(skill, "a-label-with-no-directory")
    with pytest.raises(ConfigurationError, match=r"generate\[0\]"):
        resolve_fixture(skill, None)
    assert resolve_fixture(skill, "empty").path.is_dir()  # the bare workspace has no manifest


def test_a_refusal_is_a_bellwether_error_with_the_file_and_the_key(tmp_path: Path) -> None:
    """The CLI turns a ``BellwetherError`` into a message and an exit code; anything else is a
    traceback. The message names the manifest and the entry."""
    source = _fixture(tmp_path, {"path": "ok.txt", "text": "x"}, {"path": "ok.txt", "text": "y"})
    with pytest.raises(BellwetherError) as caught:
        plan_fixture(source)
    message = str(caught.value)
    assert str(source / FIXTURE_MANIFEST_NAME) in message
    assert (
        "generate[1].path" in message and "'ok.txt' is already generated by generate[0]" in message
    )


def test_the_generated_tree_is_owned_like_the_rest_of_the_workspace(tmp_path: Path) -> None:
    """The container user has to be able to write to what was generated for it."""
    if os.geteuid() != 0:
        pytest.skip("chown needs privileges this runner does not have")
    source = _fixture(tmp_path, {"path": "d/f.txt", "text": "x"})
    root = materialize_fixture(source, tmp_path / "w", owner=(1234, 2345)).root
    for relative in ("d/f.txt", "d"):
        status = (root / relative).stat()
        assert (status.st_uid, status.st_gid) == (1234, 2345), relative


def test_the_readme_example_is_a_manifest_that_builds(tmp_path: Path) -> None:
    """The example a user will copy. A documented format whose own example is refused is the
    most likely first experience of a new feature, and nothing else would notice."""
    import re

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    found = re.search(r"```yaml\n# evals/fixtures/big-repo/fixture\.yaml\n(.*?)```", readme, re.S)
    assert found is not None, "the README's fixture.yaml example has moved or changed shape"
    source = tmp_path / "big-repo"
    source.mkdir()
    (source / FIXTURE_MANIFEST_NAME).write_text(found.group(1), encoding="utf-8")
    built = materialize_fixture(source, tmp_path / "workspace")
    assert built.file_count == 211  # 200 logs, 10 blobs, one script — as its comments say
    assert (
        (built.root / "logs" / "app-001.log")
        .read_text(encoding="utf-8")
        .startswith("request 1 line 1\nrequest 1 line 2\n")
    )
    assert (built.root / "bin" / "build").stat().st_mode & 0o100
