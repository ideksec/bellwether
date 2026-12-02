"""Fixture materialisation with normalized metadata (§9.1 step 1, §9.3).

Bellwether's job is to *measure* nondeterminism, so it must hold everything else
constant. An ordinary copy does not: it stamps each repetition with the time it happened
and whatever umask the runner had, so every repetition starts from a workspace that
differs from the last in mtime and mode. That is non-identical in exactly the way §9.3
forbids, and it adds metadata churn to the filesystem diff that reads as skill behaviour.

Fixtures are therefore re-materialised per repetition — never reused — with mtimes,
modes and ownership normalised, so that two materialisations of the same fixture are
byte- and metadata-identical.

**Generated content.** A ``fixture.yaml`` at the fixture's root declares files to generate
(:mod:`bellwether.config.models.fixture`). One function, :func:`plan_fixture`, decides what the
workspace will hold — the committed files, minus the manifest, plus the generated ones — and
both consumers ask it: :func:`materialize_fixture` writes that plan, and
:func:`fixture_source_digest` hashes it. The run cache keys on the second and the trace
records the first, so they have to be one answer, and a rule implemented twice is how two
answers happen.

The manifest is written by the party under evaluation and acted on by the host. What keeps a
generated file inside the workspace is not a check on the spelling of its path but the shape
of the plan: a generated path is a sequence of plain names, and none of its parents may be
anything the fixture committed as a file or a link.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from bellwether.config.fixture_loader import load_fixture_manifest
from bellwether.config.models.fixture import (
    FIXTURE_MANIFEST_NAME,
    MAX_FILE_BYTES,
    GenerateEntry,
    generated_path_problem,
    render_template,
)
from bellwether.determinism import sorted_walk, stable_hash_bytes
from bellwether.errors import BellwetherError, ConfigurationError, UserFacingProblem

__all__ = [
    "DIRECTORY_MODE",
    "EXECUTABLE_MODE",
    "FILE_MODE",
    "FIXTURE_DIGEST_FORMAT",
    "GENERATED_BYTES_FORMAT",
    "NORMALIZED_MTIME",
    "FixturePlan",
    "GeneratedFile",
    "MaterializedFixture",
    "fixture_digest",
    "fixture_source_digest",
    "materialize_fixture",
    "normalize_metadata",
    "plan_fixture",
]

#: The fixed epoch every materialised file is stamped with: 1980-01-01T00:00:00Z. Chosen
#: because it is the earliest timestamp several archive formats can represent, so a
#: fixture that later travels through one is not silently re-stamped.
NORMALIZED_MTIME = 315_532_800

FILE_MODE = 0o644
#: The mode a generated file has while it is being written, before normalisation.
_WRITING_MODE = 0o600
EXECUTABLE_MODE = 0o755
DIRECTORY_MODE = 0o755

#: Domain separator for the fixture digest. Distinct from the skill digest's, so a
#: fixture and a skill package containing identical bytes do not produce the same digest
#: and cannot be confused for one another in a cache key.
FIXTURE_DIGEST_FORMAT = "bellwether/fixture-digest/2"


#: Domain separator for the bytes of a ``bytes`` file. The stream is SHA-256 in counter mode
#: over (this tag, the manifest's seed, the file's workspace path), written out here and not
#: borrowed from :mod:`random`, so the same manifest yields the same bytes on any interpreter.
GENERATED_BYTES_FORMAT = "bellwether/fixture-generated-bytes/1"


@dataclass(frozen=True)
class GeneratedFile:
    """One file a manifest asked for, resolved to its workspace path."""

    #: Workspace-relative POSIX path, already rendered and already judged.
    relative: str
    index: int
    seed: int
    entry: GenerateEntry

    @property
    def executable(self) -> bool:
        return self.entry.executable

    def content(self) -> bytes:
        """The file's bytes. A pure function of the manifest: no clock, no host state."""
        entry = self.entry
        if entry.text is None:
            data = _generated_bytes(self.seed, self.relative, entry.byte_count or 0)
        else:
            once = render_template(entry.text, i=self.index)
            if once == render_template(entry.text, i=self.index, n=2):
                # No ``{n}``: every repetition is the same string.
                text = once * entry.repetitions
            else:
                text = "".join(
                    render_template(entry.text, i=self.index, n=n)
                    for n in range(1, entry.repetitions + 1)
                )
            data = text.encode("utf-8")
        if len(data) > MAX_FILE_BYTES:  # the manifest's bound said otherwise; believe the bytes
            raise BellwetherError(
                f"generated fixture file {self.relative!r} rendered to {len(data)} bytes, over "
                f"the {MAX_FILE_BYTES}-byte limit its manifest was admitted under"
            )
        return data


def _generated_bytes(seed: int, relative: str, size: int) -> bytes:
    prefix = hashlib.sha256()
    _feed(prefix, GENERATED_BYTES_FORMAT.encode("utf-8"))
    _feed(prefix, str(seed).encode("ascii"))
    _feed(prefix, relative.encode("utf-8"))
    out = bytearray()
    counter = 0
    while len(out) < size:
        block = prefix.copy()
        block.update(counter.to_bytes(8, "big"))
        out += block.digest()
        counter += 1
    return bytes(out[:size])


@dataclass(frozen=True)
class FixturePlan:
    """What a fixture's workspace will hold: the one answer both consumers read."""

    source: Path
    #: Committed files and symlinks, workspace-relative, in digest order. Never the manifest.
    committed: tuple[str, ...]
    #: Generated files, in digest order.
    generated: tuple[GeneratedFile, ...]
    #: The manifest that asked for them, or ``None`` for a fixture that is only a directory.
    manifest: Path | None = None


def plan_fixture(source: Path) -> FixturePlan:
    """Decide what ``source`` materialises to, or refuse.

    Refusals are :class:`ConfigurationError` naming the manifest: this runs before a container
    exists and before a token is spent, and a fixture that cannot be built is a problem with a
    document, to be read by whoever wrote it.
    """
    if not source.is_dir():
        raise FileNotFoundError(f"fixture directory not found: {source}")
    manifest_path = source / FIXTURE_MANIFEST_NAME
    committed = [relative.as_posix() for relative in sorted_walk(source)]
    if not (manifest_path.is_symlink() or manifest_path.exists()):
        return FixturePlan(source=source, committed=tuple(committed), generated=())
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ConfigurationError(
            manifest_path,
            [
                UserFacingProblem(
                    "",
                    "must be a regular file",
                    f"'{FIXTURE_MANIFEST_NAME}' at the root of a fixture is the manifest; a "
                    "link or a directory by that name is neither a manifest nor content",
                )
            ],
        )
    manifest = load_fixture_manifest(manifest_path)
    committed = [relative for relative in committed if relative != FIXTURE_MANIFEST_NAME]

    # Every path the workspace already holds, and every directory that implies. A generated
    # file may be neither, and may not pass *through* a leaf: a committed ``logs -> /var/log``
    # with a generated ``logs/x`` is the host writing outside the workspace.
    leaves: dict[str, str] = dict.fromkeys(committed, "a committed file or link")
    directories: dict[str, str] = {}
    for leaf in committed:
        for parent in _parents(leaf):
            directories[parent] = "a committed directory"

    generated: list[GeneratedFile] = []
    for position, entry in enumerate(manifest.generate):
        for index in range(entry.start, entry.last_index + 1):
            relative = render_template(entry.path, i=index)
            where = f"generate[{position}].path"
            problem = generated_path_problem(relative)
            if problem is None and relative in leaves:
                problem = f"is already {leaves[relative]} in this fixture"
            if problem is None and relative in directories:
                problem = f"is already {directories[relative]} in this fixture"
            if problem is None:
                for parent in _parents(relative):
                    if parent in leaves:
                        problem = (
                            f"would be written inside {parent!r}, which is {leaves[parent]}, "
                            "not a directory"
                        )
                        break
            if problem is not None:
                raise ConfigurationError(
                    manifest_path, [UserFacingProblem(where, f"{relative!r} {problem}")]
                )
            leaves[relative] = f"generated by generate[{position}]"
            for parent in _parents(relative):
                directories.setdefault(parent, f"a directory generate[{position}] creates")
            generated.append(
                GeneratedFile(relative=relative, index=index, seed=manifest.seed, entry=entry)
            )

    return FixturePlan(
        source=source,
        committed=tuple(committed),
        generated=tuple(sorted(generated, key=lambda file: file.relative)),
        manifest=manifest_path,
    )


def _parents(relative: str) -> Iterator[str]:
    parts = relative.split("/")
    for depth in range(1, len(parts)):
        yield "/".join(parts[:depth])


@dataclass(frozen=True)
class MaterializedFixture:
    """The result of materialising one fixture into a workspace."""

    source: Path
    root: Path
    #: Digest over content and relative path, with canary paths excluded (§9.3).
    digest: str
    file_count: int
    total_bytes: int
    #: Paths excluded from the digest because a canary was planted there. Recorded so the
    #: exclusion is auditable rather than implicit.
    excluded_paths: tuple[str, ...] = ()
    #: Symlinks copied as links. Recorded because a fixture that links out of itself is
    #: worth knowing about before it is mounted into a container.
    symlinks: tuple[str, ...] = ()
    #: Files a ``fixture.yaml`` generated, by workspace path. They are in ``file_count``,
    #: ``total_bytes`` and the digest like any other file; this says which ones they were.
    generated: tuple[str, ...] = ()


def normalize_metadata(
    path: Path,
    *,
    is_dir: bool,
    executable: bool,
    owner: tuple[int, int] | None = None,
) -> None:
    """Flatten metadata on one materialised entry.

    Modes collapse to a fixed pair, except that the executable bit is preserved: a
    fixture whose script stops being executable is a broken fixture, and the run would
    fail for a reason that has nothing to do with the skill.

    ``owner`` is the ``(uid, gid)`` the container runs as. It matters: the workspace is
    written by the host process and then written *into* by a non-root container user, so
    a workspace left owned by the host uid is one the agent cannot write to at all. The
    first hardened container run against this code failed exactly that way, on every
    file, which reads as a skill that did nothing.

    Where the host process lacks the privilege to chown, the ownership step is skipped
    rather than raising: on a rootless runner the uid is already mapped and the chown
    would be both impossible and unnecessary.
    """
    if is_dir:
        path.chmod(DIRECTORY_MODE)
    else:
        path.chmod(EXECUTABLE_MODE if executable else FILE_MODE)
    if owner is not None:
        with contextlib.suppress(PermissionError):
            os.chown(path, owner[0], owner[1], follow_symlinks=False)
    os.utime(path, (NORMALIZED_MTIME, NORMALIZED_MTIME), follow_symlinks=False)


def materialize_fixture(
    source: Path,
    destination: Path,
    *,
    exclude_from_digest: frozenset[str] | None = None,
    owner: tuple[int, int] | None = None,
) -> MaterializedFixture:
    """Build ``source``'s workspace at ``destination`` with normalised metadata: the fixture's
    committed files, and whatever its ``fixture.yaml`` generates (:func:`plan_fixture`).

    Args:
        source: The fixture directory.
        destination: A fresh directory, created if absent. It must be empty: reusing a
            workspace across repetitions is the thing this function exists to prevent.
        exclude_from_digest: Workspace-relative paths whose content is excluded from the
            digest — the canary paths. §3.5 randomises canary markers per evaluation and
            §19 keys the run cache on ``fixture_digest``; without this exclusion the cache
            would miss on every evaluation.
        owner: ``(uid, gid)`` the container runs as. A workspace the agent cannot write
            to produces a run that looks like a skill which did nothing.
    """
    plan = plan_fixture(source)
    destination.mkdir(parents=True, exist_ok=True)
    if any(destination.iterdir()):
        raise FileExistsError(
            f"{destination} is not empty; fixtures are re-materialised per repetition, "
            "never reused, so that every repetition starts from identical bytes (§9.3)"
        )

    symlinks: list[str] = []
    for relative in map(Path, plan.committed):
        origin = source / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)

        if origin.is_symlink():
            target.symlink_to(origin.readlink())
            if owner is not None:
                with contextlib.suppress(PermissionError):
                    os.chown(target, owner[0], owner[1], follow_symlinks=False)
            symlinks.append(relative.as_posix())
            continue

        shutil.copyfile(origin, target)
        normalize_metadata(
            target,
            is_dir=False,
            executable=bool(origin.stat().st_mode & 0o100),
            owner=owner,
        )

    root = destination.resolve()
    for file in plan.generated:
        target = destination / file.relative
        target.parent.mkdir(parents=True, exist_ok=True)
        # The plan already refused a path through anything but a plain directory. This asks
        # the filesystem the same question, at the moment of writing: the parent must still
        # resolve inside the workspace, and the file must not exist — as a file or as a link.
        if not target.parent.resolve().is_relative_to(root):
            raise ConfigurationError(
                plan.manifest or source,
                [
                    UserFacingProblem(
                        "generate", f"{file.relative!r} resolves outside the workspace"
                    )
                ],
            )
        # Created private to the host process. The mode the workspace is *meant* to have —
        # 0644 or 0755, readable by the container's user, as §9.1 normalises every fixture
        # file — is set by ``normalize_metadata`` below, once the content is complete.
        descriptor = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, _WRITING_MODE
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(file.content())
        normalize_metadata(target, is_dir=False, executable=file.executable, owner=owner)

    # Directories are normalised after their contents: writing a file into a directory
    # updates that directory's mtime, so stamping it first would be undone.
    for directory in sorted(
        (path for path in destination.rglob("*") if path.is_dir() and not path.is_symlink()),
        key=lambda path: len(path.parts),
        reverse=True,
    ):
        normalize_metadata(directory, is_dir=True, executable=False, owner=owner)
    normalize_metadata(destination, is_dir=True, executable=False, owner=owner)

    excluded = exclude_from_digest or frozenset()
    digest, count, total = _digest_tree(destination, excluded)
    return MaterializedFixture(
        source=source,
        root=destination,
        digest=digest,
        file_count=count,
        total_bytes=total,
        excluded_paths=tuple(sorted(excluded)),
        symlinks=tuple(symlinks),
        generated=tuple(file.relative for file in plan.generated),
    )


def fixture_digest(root: Path, exclude: frozenset[str] | None = None) -> str:
    """Digest a tree exactly as it stands on disk, excluding canary paths.

    For a *materialised* workspace, or any tree that is not a fixture source (a plugin bundle).
    It reads no manifest: a ``fixture.yaml`` in such a tree is a file like any other. For a
    fixture's source directory use :func:`fixture_source_digest`.
    """
    return _digest_tree(root, exclude or frozenset())[0]


def fixture_source_digest(source: Path, exclude: frozenset[str] | None = None) -> str:
    """Digest what ``source`` *will materialise to*, without materialising it.

    The run cache keys on this before any workspace exists (§19.2). It is computed from the
    same plan :func:`materialize_fixture` writes and fed through the same entry format as
    :func:`fixture_digest`, so it equals the digest of the materialised workspace — a property
    asserted over a corpus of fixtures, not left to the two staying in step by hand. For a
    fixture with no manifest it is the digest of the directory, as it always was.
    """
    plan = plan_fixture(source)
    excluded = exclude or frozenset()
    generated = {file.relative: file for file in plan.generated}

    def entries() -> Iterator[tuple[bytes, bytes, str, bytes]]:
        for relative in sorted([*plan.committed, *generated]):
            if relative in excluded:
                continue
            if relative in generated:
                file = generated[relative]
                yield b"file", (b"1" if file.executable else b"0"), relative, file.content()
            else:
                yield _disk_entry(source / relative, relative)

    return _digest_entries(entries())[0]


def _digest_tree(root: Path, exclude: frozenset[str]) -> tuple[str, int, int]:
    """Digest content, paths, entry kind and executability, each field length-prefixed.

    Three fields, and the last two are why the format is at ``/2``. Length-prefixing stops one
    name being read as another. The **kind tag** stops a symlink being read as a regular file:
    a symlink's stand-in content is ``symlink:<target>``, which is byte-identical to the content
    of an ordinary file holding that text, so without the tag the two hash the same tree to the
    same value. The **executable bit** is here because ``materialize_fixture`` preserves it —
    §9.3 normalises the mode to 0644 or 0755 and a fixture whose script stops being executable
    is a broken fixture — so a tree that stages differently must digest differently. The digest
    is a cache key (§19.2) and a provenance record; two inputs that behave differently in the
    container must not share one.

    `skill/digests.py` learned the kind tag at ``DIGEST_FORMAT/3`` after the same collision was
    found in the package merkle. This is the identical bug in the sibling digest, which the fix
    there did not reach — worth saying, because "we fixed that class of thing" is not the same
    statement as "we fixed it everywhere it occurs".
    """
    return _digest_entries(
        _disk_entry(root / relative, relative.as_posix())
        for relative in sorted_walk(root)
        if relative.as_posix() not in exclude
    )


def _disk_entry(path: Path, posix: str) -> tuple[bytes, bytes, str, bytes]:
    """One entry as it stands on disk: kind, executable bit, path, content."""
    if path.is_symlink():
        return b"symlink", b"0", posix, f"symlink:{path.readlink()}".encode()
    executable = b"1" if path.stat().st_mode & 0o100 else b"0"
    return b"file", executable, posix, path.read_bytes()


def _digest_entries(entries: Iterable[tuple[bytes, bytes, str, bytes]]) -> tuple[str, int, int]:
    """The digest format, in one place: fed by a walk of a tree on disk and by a fixture plan
    alike. ``entries`` must arrive in path order. Returns ``(digest, files, bytes)``; a
    symlink counts as a file and contributes no bytes."""
    hasher = hashlib.sha256()
    _feed(hasher, FIXTURE_DIGEST_FORMAT.encode("utf-8"))

    count = 0
    total = 0
    for kind, executable, posix, content in entries:
        if kind == b"file":
            total += len(content)
        count += 1
        _feed(hasher, kind)
        _feed(hasher, executable)
        _feed(hasher, posix.encode("utf-8"))
        _feed(hasher, stable_hash_bytes(content).encode("utf-8"))

    hasher.update(count.to_bytes(8, "big"))
    return "sha256:" + hasher.hexdigest(), count, total


def _feed(hasher: hashlib._Hash, data: bytes) -> None:
    hasher.update(len(data).to_bytes(8, "big"))
    hasher.update(data)
