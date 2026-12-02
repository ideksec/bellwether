"""``fixture.yaml`` — generated workspace content (§9.1 step 1).

A fixture is a plain directory. A fixture that needs two hundred log files, or a few megabytes
of data to walk, should not have to commit them: a ``fixture.yaml`` at the fixture's root
declares files to be generated when the workspace is materialised.

The document is **data, never code**. A fixture arrives in the same pull request as the skill
under test (§7.2), so everything in it is written by the party being evaluated, and
materialisation happens on the host. There is no command, no script hook, no include, no
fetch; a file is a templated string or a count of bytes, and nothing else. The template is not
Python's format mini-language either — ``str.format`` on an attacker's string is attribute
access — but two literal tokens, ``{i}`` and ``{n}``, replaced by this module's own code.

Everything a manifest can ask for is bounded here, by constants the manifest cannot raise: a
scenario is evaluated content, not operator configuration.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import ConfigDict, Field, model_validator

from bellwether.config.models.common import Document, StrictModel

__all__ = [
    "FIXTURE_MANIFEST_NAME",
    "MAX_ENTRIES",
    "MAX_FILE_BYTES",
    "MAX_GENERATED_FILES",
    "MAX_MANIFEST_BYTES",
    "MAX_PATH_CHARS",
    "MAX_PATH_DEPTH",
    "MAX_TEMPLATE_CHARS",
    "MAX_TOTAL_BYTES",
    "FixtureManifest",
    "GenerateEntry",
    "generated_path_problem",
    "render_template",
    "rendered_size_bound",
    "template_problem",
]

#: The manifest's name, at the root of a fixture directory. Never copied into the workspace:
#: it is Bellwether's own file, and the presence of one is an instrumentation tell (§3.5).
FIXTURE_MANIFEST_NAME = "fixture.yaml"

MAX_MANIFEST_BYTES = 256 * 1024
MAX_ENTRIES = 64
MAX_GENERATED_FILES = 10_000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_TEMPLATE_CHARS = 64 * 1024
MAX_PATH_DEPTH = 16
MAX_PATH_CHARS = 512
_MAX_SEED = 2**63 - 1
_MAX_INDEX = 10**12

#: Anything shaped like a use of one of the two tokens. The spec after the colon is captured
#: loosely on purpose, so a near-miss (``{i:4}``, ``{i:04d}``) is *found* and refused by name
#: instead of being left in the output as literal text.
_TOKEN = re.compile(r"\{(?P<name>[in])(?::(?P<spec>[^{}]*))?\}")
#: The one accepted spec: zero-padding to a width of one to nine digits.
_SPEC = re.compile(r"0[1-9]")
#: One path component, after rendering: one or more of a small set of characters, and not
#: made of dots alone. An allowlist — there is no separator in it, no NUL, no shell or glob
#: character to reason about — and the dot rule is a property of the name (``.``, ``..`` and
#: ``...`` alike), not a list of the two names that happen to mean something.
_COMPONENT = re.compile(r"(?!\.+$)[A-Za-z0-9._-]+")


def template_problem(template: str, *, allow: frozenset[str]) -> str | None:
    """Why ``template`` is not a usable template, or ``None``. ``allow`` names the tokens that
    may appear: ``{i}`` (the file's index) everywhere, ``{n}`` (the repetition) in text only.

    Braces that are not one of the two tokens are literal — ``{"id": {i}}`` and ``${HOME}`` are
    ordinary content. Only something that *is* a use of ``i`` or ``n`` is held to the grammar.
    """
    for match in _TOKEN.finditer(template):
        name, spec = match.group("name"), match.group("spec")
        if name not in allow:
            return (
                f"uses {match.group(0)!r}, which is only meaningful in 'text' "
                "(it counts the repetitions of a file's text, and a path has none)"
            )
        if spec is not None and not _SPEC.fullmatch(spec):
            return (
                f"uses {match.group(0)!r}; the only format is zero-padding to a width of 1-9, "
                f"written {{{name}:04}}"
            )
    return None


def render_template(template: str, *, i: int, n: int = 1) -> str:
    """Substitute the two tokens. The whole of the template language."""

    def substitute(match: re.Match[str]) -> str:
        value = i if match.group("name") == "i" else n
        spec = match.group("spec")
        return str(value) if spec is None else str(value).zfill(int(spec[1:]))

    return _TOKEN.sub(substitute, template)


def rendered_size_bound(template: str, *, max_i: int, max_n: int, repeat: int) -> int:
    """An upper bound, in bytes, on ``repeat`` renderings of ``template`` — computed without
    rendering, so that refusing an oversized manifest costs nothing proportional to its size."""
    literal = len(_TOKEN.sub("", template).encode("utf-8"))
    widths = 0
    for match in _TOKEN.finditer(template):
        largest = max_i if match.group("name") == "i" else max_n
        spec = match.group("spec")
        widths += max(len(str(largest)), int(spec[1:]) if spec else 0)
    return repeat * (literal + widths)


def generated_path_problem(rendered: str) -> str | None:
    """Why a *rendered* path cannot be generated, or ``None``.

    Judged after rendering, on what the path is, not on how the template spelled it. The rule
    is an allowlist per component, so an absolute path, a parent traversal, an empty component,
    a backslash and a NUL are all refused by not being the one accepted shape.
    """
    if len(rendered) > MAX_PATH_CHARS:
        return f"is longer than {MAX_PATH_CHARS} characters"
    components = rendered.split("/")
    if len(components) > MAX_PATH_DEPTH:
        return f"is more than {MAX_PATH_DEPTH} directories deep"
    for component in components:
        if not _COMPONENT.fullmatch(component):
            return (
                f"has the component {component!r}; each part of a generated path is one or "
                "more of the characters A-Z a-z 0-9 . _ - and is not made of dots alone"
            )
        if len(component) > 255:
            return "has a component longer than 255 characters"
    return None


class GenerateEntry(StrictModel):
    """One rule: ``count`` files at ``path``, each holding ``text`` or ``bytes``.

    Whitespace in ``text`` is content — a trailing newline is the difference between a file
    that ends properly and one that does not — so this model does not strip strings.
    """

    model_config = ConfigDict(str_strip_whitespace=False)

    #: Workspace-relative path template. ``{i}`` is the file's index; ``{i:04}`` zero-pads it.
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    #: How many files this rule makes: indexes ``start`` to ``start + count - 1``.
    count: int = Field(default=1, ge=1, le=MAX_GENERATED_FILES)
    start: int = Field(default=1, ge=0, le=_MAX_INDEX)
    executable: bool = False
    #: The file's text, as UTF-8. ``{i}`` is the file's index, ``{n}`` the repetition.
    text: str | None = Field(default=None, max_length=MAX_TEMPLATE_CHARS)
    #: Write ``text`` this many times (``{n}`` runs 1 to ``repeat``). Only with ``text``.
    repeat: int | None = Field(default=None, ge=1, le=MAX_FILE_BYTES)
    #: Instead of ``text``: this many pseudo-random bytes, fixed by the manifest's ``seed`` and
    #: the file's path, so the same manifest always yields the same bytes.
    byte_count: int | None = Field(default=None, ge=0, le=MAX_FILE_BYTES, alias="bytes")

    @model_validator(mode="after")
    def _one_kind_of_content(self) -> GenerateEntry:
        if (self.text is None) == (self.byte_count is None):
            raise ValueError("give exactly one of 'text' or 'bytes'")
        if self.repeat is not None and self.text is None:
            raise ValueError("'repeat' repeats 'text'; it has no meaning with 'bytes'")
        return self

    @model_validator(mode="after")
    def _templates_are_well_formed(self) -> GenerateEntry:
        problem = template_problem(self.path, allow=frozenset({"i"}))
        if problem is not None:
            raise ValueError(f"path {problem}")
        for index in (self.start, self.last_index):
            problem = generated_path_problem(render_template(self.path, i=index))
            if problem is not None:
                raise ValueError(f"path {problem}")
        if self.count > 1 and render_template(self.path, i=1) == render_template(self.path, i=2):
            raise ValueError(
                "path does not contain {i}, so all of its files would have the same name; "
                "write the index into the path, e.g. 'logs/app-{i:03}.log'"
            )
        if self.text is not None:
            problem = template_problem(self.text, allow=frozenset({"i", "n"}))
            if problem is not None:
                raise ValueError(f"text {problem}")
        return self

    @property
    def last_index(self) -> int:
        return self.start + self.count - 1

    @property
    def repetitions(self) -> int:
        return self.repeat if self.repeat is not None else 1

    def size_bound(self) -> int:
        """An upper bound on one file's bytes (exact for ``bytes``)."""
        if self.text is None:
            return self.byte_count or 0
        return rendered_size_bound(
            self.text, max_i=self.last_index, max_n=self.repetitions, repeat=self.repetitions
        )


class FixtureManifest(Document):
    """A fixture's ``fixture.yaml``."""

    kind: Literal["Fixture"]
    #: Fixes the bytes of every ``bytes`` file. Recorded in the manifest, so the content is
    #: reproducible from the fixture alone (§24).
    seed: int = Field(default=0, ge=0, le=_MAX_SEED)
    generate: tuple[GenerateEntry, ...] = Field(max_length=MAX_ENTRIES)

    @model_validator(mode="after")
    def _within_the_limits(self) -> FixtureManifest:
        # Checked here and not as the field's minimum length: a field-level minimum is also
        # reported when the only entry is itself invalid ("at least 1 item … not 0"), beside
        # the real problem and louder than it.
        if not self.generate:
            raise ValueError(
                "'generate' is empty; a manifest that generates nothing is a fixture that "
                "does not need one"
            )
        files = sum(entry.count for entry in self.generate)
        if files > MAX_GENERATED_FILES:
            raise ValueError(
                f"generates {files} files; a fixture may generate at most {MAX_GENERATED_FILES}"
            )
        total = 0
        for position, entry in enumerate(self.generate):
            bound = entry.size_bound()
            if bound > MAX_FILE_BYTES:
                raise ValueError(
                    f"generate[{position}] could write a file of up to {bound} bytes; one "
                    f"generated file may hold at most {MAX_FILE_BYTES}"
                )
            total += bound * entry.count
        if total > MAX_TOTAL_BYTES:
            raise ValueError(
                f"could generate up to {total} bytes in all; a fixture may generate at most "
                f"{MAX_TOTAL_BYTES}"
            )
        return self
