"""Parse scan XML with bounded nesting and explicit DTD restrictions."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

# ElementTree only builds nodes. Expat rejects DTD subsets and external resources below.
from xml.etree import ElementTree  # nosec B405
from xml.parsers import expat  # nosec B406


@dataclass
class _HostTree:
    on_root: Callable[[dict[str, str]], None]
    builder: ElementTree.TreeBuilder | None = None
    depth: int = 0
    completed: list[ElementTree.Element] = field(default_factory=list)

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self.depth += 1
        if self.depth > 128:
            raise ValueError("Scan XML nesting exceeds 128 elements")
        if self.depth == 1:
            if name != "nmaprun":
                raise ValueError("expected an nmaprun root element")
            self.on_root(attributes)
        if self.depth == 2 and name == "host":
            self.builder = ElementTree.TreeBuilder()
        if self.builder is not None:
            self.builder.start(name, attributes)

    def end(self, name: str) -> None:
        if self.builder is not None:
            self.builder.end(name)
            if self.depth == 2:
                self.completed.append(self.builder.close())
                self.builder = None
        self.depth -= 1

    def data(self, value: str) -> None:
        if self.builder is not None:
            self.builder.data(value)


def _doctype(name: str, system_id: str | None, public_id: str | None, internal: int) -> None:
    if name != "nmaprun" or system_id is not None or public_id is not None or internal:
        raise ValueError("Scan XML cannot contain entity declarations or external or internal DTD subsets")


def parse_scan_xml(
    chunks: Iterable[str], on_root: Callable[[dict[str, str]], None],
) -> Iterator[ElementTree.Element]:
    """Yield one host at a time and reject declarations with DTD content."""
    tree = _HostTree(on_root)
    parser = expat.ParserCreate()
    parser.StartElementHandler = tree.start
    parser.EndElementHandler = tree.end
    parser.CharacterDataHandler = tree.data
    parser.StartDoctypeDeclHandler = _doctype
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        for chunk in chunks:
            parser.Parse(chunk, False)
            yield from tree.completed
            tree.completed.clear()
        parser.Parse("", True)
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed scan XML: {exc}") from exc
