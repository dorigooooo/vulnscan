"""Parse scan XML with bounded nesting and explicit DTD restrictions."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator

# ElementTree only builds nodes. Expat rejects DTD subsets and external resources below.
from xml.etree import ElementTree  # nosec B405
from xml.parsers import expat  # nosec B406


def parse_scan_xml(
    chunks: Iterable[str], on_root: Callable[[dict[str, str]], None],
) -> Iterator[ElementTree.Element]:
    """Yield one host at a time and reject declarations with DTD content."""
    builder: ElementTree.TreeBuilder | None = None
    parser = expat.ParserCreate()
    depth = 0
    completed: list[ElementTree.Element] = []

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth, builder
        depth += 1
        if depth > 128:
            raise ValueError("Scan XML nesting exceeds 128 elements")
        if depth == 1:
            if name != "nmaprun":
                raise ValueError("expected an nmaprun root element")
            on_root(attributes)
        if depth == 2 and name == "host":
            builder = ElementTree.TreeBuilder()
        if builder is not None:
            builder.start(name, attributes)

    def end(name: str) -> None:
        nonlocal depth, builder
        if builder is not None:
            builder.end(name)
            if depth == 2:
                completed.append(builder.close())
                builder = None
        depth -= 1

    def data(value: str) -> None:
        if builder is not None:
            builder.data(value)

    def doctype(name: str, system_id: str | None, public_id: str | None, internal: int) -> None:
        if name != "nmaprun" or system_id is not None or public_id is not None or internal:
            raise ValueError("Scan XML cannot contain entity declarations or external or internal DTD subsets")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = data
    parser.StartDoctypeDeclHandler = doctype
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        for chunk in chunks:
            parser.Parse(chunk, False)
            yield from completed
            completed.clear()
        parser.Parse("", True)
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed scan XML: {exc}") from exc
