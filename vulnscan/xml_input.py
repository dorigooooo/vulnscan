"""Parse scan XML with bounded nesting and explicit DTD restrictions."""

from __future__ import annotations

from xml.etree import ElementTree  # nosec B405 - Used only to construct the element tree.
from xml.parsers import expat  # nosec B406 - DTD subsets and external resources are rejected below.


def parse_scan_xml(content: str) -> ElementTree.Element:
    """Accept Nmap's plain doctype and reject declarations with DTD content."""
    builder = ElementTree.TreeBuilder()
    parser = expat.ParserCreate()
    depth = 0

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > 128:
            raise ValueError("Scan XML nesting exceeds 128 elements")
        builder.start(name, attributes)

    def end(name: str) -> None:
        nonlocal depth
        builder.end(name)
        depth -= 1

    def doctype(name: str, system_id: str | None, public_id: str | None, internal: int) -> None:
        if name != "nmaprun" or system_id is not None or public_id is not None or internal:
            raise ValueError("Scan XML cannot contain entity declarations or external or internal DTD subsets")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.StartDoctypeDeclHandler = doctype
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        parser.Parse(content, True)
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed scan XML: {exc}") from exc
    return builder.close()
