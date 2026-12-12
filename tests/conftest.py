"""Keep tests independent of live network services."""

import sys


_NETWORK_EVENTS = {
    "socket.connect",
    "socket.getaddrinfo",
    "socket.gethostbyaddr",
    "socket.gethostbyname",
    "socket.getnameinfo",
    "socket.sendmsg",
    "socket.sendto",
}


def _reject_network(event: str, _args: tuple[object, ...]) -> None:
    if event in _NETWORK_EVENTS:
        raise AssertionError(f"Unexpected network operation in tests ({event}). Mock the request.")


def pytest_sessionstart() -> None:
    """Block Python network operations before collecting tests."""
    sys.addaudithook(_reject_network)
