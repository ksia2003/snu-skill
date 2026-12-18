"""Test helpers: decide what the SNU SSO says, so no test asks the real SSO server."""

from __future__ import annotations

from unittest import mock

from snu_core import sso


def sso_says(state: str):
    """Patch `sso.check` (and so `sso.lost`) to answer `state` ("alive", "signed_out", "unknown")."""
    return mock.patch.object(sso, "check", return_value={"state": state, "reason": "test", "checked_at": 0})


def alive():
    return sso_says(sso.ALIVE)


def signed_out():
    return sso_says(sso.SIGNED_OUT)


def no_network_probe():
    """Any real SSO question fails the test instead of reaching the school."""
    return mock.patch.object(sso, "probe", side_effect=AssertionError("a test asked the real SSO server"))


def public_dns():
    """Answer every DNS question with a public address, so address checks run without the network
    (a test that wants another answer patches `socket.getaddrinfo` inside this)."""
    import socket

    real = socket.getaddrinfo

    def answer(host, port=None, *a, **k):
        if host in ("127.0.0.1", "::1", "localhost"):
            return real(host, port, *a, **k)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("147.46.10.91", port or 443))]

    return mock.patch.object(socket, "getaddrinfo", side_effect=answer)

