"""Public smoke tests for the RADIUS CoA helpers."""

from __future__ import annotations

import hashlib

import pytest

from radcoa import (
    COA_ACK,
    COA_REQUEST,
    build_request,
    encode_attributes,
    verify_request,
    verify_response,
)

SECRET = b"coa-secret"
GOOD = [(4, b"\x0a\x00\x00\x01"), (1, b"bob")]


def frame(code: int, identifier: int, attrs: list, request_auth: bytes = bytes(16)) -> bytes:
    """Build a packet exactly as the contract describes it."""
    body = bytearray()
    for atype, value in attrs:
        body.append(atype)
        body.append(2 + len(value))
        body.extend(value)
    head = bytes([code, identifier]) + (20 + len(body)).to_bytes(2, "big")
    digest = hashlib.md5(head + bytes(request_auth) + bytes(body) + SECRET).digest()
    return head + digest + bytes(body)


def test_attribute_length_counts_its_own_header() -> None:
    assert encode_attributes([(1, b"ab")]) == b"\x01\x04ab"


def test_empty_attribute_value_is_rejected() -> None:
    with pytest.raises(ValueError):
        encode_attributes([(1, b"")])


def test_request_round_trip() -> None:
    parsed = verify_request(SECRET, build_request(SECRET, 7, GOOD))
    assert parsed["code"] == COA_REQUEST
    assert parsed["identifier"] == 7
    assert parsed["attributes"] == GOOD


def test_tampered_request_is_rejected() -> None:
    raw = bytearray(frame(COA_REQUEST, 7, GOOD))
    raw[-1] ^= 0xFF
    with pytest.raises(ValueError):
        verify_request(SECRET, bytes(raw))


def test_reply_must_echo_the_identifier() -> None:
    request = verify_request(SECRET, frame(COA_REQUEST, 7, GOOD))
    reply = frame(COA_ACK, 8, [], request_auth=request["authenticator"])
    assert verify_response(SECRET, request, reply) == {"ok": False, "reason": "identifier"}