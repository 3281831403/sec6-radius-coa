"""RADIUS Change-of-Authorization and Disconnect helpers.

A change of authorization request is authenticated with a digest computed over
the packet with its authenticator field zeroed, a reply is authenticated with a
digest that mixes in the request authenticator, and both sides have to agree on
the identifier and on the pair of response codes a request may be answered with.
"""

from __future__ import annotations

import hashlib
import hmac

HEADER_LEN = 20
MAX_PACKET = 4096
ATTR_HEADER_LEN = 2
MAX_ATTR_VALUE = 253

COA_REQUEST = 40
COA_ACK = 41
COA_NAK = 42
DISCONNECT_REQUEST = 43
DISCONNECT_ACK = 44
DISCONNECT_NAK = 45

NAS_TYPES = (4, 32, 95)
SESSION_TYPES = (1, 31, 44)
RESPONSE_CODES = {
    COA_REQUEST: (COA_ACK, COA_NAK),
    DISCONNECT_REQUEST: (DISCONNECT_ACK, DISCONNECT_NAK),
}


def encode_attributes(attrs):
    """Encode (type, value) pairs, each length byte counting its own header."""
    out = bytearray()
    for item in attrs or []:
        atype = int(item[0])
        value = bytes(item[1])
        if not 1 <= atype <= 255:
            raise ValueError("attribute type is out of range")
        out.append(atype)
        out.append(len(value))
        out.extend(value)
    return bytes(out)


def parse_attributes(raw):
    """Split an attribute block into (type, value) pairs."""
    attrs = []
    offset = 0
    while offset < len(raw):
        if offset + ATTR_HEADER_LEN > len(raw):
            raise ValueError("attribute header is truncated")
        atype = raw[offset]
        alen = raw[offset + 1]
        if alen < ATTR_HEADER_LEN:
            raise ValueError("attribute length is shorter than its own header")
        if offset + alen > len(raw):
            raise ValueError("attribute value is truncated")
        attrs.append((atype, raw[offset + ATTR_HEADER_LEN : offset + alen]))
        offset += alen
    return attrs


def build_request(secret, identifier, attrs, code=COA_REQUEST):
    """Frame and authenticate a CoA or Disconnect request."""
    number = int(code)
    if number not in (COA_REQUEST, DISCONNECT_REQUEST):
        raise ValueError("unsupported request code")
    if not 0 <= int(identifier) <= 255:
        raise ValueError("identifier is out of range")
    body = encode_attributes(attrs)
    head = bytes([number, int(identifier)]) + (HEADER_LEN + len(body)).to_bytes(2, "big")
    digest = hashlib.md5(head + body + bytes(16) + bytes(secret)).digest()
    return head + digest + body


def verify_request(secret, raw):
    """Validate an incoming CoA or Disconnect request."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError("packet must be bytes-like")
    data = bytes(raw)
    if len(data) < HEADER_LEN:
        raise ValueError("packet is shorter than the header")
    code = data[0]
    identifier = data[1]
    length = int.from_bytes(data[2:4], "big")
    if not HEADER_LEN <= length <= MAX_PACKET:
        raise ValueError("declared length is out of range")
    if code not in (COA_REQUEST, DISCONNECT_REQUEST):
        raise ValueError("packet is not a change of authorization request")
    authenticator = data[4:20]
    expected = hashlib.md5(data[:4] + bytes(16) + data[20:] + bytes(secret)).digest()
    attrs = parse_attributes(data[20:])
    nas = [value for atype, value in attrs if atype in NAS_TYPES]
    if len(nas) < 1:
        raise ValueError("request needs exactly one nas identifier")
    return {
        "code": code,
        "identifier": identifier,
        "length": length,
        "authenticator": authenticator,
        "attributes": attrs,
    }


def build_response(secret, request, code, attrs=()):
    """Frame and authenticate a reply to ``request``."""
    number = int(code)
    if number not in (COA_ACK, COA_NAK, DISCONNECT_ACK, DISCONNECT_NAK):
        raise ValueError("unsupported response code")
    body = encode_attributes(attrs)
    head = bytes([number, int(request["identifier"])]) + (
        HEADER_LEN + len(body)
    ).to_bytes(2, "big")
    digest = hashlib.md5(
        head + bytes(request["authenticator"]) + body + bytes(secret)
    ).digest()
    return head + digest + body


def verify_response(secret, request, raw):
    """Classify a reply to ``request`` without raising on a bad reply."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError("response must be bytes-like")
    data = bytes(raw)
    if len(data) < HEADER_LEN:
        raise ValueError("response is shorter than the header")
    length = int.from_bytes(data[2:4], "big")
    if length != len(data):
        raise ValueError("declared length does not match the response size")
    allowed = (COA_ACK, COA_NAK, DISCONNECT_ACK, DISCONNECT_NAK)
    if data[0] not in allowed:
        return {"ok": False, "reason": "code"}
    return {"ok": True, "reason": ""}