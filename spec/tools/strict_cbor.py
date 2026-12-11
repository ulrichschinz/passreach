"""Strict decoder for the PassReach deterministic CBOR profile (spec/protocol.md section 2).

This module is deliberately independent of the encoder used by gen_vectors.py,
so that a bug in one is not mirrored in the other.

Profile (RFC 8949 section 4.2.1 plus PassReach restrictions):
  * definite lengths only
  * shortest-form heads for integers, lengths and tags
  * no floating point, no simple values other than false / true / null
  * no tags other than 24, whose content must be a byte string that itself
    holds exactly one item of this profile
  * map keys are either all unsigned integers or all 16-byte byte strings;
    they are sorted bytewise by their encoding and unique
  * text strings are valid UTF-8
  * exactly one top-level item, no trailing bytes
  * nesting depth at most MAX_DEPTH (spec/protocol.md 2.1 rule 8): the top-level
    item has depth 1; every element of an array and every key and value of a map
    has the depth of its container + 1; tag 24 and the byte string it encloses
    have the depth of the tag, and the item embedded in that byte string has
    depth + 1 (tag 24 counts as exactly one level). An item at depth 33 is rejected.

Standard library only.
"""

MAX_DEPTH = 32


class EncodingError(Exception):
    """The input violates the deterministic CBOR profile."""


class Tag24:
    """Decoded tag 24: `raw` is the embedded byte string, `value` its decoded item."""

    __slots__ = ("raw", "value")

    def __init__(self, raw, value):
        self.raw = raw
        self.value = value

    def __eq__(self, other):
        return isinstance(other, Tag24) and other.raw == self.raw

    def __repr__(self):
        return "Tag24(%r)" % (self.value,)


def decode(data):
    """Decode exactly one item; raise EncodingError on any profile violation."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("bytes expected")
    value, pos = _item(bytes(data), 0, 1)
    if pos != len(data):
        raise EncodingError("trailing bytes after the top-level item (%d extra)" % (len(data) - pos))
    return value


def _head(data, pos):
    if pos >= len(data):
        raise EncodingError("truncated input: item head expected at offset %d" % pos)
    initial = data[pos]
    major, info = initial >> 5, initial & 0x1F
    pos += 1
    if info < 24:
        return major, info, info, pos
    if info in (24, 25, 26, 27):
        width = 1 << (info - 24)
        if pos + width > len(data):
            raise EncodingError("truncated input inside an item head at offset %d" % pos)
        arg = int.from_bytes(data[pos:pos + width], "big")
        return major, info, arg, pos + width
    if info == 31:
        raise EncodingError("indefinite length (or break code) at offset %d" % (pos - 1))
    raise EncodingError("reserved additional information %d at offset %d" % (info, pos - 1))


def _check_shortest(info, arg, where):
    if info < 24:
        return
    minimum = {24: 24, 25: 1 << 8, 26: 1 << 16, 27: 1 << 32}[info]
    if arg < minimum:
        raise EncodingError("argument %d is not in shortest form at offset %d" % (arg, where))


def _item(data, pos, depth):
    if depth > MAX_DEPTH:
        raise EncodingError("nesting deeper than %d" % MAX_DEPTH)
    start = pos
    major, info, arg, pos = _head(data, pos)

    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        if info in (25, 26, 27):
            raise EncodingError("floating point value at offset %d" % start)
        raise EncodingError("simple value %d not allowed at offset %d" % (arg, start))

    _check_shortest(info, arg, start)

    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        end = pos + arg
        if end > len(data):
            raise EncodingError("truncated string at offset %d" % start)
        chunk = data[pos:end]
        if major == 2:
            return chunk, end
        try:
            return chunk.decode("utf-8", errors="strict"), end
        except UnicodeDecodeError:
            raise EncodingError("text string is not valid UTF-8 at offset %d" % start)
    if major == 4:
        if arg > len(data) - pos:
            raise EncodingError("array length %d exceeds the input at offset %d" % (arg, start))
        out = []
        for _ in range(arg):
            value, pos = _item(data, pos, depth + 1)
            out.append(value)
        return out, pos
    if major == 5:
        if arg > (len(data) - pos) // 2:
            raise EncodingError("map length %d exceeds the input at offset %d" % (arg, start))
        out = {}
        previous_key_bytes = None
        key_kind = None
        for _ in range(arg):
            key_start = pos
            key, pos = _item(data, pos, depth + 1)
            key_bytes = data[key_start:pos]
            if isinstance(key, bool) or not isinstance(key, (int, bytes)):
                raise EncodingError("map key at offset %d is neither an unsigned integer nor a 16-byte id" % key_start)
            if isinstance(key, int):
                if key < 0:
                    raise EncodingError("negative map key at offset %d" % key_start)
                kind = "uint"
            else:
                if len(key) != 16:
                    raise EncodingError("byte-string map key at offset %d is not 16 bytes long" % key_start)
                kind = "id"
            if key_kind is not None and kind != key_kind:
                raise EncodingError("map mixes integer keys and id keys at offset %d" % key_start)
            key_kind = kind
            if previous_key_bytes is not None:
                if key_bytes == previous_key_bytes:
                    raise EncodingError("duplicate map key at offset %d" % key_start)
                if key_bytes < previous_key_bytes:
                    raise EncodingError("map keys are not in ascending bytewise order at offset %d" % key_start)
            previous_key_bytes = key_bytes
            value, pos = _item(data, pos, depth + 1)
            out[key] = value
        return out, pos
    # major == 6
    if arg != 24:
        raise EncodingError("tag %d not allowed (only tag 24) at offset %d" % (arg, start))
    if pos >= len(data) or data[pos] >> 5 != 2:
        raise EncodingError("tag 24 must enclose a byte string at offset %d" % start)
    raw, pos = _item(data, pos, depth)
    try:
        inner, inner_end = _item(raw, 0, depth + 1)
    except EncodingError as exc:
        raise EncodingError("embedded CBOR (tag 24 at offset %d): %s" % (start, exc))
    if inner_end != len(raw):
        raise EncodingError("embedded CBOR (tag 24 at offset %d) has trailing bytes" % start)
    return Tag24(raw, inner), pos


def encode(value):
    """Deterministic encoding of a decoded value (inverse of decode)."""
    if isinstance(value, Tag24):
        return b"\xd8\x18" + _enc_head(2, len(value.raw)) + value.raw
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return _enc_head(0, value) if value >= 0 else _enc_head(1, -1 - value)
    if isinstance(value, bytes):
        return _enc_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _enc_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _enc_head(4, len(value)) + b"".join(encode(x) for x in value)
    if isinstance(value, dict):
        pairs = sorted((encode(k), encode(v)) for k, v in value.items())
        return _enc_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise TypeError(type(value))


def _enc_head(major, arg):
    if arg < 24:
        return bytes([major << 5 | arg])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * width):
            return bytes([major << 5 | info]) + arg.to_bytes(width, "big")
    raise ValueError("integer out of range")
