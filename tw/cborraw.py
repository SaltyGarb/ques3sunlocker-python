import struct

# Minimal raw-CBOR helpers extracted from the original testing scripts so the
# unlocker does not need to bundle the Unicorn test harness modules.


def cbor_next(b, off):
    ib = b[off]; mt, ai = ib >> 5, ib & 31; p = off + 1
    if ai < 24: n = ai
    elif ai == 24: n = b[p]; p += 1
    elif ai == 25: n = struct.unpack_from('>H', b, p)[0]; p += 2
    elif ai == 26: n = struct.unpack_from('>I', b, p)[0]; p += 4
    elif ai == 27: n = struct.unpack_from('>Q', b, p)[0]; p += 8
    else: raise ValueError('ai')
    if mt in (0, 1, 7): return p
    if mt in (2, 3): return p + n
    if mt in (4, 5):
        for _ in range(n if mt == 4 else 2 * n): p = cbor_next(b, p)
        return p
    raise ValueError('mt')


def parse_uint_at(b, off):
    ai = b[off] & 31; p = off + 1
    if ai < 24: n = ai
    elif ai == 24: n = b[p]; p += 1
    elif ai == 25: n = struct.unpack_from('>H', b, p)[0]; p += 2
    elif ai == 26: n = struct.unpack_from('>I', b, p)[0]; p += 4
    elif ai == 27: n = struct.unpack_from('>Q', b, p)[0]; p += 8
    return n, p


def map_pairs_raw(b):
    p = 1; cnt = b[0] & 31
    if b[0] & 31 == 24: cnt = b[p]; p += 1
    pairs = []
    for _ in range(cnt):
        ks = p; p = cbor_next(b, p); ke = p
        vs = p; p = cbor_next(b, p); ve = p
        kv = parse_uint_at(b, ks)[0] if (b[ks] >> 5) == 0 else b[ks:ke]
        pairs.append((kv, b[ks:ke], b[vs:ve]))
    return pairs


def arr_items_raw(b):
    p = 1; cnt = b[0] & 31
    if b[0] & 31 == 24: cnt = b[p]; p += 1
    items = []
    for _ in range(cnt):
        s0 = p; p = cbor_next(b, p)
        items.append(b[s0:p])
    return items


def bstr_payload(raw):
    p = 1; n = raw[0] & 31
    if n == 24: n = raw[p]; p += 1
    elif n == 25: n = struct.unpack_from('>H', raw, p)[0]; p += 2
    elif n == 26: n = struct.unpack_from('>I', raw, p)[0]; p += 4
    return raw[p:p+n]


def cbor_arr_raw(items):
    n = len(items)
    hdr = bytes([0x80 + n]) if n < 24 else (b'\x98' + bytes([n]) if n < 256 else b'\x99' + struct.pack('>H', n))
    return hdr + b''.join(items)


def cbor_map_raw(pairs):
    n = len(pairs)
    hdr = bytes([0xa0 + n]) if n < 24 else (b'\xb8' + bytes([n]) if n < 256 else b'\xb9' + struct.pack('>H', n))
    return hdr + b''.join(k + v for k, v in pairs)
