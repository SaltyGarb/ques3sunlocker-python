import struct
import sys
import km_uc
import lief
from km_uc import KmUC, BASE, HEAP_BASE, HEAP_SIZE, STACK_BASE, STACK_TOP, STACK_SIZE, CMD_GUARD, RSP_GUARD, REDZONE_MAGIC, align_up
from unicorn import *
from unicorn.arm64_const import *

km_uc.FREE_POISON = 0xEE


def cbor_uint(v):
    v &= 0xffffffffffffffff
    if v < 24: return bytes([v])
    if v < 0x100: return bytes([0x18, v])
    if v < 0x10000: return b'\x19' + struct.pack('>H', v)
    if v < 0x100000000: return b'\x1a' + struct.pack('>I', v)
    return b'\x1b' + struct.pack('>Q', v)


def cbor_uint32(v):
    return cbor_uint(v & 0xffffffff)


def cbor_bstr(b):
    n = len(b)
    if n < 24: return bytes([0x40 + n]) + b
    if n < 0x100: return bytes([0x58, n]) + b
    if n < 0x10000: return b'\x59' + struct.pack('>H', n) + b
    return b'\x5a' + struct.pack('>I', n) + b


def cbor_arr(items):
    n = len(items)
    hdr = bytes([0x80 + n]) if n < 24 else (b'\x98' + bytes([n]) if n < 256 else b'\x99' + struct.pack('>H', n))
    return hdr + b''.join(items)


def cbor_map(pairs):
    n = len(pairs)
    hdr = bytes([0xa0 + n]) if n < 24 else (b'\xb8' + bytes([n]) if n < 256 else b'\xb9' + struct.pack('>H', n))
    return hdr + b''.join(k + v for k, v in pairs)


def make_int_arr_cbor(vals):
    return cbor_arr([cbor_uint32(x) for x in vals])


def make_chars(tee_pairs=None, sw_pairs=None):
    tee = cbor_map(tee_pairs or [])
    sw = cbor_map(sw_pairs or [])
    return cbor_map([(cbor_uint(1), tee), (cbor_uint(0), sw)])


def make_kb(chars, alg_item1=1, item2=0, magic=0x4b4d4b44):
    return cbor_arr([cbor_uint(magic), cbor_uint(alg_item1), cbor_uint(item2), cbor_bstr(chars)])


class ExpUC(KmUC):
    def __init__(self, **kw):
        super().__init__(**kw)
        # Replace allocator with compact bump allocator with 16B header + redzone, adjacent chunks
        self.dirty_pages = set()
        self._data_lo = 0x52000
        self._data_snap = bytes(self.uc.mem_read(BASE + self._data_lo, 0x5000))
        self._z1m = b'\x00' * 0x100000

    def _track_dirty(self, uc, access, address, size, value, user_data):
        pass

    def alloc(self, size):
        if size is None or size > 0x2000000:
            return 0
        if size == 0:
            size = 1
        p_sz = align_up(size, 16)
        addr = align_up(self.heap_ptr, 16)
        payload = addr + 16
        span = 16 + p_sz + 32
        if addr + span >= HEAP_BASE + HEAP_SIZE - 0x10000:
            return 0
        self.heap_ptr = addr + span
        self.uc.mem_write(addr, struct.pack('<QQ', size, 0xC0FFEE))
        self.uc.mem_write(payload, b'\x00' * (p_sz + 32))
        self.uc.mem_write(payload + p_sz, REDZONE_MAGIC)
        self.allocs[payload] = (size, p_sz, payload + p_sz)
        return payload

    def full_reset(self, preserve_rpmb=True):
        self.uc.mem_write(BASE + self._data_lo, self._data_snap)
        self.uc.mem_write(STACK_TOP - 0x100000, self._z1m)
        self.dirty_pages.clear()
        # clear freed/allocs metadata
        self.allocs.clear()
        self.freed.clear()
        self.heap_ptr = HEAP_BASE
        self.double_free = None
        self.bad_free = None
        self.heap_overwrite = None
        self.fault_info = None
        self.trace_verify_ok = 0
        self.trace_verify_fail = 0
        self.import_calls = 0
        self.logs = []
        # restore pre-set globals (in case clobbered)
        self._set_u8(0x54524, 1)
        self._set_u8(0x55070, 1)
        self._w(0x55050, b'B'*32)
        self._set_u8(0x5452c, 1)
        self._set_u8(0x54530, 1)
        self._set_u8(0x54bc8, 1)
        self._set_u64(0x54bd0, 1)
        self._set_u64(0x54bd8, 1)

    def _orig_data(self, va, n):
        out = bytearray(n)
        for seg in self.elf.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD:
                v, o, sz = seg.virtual_address, seg.file_offset, seg.physical_size
                lo = max(va, v)
                hi = min(va + n, v + sz)
                if lo < hi:
                    out[lo - va: hi - va] = self.b[o + (lo - v): o + (hi - v)]
        return bytes(out)


def run_cmd(km, cmd_id, body, rsp_size=0x8000):
    full = struct.pack('<I', cmd_id) + body
    cmd_ptr = CMD_GUARD - len(full)
    pg_start = cmd_ptr & ~0xfff
    km.uc.mem_write(pg_start, b'\x00' * (cmd_ptr - pg_start))
    km.uc.mem_write(cmd_ptr, full)
    rsp_ptr = RSP_GUARD - rsp_size
    km.uc.mem_write(rsp_ptr & ~0xfff, b'\x00' * (rsp_ptr - (rsp_ptr & ~0xfff)))
    km.uc.mem_write(rsp_ptr, b'\x55' * rsp_size)
    rsp_desc = 0x31001000
    km.uc.mem_write(rsp_desc, struct.pack('<QQ', rsp_ptr, rsp_size))
    ret, rz_ok = km.call(0xa464, [cmd_ptr, len(full), rsp_desc])
    rraw = bytes(km.uc.mem_read(rsp_ptr, min(rsp_size, 0x1000)))
    if cmd_id >= 0x2000:
        status = struct.unpack('<I', rraw[:4])[0]
        blen = struct.unpack('<I', rraw[4:8])[0]
        rbody = rraw[8:8+min(blen, 0xff8)]
    else:
        status = struct.unpack('<I', rraw[:4])[0]
        blen = min(rsp_size, 0x1000)
        rbody = rraw[8:]
    return {
        'ret': ret & 0xffffffffffffffff, 'status': status, 'blen': blen,
        'rsp_ptr': rsp_ptr, 'rsp_desc': rsp_desc, 'cmd_ptr': cmd_ptr,
        'rsp_bytes': bytes(km.uc.mem_read(rsp_ptr, rsp_size)),
        'rbody': rbody, 'fault': km.fault_info, 'rz_ok': rz_ok,
        'bad_free': km.bad_free, 'double_free': km.double_free,
        'heap_overwrite': km.heap_overwrite,
    }
