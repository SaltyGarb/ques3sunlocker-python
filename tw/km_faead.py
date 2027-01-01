import hashlib
import struct
from km_exp import ExpUC, cbor_uint, cbor_bstr, cbor_arr, cbor_map, make_chars, make_int_arr_cbor, run_cmd, BASE, HEAP_BASE
from unicorn import *
from unicorn.arm64_const import *

BRK7964 = 0x7964
BRK7964_INSN = 0xD4200000 | (BRK7964 << 5)


def cbor_uint64(v):
    v &= 0xffffffffffffffff
    if v < 24: return bytes([v])
    if v < 0x100: return bytes([0x18, v])
    if v < 0x10000: return b'\x19' + struct.pack('>H', v)
    if v < 0x100000000: return b'\x1a' + struct.pack('>I', v)
    return b'\x1b' + struct.pack('>Q', v)


def keystream(nonce_bytes, n):
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out.extend(hashlib.sha256(b'ks' + nonce_bytes + struct.pack('<I', ctr)).digest())
        ctr += 1
    return bytes(out[:n])


class FakeAEADUC(ExpUC):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.uc.mem_write(BASE + 0x7964, struct.pack('<I', BRK7964_INSN))
        self.faead_enc = 0
        self.faead_dec = 0
        self.faead_dec_ok = 0
        self.faead_dec_fail = 0

    def _intr_hook(self, uc, intno, user_data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        ins = struct.unpack('<I', uc.mem_read(pc, 4))[0]
        imm = (ins >> 5) & 0xffff
        if imm == BRK7964 and pc == BASE + 0x7964:
            x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                          UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7)]
            sp = uc.reg_read(UC_ARM64_REG_SP)
            chars_len = struct.unpack('<Q', bytes(uc.mem_read(sp, 8)))[0]
            l2 = struct.unpack('<Q', bytes(uc.mem_read(sp + 8, 8)))[0]
            mode = x[0] & 1
            buf_ptr, data_len = x[1], x[2]
            nonce_ptr, nonce_len = x[3], x[4]
            tag_ptr, tag_len = x[5], x[6]
            chars_ptr = x[7]

            l2_0, l2_1, l2_2 = struct.unpack('<QQQ', bytes(uc.mem_read(l2, 24)))
            chars_bytes = bytes(uc.mem_read(chars_ptr, chars_len)) if chars_ptr and chars_len < 0x100000 else b''
            nonce = bytes(uc.mem_read(nonce_ptr, nonce_len))
            aad_logical = cbor_uint64(l2_0) + b'|' + cbor_uint64(l2_1) + b'|' + cbor_uint64(l2_2) + b'|' + cbor_bstr(chars_bytes)

            if mode == 0:
                self.faead_enc += 1
                pt = bytes(uc.mem_read(buf_ptr, data_len))
                ct = bytes(a ^ b for a, b in zip(pt, keystream(nonce, len(pt))))
                tag = hashlib.sha256(b'tag' + nonce + aad_logical + pt).digest()[:16]
                # write ciphertext into buf_ptr (in place) and tag into tag_ptr
                uc.mem_write(buf_ptr, ct)
                uc.mem_write(tag_ptr, tag)
                # ensure l2+0x228/+0x230 point to ct buffer of data_len
                uc.mem_write(l2 + 0x228, struct.pack('<Q', buf_ptr))
                uc.mem_write(l2 + 0x230, struct.pack('<Q', data_len))
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                self.faead_dec += 1
                ct = bytes(uc.mem_read(buf_ptr, data_len))
                tag = bytes(uc.mem_read(tag_ptr, min(tag_len, 64)))
                pt = bytes(a ^ b for a, b in zip(ct, keystream(nonce, len(ct))))
                want_tag = hashlib.sha256(b'tag' + nonce + aad_logical + pt).digest()[:16]
                if tag[:16] == want_tag:
                    self.faead_dec_ok += 1
                    uc.mem_write(buf_ptr, pt)
                    # write plaintext length to caller [x29-0x10] = sp + 0x60
                    uc.mem_write(sp + 0x60, struct.pack('<Q', data_len))
                    uc.reg_write(UC_ARM64_REG_X0, 0)
                else:
                    self.faead_dec_fail += 1
                    uc.reg_write(UC_ARM64_REG_X0, -0x21)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return
        super()._intr_hook(uc, intno, user_data)
