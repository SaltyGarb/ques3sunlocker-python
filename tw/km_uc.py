import os
import struct
import hashlib
import lief
from unicorn import *
from unicorn.arm64_const import *
from _q3paths import TW

ELF_PATH = os.path.join(TW, 'bootchain_5314', 'keymaster_b.img')
BASE = 0x100000000
IMG_SPAN = 0x800000
STACK_BASE = 0x58000000
STACK_SIZE = 0x2000000          # 32MB stack window
STACK_TOP = STACK_BASE + STACK_SIZE - 0x10000
HEAP_BASE = 0x40000000
HEAP_SIZE = 0x18000000          # 384MB arena
EXT_TRAP_BASE = 0x62000000      # BRK trampolines for imports
EXT_SYM_BASE = 0x62010000       # external data symbols
STOP_ADDR = 0x62008000          # BRK #0x7FFF return sentinel
CMD_WIN = 0x30000000            # command buffer window (guard page at end)
CMD_WIN_SIZE = 0x200000
CMD_GUARD = CMD_WIN + CMD_WIN_SIZE - 0x1000   # mapped up to CMD_GUARD, guard page after
RSP_WIN = 0x31000000
RSP_WIN_SIZE = 0x200000
RSP_GUARD = RSP_WIN + RSP_WIN_SIZE - 0x1000

REDZONE_MAGIC = b'\xA5' * 32
FREE_POISON = 0x41


def align_up(v, a=16):
    return (v + a - 1) & ~(a - 1)


def align_down(v, a=16):
    return v & ~(a - 1)


class KmUC:
    def __init__(self, strict_verify=True, fuse_blown=False, verbose=False):
        self.verbose = verbose
        self.strict_verify = strict_verify
        self.fuse_blown = fuse_blown
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        b = open(ELF_PATH, 'rb').read()
        self.b = b
        elf = lief.parse(ELF_PATH)
        self.elf = elf

        # Map image
        self.uc.mem_map(BASE, IMG_SPAN, UC_PROT_ALL)
        for seg in elf.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD:
                vaddr = seg.virtual_address
                off = seg.file_offset
                fsz = seg.physical_size
                raw = b[off:off+fsz]
                if raw:
                    self.uc.mem_write(BASE + vaddr, raw)

        # External data symbol cells
        self.uc.mem_map(EXT_SYM_BASE, 0x10000, UC_PROT_ALL)
        self.ext_cells = {}
        ext_off = 0
        for rel in elf.relocations:
            rt = str(rel.type)
            gaddr = BASE + rel.address
            if rt.endswith('RELATIVE'):
                self.uc.mem_write(gaddr, struct.pack('<Q', BASE + rel.addend))
            elif 'JUMP_SLOT' in rt:
                pass  # below
            elif 'GLOB_DAT' in rt or 'ABS64' in rt:
                name = rel.symbol.name if rel.has_symbol else f'sym_{rel.address:x}'
                if name not in self.ext_cells:
                    cell = EXT_SYM_BASE + ext_off
                    ext_off += 16
                    self.ext_cells[name] = cell
                    self.uc.mem_write(cell, struct.pack('<Q', 0))
                self.uc.mem_write(gaddr, struct.pack('<Q', self.ext_cells[name]))

        # External symbols values
        self.uc.mem_write(self.ext_cells.get('__stack_chk_guard', EXT_SYM_BASE), struct.pack('<Q', 0xDEADBEEFCAFEF00D))

        # Map external data symbol memory cell targets for heap bounds
        # app_heap_base symbol is a variable whose value is heap base
        for nm, val in [
            ('app_heap_base', HEAP_BASE),
            ('app_heap_limit', HEAP_BASE + HEAP_SIZE),
            ('app_stack_base', STACK_BASE),
            ('app_stack_limit', STACK_TOP),
        ]:
            if nm in self.ext_cells:
                self.uc.mem_write(self.ext_cells[nm], struct.pack('<Q', val))

        # Map import trampolines: write BRK #(i+1) and point GOT JUMP_SLOT entries there
        self.uc.mem_map(EXT_TRAP_BASE, 0x10000, UC_PROT_ALL)
        self.import_by_imm = {}
        idx = 1
        for rel in elf.relocations:
            if 'JUMP_SLOT' in str(rel.type):
                name = rel.symbol.name
                imm = idx
                idx += 1
                insn = 0xD4200000 | (imm << 5)
                self.uc.mem_write(EXT_TRAP_BASE + (imm - 1)*4, struct.pack('<I', insn))
                self.import_by_imm[imm] = name
                self.uc.mem_write(BASE + rel.address, struct.pack('<Q', EXT_TRAP_BASE + (imm - 1)*4))

        # STOP sentinel
        self.uc.mem_write(STOP_ADDR, struct.pack('<I', 0xD4200000 | (0x7FFF << 5)))

        # Map stack & heap arenas (fill lazily once; track dirty pages for reset)
        for moff in range(0, STACK_SIZE, 0x1000000):
            self.uc.mem_map(STACK_BASE + moff, 0x1000000, UC_PROT_ALL)
        for moff in range(0, HEAP_SIZE, 0x1000000):
            self.uc.mem_map(HEAP_BASE + moff, 0x1000000, UC_PROT_ALL)
        self.uc.mem_map(CMD_WIN, CMD_WIN_SIZE, UC_PROT_ALL)
        self.uc.mem_map(RSP_WIN, RSP_WIN_SIZE, UC_PROT_ALL)
        # Protect guard pages as NONE so OOB access raises UC_ERR
        self.uc.mem_protect(CMD_GUARD, 0x1000, UC_PROT_NONE)
        self.uc.mem_protect(RSP_GUARD, 0x1000, UC_PROT_NONE)

        # Map fake RPMB backing (python bytearray)
        self.fake_rpmb = bytearray(0x200000)
        self.sfs_files = {}
        self.sfs_handles = {}
        self.heap_ptr = HEAP_BASE
        self.allocs = {}       # ptr -> (size, redz_addr)
        self.freed = set()
        self.double_free = None
        self.bad_free = None
        self.heap_overwrite = None
        self.fault_info = None
        self.trace_verify_ok = 0
        self.trace_verify_fail = 0
        self.import_calls = 0
        self.logs = []

        # Hook interrupts (BRK)
        self.uc.hook_add(UC_HOOK_INTR, self._intr_hook)
        # Hook invalid memory to capture PC/context cleanly then stop
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_READ_PROT | UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT, self._mem_hook)

        # Pre-set TA globals (init done, configured, storage handles non-null)
        self._set_u8(0x54524, 1)  # ROT_SET (set by ABL SET_ROT at boot)
        self._set_u8(0x55070, 1)  # boot_state set
        self._w(0x55050, b'B'*32)
        self._set_u8(0x5452c, 1)
        self._set_u8(0x54530, 1)
        self._set_u8(0x54bc8, 1)
        self._set_u64(0x54bd0, 1)
        self._set_u64(0x54bd8, 1)
        # Populate fake RPMB with plausible OVR0-like block for 0x202 read tests
        self.fake_rpmb[0:4] = b'OVR0'
        self.fake_rpmb[4:8] = struct.pack('<I', 0xa28)
        self.fake_rpmb[8:12] = struct.pack('<I', 0x10c)
        self._set_u32(0xd038 if False else 0, 0) if False else None

    # memory helpers with TA VA
    def _w(self, va, data): self.uc.mem_write(BASE + va, data)
    def _r(self, va, n): return bytes(self.uc.mem_read(BASE + va, n))
    def _set_u8(self, va, v): self._w(va, struct.pack('<B', v))
    def _set_u32(self, va, v): self._w(va, struct.pack('<I', v))
    def _set_u64(self, va, v): self._w(va, struct.pack('<Q', v))

    def alloc(self, size):
        if size is None or size > 0x2000000:
            return 0
        if size == 0:
            size = 1
        p_sz = align_up(size, 16)
        span = 16 + p_sz + 32
        addr = align_up(self.heap_ptr, 16)
        if addr + span >= HEAP_BASE + HEAP_SIZE - 0x10000:
            return 0
        self.heap_ptr = addr + span + 0x1000
        hdr = addr
        payload = addr + 16
        rz = payload + p_sz
        # header stores size
        self.uc.mem_write(hdr, struct.pack('<QQ', size, 0xC0FFEE))
        self.uc.mem_write(payload, b'\x00' * (p_sz + 32))
        self.uc.mem_write(rz, REDZONE_MAGIC)
        self.allocs[payload] = (size, p_sz, rz)
        return payload

    def check_redzones(self):
        for ptr, (size, p_sz, rz) in self.allocs.items():
            cur = bytes(self.uc.mem_read(rz, 32))
            exp = b'\xDE' * 32 if ptr in self.freed else REDZONE_MAGIC
            if cur != exp:
                # find first mismatch offset relative to end of user size
                first_bad = next(i for i in range(32) if cur[i] != exp[i])
                self.heap_overwrite = {
                    'alloc_ptr': ptr, 'alloc_size': size, 'aligned_size': p_sz,
                    'rz_addr': rz, 'bad_offset_in_redzone': first_bad,
                    'write_offset_from_payload': p_sz + first_bad - (p_sz - size) if False else (rz - ptr + first_bad) - size,
                    'bytes_beyond_user_size': (rz - ptr + first_bad) - size,
                    'redzone_data': cur.hex()
                }
                return False
        return True

    def _mem_hook(self, uc, access, address, size, value, user_data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        kind = {
            UC_MEM_READ_UNMAPPED: 'READ_UNMAPPED', UC_MEM_WRITE_UNMAPPED: 'WRITE_UNMAPPED',
            UC_MEM_FETCH_UNMAPPED: 'FETCH_UNMAPPED', UC_MEM_READ_PROT: 'READ_PROT',
            UC_MEM_WRITE_PROT: 'WRITE_PROT', UC_MEM_FETCH_PROT: 'FETCH_PROT'
        }.get(access, f'MEM_{access}')
        # Guard page overflow gets special tag
        tag = kind
        if CMD_GUARD <= address < CMD_GUARD + 0x1000 and 'READ' in kind:
            tag = 'CMD_OOB_READ_PAST_LEN'
        elif RSP_GUARD <= address < RSP_GUARD + 0x1000 and 'WRITE' in kind:
            tag = 'RSP_OOB_WRITE_PAST_LEN'
        elif HEAP_BASE <= address < HEAP_BASE + HEAP_SIZE:
            tag = kind + '_IN_HEAP'
        self.fault_info = {
            'type': tag, 'access': kind, 'addr': address, 'size': size, 'value': value,
            'pc': pc, 'pc_off': pc - BASE if BASE <= pc < BASE + IMG_SPAN else None,
            'lr': uc.reg_read(UC_ARM64_REG_LR)
        }
        uc.emu_stop()
        return False

    def _intr_hook(self, uc, intno, user_data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        # read instruction at PC (and PC-4 fallback)
        ins_pc = struct.unpack('<I', uc.mem_read(pc, 4))[0]
        imm = (ins_pc >> 5) & 0xffff
        if imm == 0x7FFF or (pc == STOP_ADDR):
            uc.emu_stop()
            return
        if not (EXT_TRAP_BASE <= pc < EXT_TRAP_BASE + 0x10000) and (imm == 0 or imm not in self.import_by_imm):
            # try pc-4 if Unicorn points to next instruction
            ins_prev = struct.unpack('<I', uc.mem_read(pc - 4, 4))[0]
            imm_prev = (ins_prev >> 5) & 0xffff
            if EXT_TRAP_BASE <= (pc - 4) < EXT_TRAP_BASE + 0x10000 and imm_prev in self.import_by_imm:
                imm = imm_prev
                uc.reg_write(UC_ARM64_REG_PC, pc - 4)
            else:
                self.fault_info = {'type': f'INT_UNEXPECTED_BRK imm={imm:#x}', 'pc': pc, 'pc_off': pc - BASE}
                uc.emu_stop()
                return
        if imm == 0x7FFF:
            uc.emu_stop()
            return
        name = self.import_by_imm.get(imm)
        if name is None:
            self.fault_info = {'type': f'INT_UNKNOWN_IMM_{imm:#x}', 'pc': pc}
            uc.emu_stop()
            return
        self.import_calls += 1
        self._handle_import(name)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def _handle_import(self, name):
        uc = self.uc
        x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                     UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7)]
        ret = 0

        def safe_write(addr, data):
            try:
                if addr: uc.mem_write(addr, data)
            except UcError:
                pass

        def cstr(ptr, maxn=512):
            try:
                b = bytes(uc.mem_read(ptr, maxn))
                return b.split(b'\0')[0].decode(errors='replace')
            except Exception:
                return ''

        if name == 'qsee_log':
            fmt = cstr(x[1]) if x[1] else ''
            args = x[2:6]
            msg = fmt
            if fmt == '%s:%u:%d' or '%s' in fmt:
                s0 = cstr(args[0]) if args[0] else ''
                try:
                    msg = fmt % tuple(list([s0]) + list(args[1:])) if '%u' in fmt or '%d' in fmt else fmt % s0
                except Exception:
                    msg = f"{fmt} | {s0} {args[1]} {args[2]}"
            else:
                msg = f"{fmt} (args: {[hex(a) for a in args[:3]]})"
            if len(self.logs) < 2000:
                self.logs.append(msg)
            ret = 0
        elif name == 'qsee_malloc':
            ret = self.alloc(x[0])
        elif name == 'qsee_realloc':
            oldp, nsz = x[0], x[1]
            np = self.alloc(nsz)
            if np and oldp:
                osz = self.allocs.get(oldp, (0,0,0))[0]
                ncopy = min(osz, nsz)
                try:
                    data = bytes(uc.mem_read(oldp, ncopy))
                    uc.mem_write(np, data)
                except UcError:
                    pass
            if oldp in self.allocs:
                self._do_free(oldp)
            ret = np
        elif name == 'qsee_free':
            if x[0]:
                self._do_free(x[0])
            ret = 0
        elif name == 'qsee_prng_getdata':
            if x[0] and x[1] < 0x100000:
                safe_write(x[0], bytes(((i * 37 + 11) & 0xff) for i in range(x[1])))
            ret = x[1]
        elif name == 'qsee_get_uptime':
            ret = 0x100000 + self.import_calls
        elif name == 'time_getutcsec':
            if x[0]:
                safe_write(x[0], struct.pack('<I', 1700000000))
            ret = 0
        elif name == 'qsee_get_secure_state':
            ret = 0
        elif name == 'qsee_is_sw_fuse_blown':
            safe_write(x[1], b'\x01' if self.fuse_blown else b'\x00')
            ret = 0
        elif name in ('qsee_register_shared_buffer', 'qsee_prepare_shared_buf_for_secure_read',
                      'qsee_prepare_shared_buf_for_nosecure_read', 'qsee_deregister_shared_buffer'):
            ret = 0
        elif name == 'qsee_query_rpmb_enablement':
            safe_write(x[0], b'\x01')
            ret = 0
        elif name in ('qsee_stor_device_init', 'qsee_stor_open_partition', 'qsee_stor_add_partition'):
            # write handle to out param (x0 or x1 depending on ABI) - store into x1 if x1 looks like pointer else x0
            for cand in (x[1], x[0]):
                if 0x100000000 <= cand < 0x200000000:
                    safe_write(cand, struct.pack('<Q', 0x12340000))
                    break
            ret = 0
        elif name == 'qsee_stor_read_sectors':
            # wrapper passes (handle_ptr=x0, lba_sectors=w1, count_sectors=x2, buf=x3)
            lba, count, buf = x[1] & 0xffffffff, x[2] & 0xffffffff, x[3]
            nbytes = min(count * 512, 0x100000)
            try:
                off = (lba * 512) % (len(self.fake_rpmb) - 0x10000)
                chunk = bytes(self.fake_rpmb[off:off+nbytes])
                if chunk and buf:
                    uc.mem_write(buf, chunk)
            except Exception:
                pass
            ret = 0
        elif name == 'qsee_stor_write_sectors':
            lba, count, buf = x[1] & 0xffffffff, x[2] & 0xffffffff, x[3]
            nbytes = min(count * 512, 0x100000)
            try:
                if buf:
                    data = bytes(uc.mem_read(buf, nbytes))
                    off = (lba * 512) % (len(self.fake_rpmb) - 0x10000)
                    self.fake_rpmb[off:off+len(data)] = data
            except UcError:
                pass
            ret = 0
        elif name == 'qsee_sfs_open':
            # qsee_sfs_open(name=x0, namelen=x1, flags=x2, mode=x3, handle_out=x4)
            key = cstr(x[0]) if x[1] == 0 else None
            if x[1] and x[1] < 256:
                try:
                    key = bytes(uc.mem_read(x[0], x[1])).decode(errors='replace')
                except Exception:
                    key = 'f'
            h = 0x100 + len(self.sfs_handles) + 1
            self.sfs_handles[h] = {'name': key or 'f', 'pos': 0}
            safe_write(x[4], struct.pack('<I', h) if x[4] and x[4] % 4 == 0 else struct.pack('<Q', h))
            # also try 32-bit handle write
            if x[4]:
                safe_write(x[4], struct.pack('<I', h))
            ret = 0
        elif name in ('qsee_sfs_read', 'qsee_sfs_write'):
            # (handle=x0, buf=x1, len=x2) commonly
            buf, ln = x[1], min(x[2], 0x100000)
            if name == 'qsee_sfs_read' and buf and ln:
                safe_write(buf, b'\x00' * ln)
            ret = 0
        elif name == 'qsee_sfs_getSize':
            # (handle=x0, size_out=x1)
            safe_write(x[1], struct.pack('<Q', 0x1000))
            safe_write(x[1], struct.pack('<I', 0x1000))
            ret = 0
        elif name == 'qsee_sfs_seek':
            ret = 0
        elif name == 'qsee_sfs_error':
            ret = 0
        elif name in ('qsee_sfs_close', 'qsee_sfs_rm'):
            ret = 0
        elif name.startswith('qsee_SW_Hash'):
            # QSEE SW hash: Init(ctx, algo) / Update(ctx, data, len) / Final(ctx, digest, size) - don't write caller buffers beyond safe
            ret = 0
        elif name.startswith('qsee_SW_Hmac'):
            # qsee_SW_Hmac(key, keylen, data, datalen, out, outlen)? For Hmac one-shot vs Init/Update/Final: Init(ctx,...)
            if name == 'qsee_SW_Hmac' and x[4] and x[5] < 64 and x[5] > 0:
                safe_write(x[4], b'\x00' * min(x[5], 32))
            ret = 0
        elif name in ('qsee_pkey_verify', 'qsee_rsa_verify_signature', 'qsee_SW_GENERIC_ECDSA_verify'):
            if self.strict_verify:
                self.trace_verify_fail += 1
                ret = -1  # reject forged signatures
            else:
                self.trace_verify_ok += 1
                ret = 0
        elif name in ('qsee_rsa_decrypt', 'qsee_rsa_sign_hash', 'qsee_SW_GENERIC_ECDSA_sign'):
            # sign/decrypt return status; in permissive mode return 0 without touching caller buffers
            ret = -1 if (self.strict_verify and name == 'qsee_rsa_decrypt') else 0
        elif name in ('qsee_SW_Cipher_Init', 'qsee_SW_Cipher_SetParam', 'qsee_SW_Cipher_Update' if False else 'qsee_SW_CipherData',
                      'qsee_SW_Cipher_DeInit', 'qsee_SW_AE_FinalData', 'qsee_SW_AE_UpdateAAD', 'qsee_SW_AE_UpdateData',
                      'qsee_SW_Cipher_GetParam', 'qsee_SW_Cipher_DES_Init', 'qsee_SW_Cipher_DES_SetParam',
                      'qsee_SW_CipherDESData', 'qsee_SW_Cipher_DES_DeInit'):
            # AE_FinalData / CipherData may write output buf: for CipherData (ctx, in, inlen, out, outlen?) avoid writing to prevent false OOB
            ret = 0 if self.strict_verify is False else (0 if 'Init' in name or 'Update' in name or 'AAD' in name or 'SetParam' in name else -1 if 'Final' in name else 0)
        elif name == 'qsee_kdf':
            ret = 0
        elif name == 'qsee_open' or name == 'qsee_open_singleton' or name == 'qsee_encapsulate_inter_app_message':
            ret = -1
        elif name == 'qsee_cfg_getpropval':
            ret = -1
        elif name == 'qsee_blow_sw_fuse':
            ret = 0
        elif name == 'qsee_err_fatal' or name == '__stack_chk_fail':
            self.fault_info = {'type': 'QSEE_ERR_FATAL' if name == 'qsee_err_fatal' else 'STACK_CHK_FAIL', 'pc': uc.reg_read(UC_ARM64_REG_PC), 'from_lr': uc.reg_read(UC_ARM64_REG_LR)}
            uc.emu_stop()
            return
        elif name.startswith('qsee_spcom') or name == 'qsee_spcom_client_send_message_sync':
            ret = -1
        else:
            # Other qsee functions: default 0 (safe non-writing default)
            ret = 0

        uc.reg_write(UC_ARM64_REG_X0, ret & 0xffffffffffffffff)

    def _do_free(self, ptr):
        if ptr in self.freed:
            self.double_free = ptr
            return
        if ptr not in self.allocs:
            self.bad_free = ptr
            return
        size, p_sz, rz = self.allocs[ptr]
        try:
            self.uc.mem_write(ptr, bytes([FREE_POISON]) * p_sz)
            self.uc.mem_write(rz, b'\xDE' * 32)
        except UcError:
            pass
        self.freed.add(ptr)

    def reset_state(self, preserve_fake_rpmb=False):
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

    def call(self, func_va, args=(), timeout_us=2_000_000, count=2_000_000):
        # reset regs & stack
        uc = self.uc
        for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                  UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
                  UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X19,
                  UC_ARM64_REG_X20, UC_ARM64_REG_X29):
            uc.reg_write(r, 0)
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP)
        uc.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        for i, a in enumerate(args[:8]):
            uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xffffffffffffffff)

        self.fault_info = None
        try:
            uc.emu_start(BASE + func_va, STOP_ADDR, timeout=timeout_us, count=count)
        except UcError as e:
            if self.fault_info is None:
                self.fault_info = {'type': f'UC_ERR_{e.errno if hasattr(e, "errno") else str(e)}', 'err': str(e), 'pc': uc.reg_read(UC_ARM64_REG_PC)}
        redz_ok = self.check_redzones()
        return uc.reg_read(UC_ARM64_REG_X0), redz_ok

    def call_handler(self, handler_va, cmd_id, payload, declared_len=None, rsp_size=0x4000):
        # Clean stale cmd/rsp region (map area is already mapped; write fresh)
        body = payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
        cmd = struct.pack('<I', cmd_id) + body
        clen = len(cmd) if declared_len is None else declared_len
        # End-align command against unmapped CMD_GUARD page so OOB past cmd end faults
        cmd_ptr = CMD_GUARD - len(cmd)
        # clear preceding page
        self.uc.mem_write(cmd_ptr - 0x1000, b'\x00' * 0x1000)
        self.uc.mem_write(cmd_ptr, cmd)
        # Place rsp right against RSP_GUARD
        rsp_ptr = RSP_GUARD - rsp_size
        self.uc.mem_write(rsp_ptr - 0x1000, b'\x00' * 0x1000)
        self.uc.mem_write(rsp_ptr, b'\x55' * rsp_size)
        rsp_desc = RSP_WIN + 0x1000
        self.uc.mem_write(rsp_desc, struct.pack('<QQ', rsp_ptr, rsp_size))
        ret, rz_ok = self.call(handler_va, [cmd_ptr, clen, rsp_desc])
        return {
            'ret': ret & 0xffffffffffffffff,
            'ret32': ret & 0xffffffff,
            'redz_ok': rz_ok,
            'fault': self.fault_info,
            'double_free': self.double_free,
            'bad_free': self.bad_free,
            'heap_overwrite': self.heap_overwrite,
            'verify_ok': self.trace_verify_ok,
            'verify_fail': self.trace_verify_fail,
            'rsp_head': bytes(self.uc.mem_read(rsp_ptr, min(rsp_size, 64))).hex(),
        }
