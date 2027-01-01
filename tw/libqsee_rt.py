import os
import struct
import json
from km_faead import FakeAEADUC
from km_exp import run_cmd
from km_uc import BASE, STACK_TOP, STOP_ADDR, EXT_TRAP_BASE
from unicorn import *
from unicorn.arm64_const import *
from _q3paths import TW

TZ_PATH = os.path.join(TW, 'bootchain_5314', 'tz_b.img')
TZ = open(TZ_PATH, 'rb').read()

TZ_SEGS = []
_e_phoff = struct.unpack_from('<Q', TZ, 0x20)[0]
_e_phentsize, _e_phnum = struct.unpack_from('<HH', TZ, 0x36)
for _i in range(_e_phnum):
    _pt, _pf, _po, _pv, _pp, _pfs, _pms, _pa = struct.unpack_from('<IIQQQQQQ', TZ, _e_phoff + _i * _e_phentsize)
    if _pt == 1:
        TZ_SEGS.append((_pv, _pfs, _pms, _po, _pf))


def tz_va2off(va):
    for v, fsz, msz, off, fl in TZ_SEGS:
        if v <= va < v + fsz:
            return off + (va - v)
    return None


B_TZ = 0xd8601000
LIB_BASE = 0x64000000
QSEE_TLS = 0x66000000
SVC_BASE = 0x66200000
SVC_SIZE = 0x100000
REAL_ARENA = 0x68000000
REAL_ARENA_SIZE = 0x2000000

LIBQSEE_PATCH_BRK = 0xD4200000 | (0x6FF << 5)
SVC_BRK_INSN = 0xD4200000 | (0x6FE << 5)
NOP_INSN = 0xD503201F

LIBQSEE_PATCHES = {
    0x30750: 'log',
    0x2a064: 'stor_read',
    0x2a0b0: 'stor_write',
}


def parse_lib0_dyn():
    do = tz_va2off(0xd8688010)
    tags = {}
    i = 0
    while True:
        t, v = struct.unpack_from('<QQ', TZ, do + i * 16)
        i += 1
        if t == 0:
            break
        tags[t] = v
    return tags


def lib0_symbols():
    libs = json.load(open(os.path.join(TW, 'tz_libs_syms.json')))
    out = {}
    for name, val, sz, shndx in libs[0]['syms']:
        if shndx != 0 and name:
            out[name] = (val, sz)
    return out


class KmRealHeapUC(FakeAEADUC):
    def __init__(self, arena_size=REAL_ARENA_SIZE, **kw):
        self.arena_size = arena_size
        super().__init__(**kw)
        self._map_libqsee()
        self._setup_tls_and_svc()
        self._redirect_got()
        self.libqsee_patch_by_addr = {}
        for off, tag in LIBQSEE_PATCHES.items():
            addr = LIB_BASE + off
            self.uc.mem_write(addr, struct.pack('<I', LIBQSEE_PATCH_BRK))
            self.libqsee_patch_by_addr[addr] = tag
        self.svc_log = []
        self.km_errs = []
        self.heap_inited = False
        self._init_real_heap()

    def _map_libqsee(self):
        map_base = (LIB_BASE - 0x10000) & ~0xfff
        map_end = (LIB_BASE + 0x100000 + 0xfff) & ~0xfff
        self.uc.mem_map(map_base, map_end - map_base, UC_PROT_ALL)
        for v, fsz, msz, off, fl in TZ_SEGS:
            if v in (0xd8601000, 0xd8686000, 0xd8688000):
                dst = LIB_BASE + (v - B_TZ)
                self.uc.mem_write(dst, TZ[off:off + fsz])
                if msz > fsz:
                    self.uc.mem_write(dst + fsz, b'\0' * (msz - fsz))
            elif v == 0xd8600000:
                self.uc.mem_write(LIB_BASE - 0x1000, TZ[off:off + fsz])
        tags = parse_lib0_dyn()
        rela, relasz, relaent = tags[7], tags[8], tags[9]
        for o in range(0, relasz, relaent):
            ro = tz_va2off(B_TZ + rela + o)
            r_offset, r_info, r_addend = struct.unpack_from('<QQq', TZ, ro)
            if (r_info & 0xffffffff) == 1027:
                self.uc.mem_write(LIB_BASE + r_offset, struct.pack('<Q', LIB_BASE + r_addend))

    def _setup_tls_and_svc(self):
        uc = self.uc
        uc.mem_map(QSEE_TLS, 0x10000, UC_PROT_ALL)
        uc.mem_map(SVC_BASE, SVC_SIZE, UC_PROT_ALL)
        arena_base = REAL_ARENA & ~0xfff
        arena_end = (REAL_ARENA + arena_size_round(self.arena_size) + 0xfff) & ~0xfff
        # map arena if not already mapped
        try:
            uc.mem_map(arena_base, arena_end - arena_base, UC_PROT_ALL)
        except UcError:
            pass

        # SVC slots: 16 bytes each -> BRK + 3 NOPs
        slot = struct.pack('<IIII', SVC_BRK_INSN, NOP_INSN, NOP_INSN, NOP_INSN)
        uc.mem_write(SVC_BASE, slot * (SVC_SIZE // 16))

        H_ADDR = QSEE_TLS + 0x1000
        ZT_ADDR = QSEE_TLS + 0x2000
        ID_TAB = QSEE_TLS + 0x3000
        IDX_TAB = QSEE_TLS + 0x4000
        self.h_addr = H_ADDR
        self.zt_addr = ZT_ADDR

        uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0, QSEE_TLS)
        uc.mem_write(QSEE_TLS, b'\0' * 0x1000)
        uc.mem_write(H_ADDR, b'\0' * 0x240)
        uc.mem_write(ZT_ADDR, struct.pack('<QQH', ID_TAB, IDX_TAB, 0))
        uc.mem_write(ID_TAB, b''.join(struct.pack('<I', 0x1000 + i * 4) for i in range(64)))
        uc.mem_write(IDX_TAB, b''.join(struct.pack('<H', i) for i in range(64)))
        uc.mem_write(QSEE_TLS + 4, b'\0')
        uc.mem_write(QSEE_TLS + 8, struct.pack('<Q', H_ADDR))
        uc.mem_write(QSEE_TLS + 0x10, struct.pack('<Q', ZT_ADDR))
        uc.mem_write(QSEE_TLS + 0x18, struct.pack('<QQ', SVC_BASE, 0))

        # Point app_heap_base/limit cells at real arena
        for nm, val in [('app_heap_base', REAL_ARENA), ('app_heap_limit', REAL_ARENA + self.arena_size)]:
            if nm in self.ext_cells:
                uc.mem_write(self.ext_cells[nm], struct.pack('<Q', val))

    def _redirect_got(self):
        exports = lib0_symbols()
        ret_stub = EXT_TRAP_BASE + 0x9000
        self.uc.mem_write(ret_stub, struct.pack('<I', 0xD65F03C0))
        for rel in self.elf.relocations:
            nm = rel.symbol.name if rel.has_symbol else ''
            rt = str(rel.type)
            if nm in exports:
                val, _ = exports[nm]
                self.uc.mem_write(BASE + rel.address, struct.pack('<Q', LIB_BASE + val))
            elif nm == '__funcs_on_exit':
                self.uc.mem_write(BASE + rel.address, struct.pack('<Q', ret_stub))
        # also GOT 0x53300 (__funcs_on_exit GLOB_DAT cell) -> make cell hold ret_stub
        uc_cell = struct.unpack('<Q', self.uc.mem_read(BASE + 0x53300, 8))[0]
        try:
            self.uc.mem_write(uc_cell, struct.pack('<Q', ret_stub))
        except UcError:
            pass

    def _init_real_heap(self):
        INIT = QSEE_TLS + 0x8000
        init = bytearray(0x100)
        struct.pack_into('<I', init, 0, 0x00020000)
        struct.pack_into('<QQ', init, 8, self.h_addr, self.zt_addr)
        struct.pack_into('<QQ', init, 0x18, SVC_BASE, 0)
        struct.pack_into('<QQ', init, 0x28, SVC_BASE, 0)
        struct.pack_into('<I', init, 0x60, self.arena_size)
        struct.pack_into('<Q', init, 0x70, REAL_ARENA)
        self.uc.mem_write(INIT, bytes(init))
        r = self.call_lib(LIB_BASE + 0x3018, [INIT], count=50_000_000)
        ok_lists = all(
            struct.unpack('<Q', self.uc.mem_read(QSEE_TLS + off, 8))[0] == QSEE_TLS + off
            for off in (0x28, 0x38)
        )
        if not ok_lists or self.fault_info:
            raise RuntimeError(f'cmnlib_init failed ret={r} fault={self.fault_info} lists={ok_lists} svc_log={self.svc_log[-10:]}')
        self.heap_inited = True

    def call_lib(self, addr, args=(), timeout_us=5_000_000, count=20_000_000):
        uc = self.uc
        for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                  UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
                  UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X19,
                  UC_ARM64_REG_X20, UC_ARM64_REG_X29):
            uc.reg_write(r, 0)
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP)
        uc.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        uc.reg_write(UC_ARM64_REG_X30, STOP_ADDR)
        uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0, QSEE_TLS)
        for i, a in enumerate(args[:8]):
            uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xffffffffffffffff)
        self.fault_info = None
        try:
            uc.emu_start(addr, STOP_ADDR, timeout=timeout_us, count=count)
        except UcError as e:
            if self.fault_info is None:
                self.fault_info = {'type': f'UC_ERR_{getattr(e, "errno", str(e))}', 'err': str(e), 'pc': uc.reg_read(UC_ARM64_REG_PC)}
        return uc.reg_read(UC_ARM64_REG_X0)

    def call(self, func_va, args=(), timeout_us=2_000_000, count=2_000_000):
        self.uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0, QSEE_TLS)
        return super().call(func_va, args, timeout_us=timeout_us, count=count)

    def _handle_svc_slot(self, hit_pc):
        uc = self.uc
        slot = (hit_pc - SVC_BASE) >> 4
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        w1 = uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        w3 = uc.reg_read(UC_ARM64_REG_X3) & 0xffffffff
        lr = uc.reg_read(UC_ARM64_REG_LR)
        ret = 0

        if slot == 0:
            if w3 == 0x1001 and x2 != 0:
                try:
                    idptr = struct.unpack('<Q', bytes(uc.mem_read(x2, 8)))[0]
                    svc_id = struct.unpack('<I', bytes(uc.mem_read(idptr, 4)))[0]
                except Exception:
                    svc_id = 0
                fn_slot = 1 + (svc_id % 4000)
                fn_addr = SVC_BASE + fn_slot * 16
                uc.mem_write(x2 + 0x10, struct.pack('<QQ', fn_addr, svc_id))
                ret = 0
            elif w1 == 2 and w3 == 1:
                self.fault_info = {'type': 'LIBQSEE_ASSERT', 'lr': hex(lr), 'fp': hex(uc.reg_read(UC_ARM64_REG_X29))}
                self.svc_log.append(('ASSERT', hex(lr)))
                uc.emu_stop()
                return
            else:
                if len(self.svc_log) < 500:
                    self.svc_log.append(('mgr', w1, hex(x2), w3))
                ret = 0
        else:
            svc_id = x0
            if w1 in (0xffff, 0xfffe):
                ret = 0
            elif w1 == 2 and w3 == 1:
                self.fault_info = {'type': 'LIBQSEE_ASSERT_SVC', 'lr': hex(lr), 'svc': svc_id}
                uc.emu_stop()
                return
            elif svc_id == 0x11 and w1 == 0 and x2 != 0:
                # PRNG service: args {buf_ptr, len} -> write bytes and returned count at [x2+8]
                try:
                    bptr, blen = struct.unpack('<QQ', bytes(uc.mem_read(x2, 16)))
                    if bptr and 0 < blen < 0x100000:
                        cnt = getattr(self, '_prng_ctr', 1)
                        data = bytes((((cnt + i) % 254) + 1) & 0xff for i in range(blen))
                        self._prng_ctr = cnt + blen
                        uc.mem_write(bptr, data)
                        uc.mem_write(x2 + 8, struct.pack('<Q', blen))
                    else:
                        uc.mem_write(x2 + 8, struct.pack('<Q', 0))
                except Exception:
                    pass
                ret = 0
            else:
                if len(self.svc_log) < 500:
                    self.svc_log.append(('svc', svc_id, w1, hex(x2), w3))
                ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xffffffffffffffff)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def _intr_hook(self, uc, intno, user_data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        # pass Unicorn internal breakpoint BRK #0xbbf back to Unicorn (do not stop/modify PC)
        for cand in (pc, pc - 4):
            try:
                ins = struct.unpack('<I', bytes(uc.mem_read(cand, 4)))[0]
            except Exception:
                continue
            if (ins & 0xffe0001f) == 0xd4200000 and ((ins >> 5) & 0xffff) == 0xbbf:
                return
        # handle SVC syscall instructions cleanly in emulation (return 0) instead of misparsing as BRK
        for cand in (pc - 4, pc):
            try:
                ins = struct.unpack('<I', bytes(uc.mem_read(cand, 4)))[0]
            except Exception:
                continue
            if (ins & 0xffe0001f) == 0xd4000001:
                if not hasattr(self, 'svc_log'):
                    self.svc_log = []
                if len(self.svc_log) < 200:
                    self.svc_log.append(('svc', hex(uc.reg_read(UC_ARM64_REG_X0)), hex(cand)))
                uc.reg_write(UC_ARM64_REG_X0, 0)
                uc.reg_write(UC_ARM64_REG_PC, cand + 4)
                return

        # check SVC stub slot (pc or pc-4)
        for cand in (pc, pc - 4):
            if SVC_BASE <= cand < SVC_BASE + SVC_SIZE and ((cand - SVC_BASE) & 0xf) == 0:
                self._handle_svc_slot(cand)
                return

        # check libqsee patched entry BRK
        for cand in (pc, pc - 4):
            if cand in self.libqsee_patch_by_addr:
                tag = self.libqsee_patch_by_addr[cand]
                x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
                if tag == 'prng':
                    buf, ln = x[0], x[1] & 0xffffffff
                    if buf and 0 < ln < 0x100000:
                        data = bytes((((i * 37 + 11) & 0xff) or 1) for i in range(ln))
                        uc.mem_write(buf, data)
                    uc.reg_write(UC_ARM64_REG_X0, ln)
                elif tag == 'log':
                    if len(self.logs) < 2000 and x[1]:
                        try:
                            raw = bytes(uc.mem_read(x[1], 128))
                            fmt = raw.split(b'\0')[0].decode(errors='replace')
                            self.logs.append(fmt)
                            if fmt == '%s:%u:%d':
                                fnb = bytes(uc.mem_read(x[2], 64)).split(b'\0')[0].decode(errors='replace')
                                w3 = uc.reg_read(UC_ARM64_REG_X3) & 0xffffffff
                                x4 = uc.reg_read(UC_ARM64_REG_X4)
                                ec = x4 & 0xffffffff
                                if ec >= 0x80000000:
                                    ec -= 0x100000000
                                self.km_errs.append((fnb, w3, ec))
                        except Exception:
                            pass
                    uc.reg_write(UC_ARM64_REG_X0, 0)
                elif tag == 'utcsec':
                    if x[0]:
                        try:
                            uc.mem_write(x[0], struct.pack('<I', 1700000000))
                        except UcError:
                            pass
                    uc.reg_write(UC_ARM64_REG_X0, 0)
                elif tag == 'stor_read':
                    self._handle_import('qsee_stor_read_sectors')
                elif tag == 'stor_write':
                    self._handle_import('qsee_stor_write_sectors')
                elif tag == 'open_singleton':
                    self._handle_import('qsee_open_singleton')
                uc.reg_write(UC_ARM64_REG_PC, lr)
                return

        super()._intr_hook(uc, intno, user_data)


def arena_size_round(n):
    return (n + 0xfffff) & ~0xfffff
