"""Quest 3 boot image (header v4) patch/inspect helpers.

The boot fix changes only the ramdisk cpio:
  * prop.default: ro.secure=0, ro.adb.secure=0, ro.debuggable=1, ro.force.debuggable=1
  * system/bin/init: the SELinux-setenforce mov w0,#1 -> mov w0,#0 site
and adds ``enforcing=0`` to the kernel cmdline.  The kernel, AVB footer, image
size and all other ramdisk entries are preserved byte-for-byte.
"""
import struct

import lz4.block

BOOT_MAGIC = b'ANDROID!'
BOOT_IMAGE_SIZE = 100663296
LZ4_LEGACY_MAGIC = 0x184C2102
LZ4_BLOCK_SIZE = 8 << 20
INIT_PATTERN = b'\x1f\x04\x00\x71\x00\x01\x00\x54\x20\x00\x80\x52'  # cmp w0,#1; b.eq +8; mov w0,#1
PROP_REPLACEMENTS = (
    (b'ro.secure=1\n', b'ro.secure=0\n'),
    (b'ro.adb.secure=1\n', b'ro.adb.secure=0\n'),
    (b'ro.debuggable=0\n', b'ro.debuggable=1\n'),
    (b'ro.force.debuggable=0\n', b'ro.force.debuggable=1\n'),
)


class BootPatchError(RuntimeError):
    pass


def _align(v, a=4096):
    return (v + a - 1) & ~(a - 1)


def _parse_header(data):
    if len(data) != BOOT_IMAGE_SIZE:
        raise BootPatchError('unexpected boot image size %d (expected %d)' % (len(data), BOOT_IMAGE_SIZE))
    if data[:8] != BOOT_MAGIC:
        raise BootPatchError('bad boot image magic %r' % (data[:8],))
    ks, rs, osv, hs = struct.unpack_from('<4I', data, 8)
    header_version = struct.unpack_from('<I', data, 40)[0]
    if header_version != 4:
        raise BootPatchError('unsupported boot header version %d (expected 4)' % header_version)
    koff = _align(hs)
    roff = _align(koff + ks)
    return {'ks': ks, 'rs': rs, 'hs': hs, 'koff': koff, 'roff': roff}


def _decompress_ramdisk(comp):
    if len(comp) < 8 or struct.unpack_from('<I', comp, 0)[0] != LZ4_LEGACY_MAGIC:
        raise BootPatchError('ramdisk is not lz4-legacy compressed')
    out = bytearray()
    pos = 4
    while pos + 4 <= len(comp):
        bsz = struct.unpack_from('<I', comp, pos)[0]
        pos += 4
        raw = bool(bsz & 0x80000000)
        bsz &= 0x7fffffff
        if bsz == 0:
            break
        chunk = comp[pos:pos + bsz]
        pos += bsz
        if len(chunk) != bsz:
            raise BootPatchError('truncated lz4 ramdisk block')
        if raw:
            out += chunk
        else:
            try:
                out += lz4.block.decompress(chunk, uncompressed_size=LZ4_BLOCK_SIZE)
            except Exception as e:
                raise BootPatchError('lz4 ramdisk decompress failed: %s' % e)
    return bytes(out)


def _compress_ramdisk(raw):
    out = bytearray(struct.pack('<I', LZ4_LEGACY_MAGIC))
    for off in range(0, len(raw), LZ4_BLOCK_SIZE):
        chunk = raw[off:off + LZ4_BLOCK_SIZE]
        comp = lz4.block.compress(chunk, mode='high_compression', compression=9, store_size=False)
        if lz4.block.decompress(comp, uncompressed_size=len(chunk)) != chunk:
            raise BootPatchError('lz4 ramdisk round-trip failed')
        out += struct.pack('<I', len(comp)) + comp
    return bytes(out)


def _walk_cpio(raw, visit):
    pos = 0
    entries = []
    while pos + 110 <= len(raw):
        hdr = raw[pos:pos + 110]
        if hdr[:6] not in (b'070701', b'070702'):
            raise BootPatchError('bad cpio header at %#x' % pos)
        vals = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        fsize = vals[6]
        namesize = vals[11]
        name = raw[pos + 110:pos + 110 + namesize - 1].decode('utf-8', 'replace')
        ds = (pos + 110 + namesize + 3) & ~3
        if name == 'TRAILER!!!':
            break
        entries.append((name, ds, fsize))
        if visit is not None:
            visit(name, ds, fsize)
        pos = (ds + fsize + 3) & ~3
    return entries


def inspect_boot_image(data):
    """Return a dict describing whether the unlock boot patch markers are present."""
    h = _parse_header(data)
    raw = _decompress_ramdisk(data[h['roff']:h['roff'] + h['rs']])
    state = {'cmdline_ok': False, 'prop_ok': False, 'init_ok': False}

    cmdline_area = data[44:44 + 1536]
    cmdline = cmdline_area.split(b'\x00', 1)[0]
    state['cmdline_ok'] = b'enforcing=0' in cmdline.split()
    state['cmdline'] = cmdline.decode('utf-8', 'replace')

    def visit(name, ds, fsize):
        if name == 'prop.default':
            blob = raw[ds:ds + fsize]
            state['prop_ok'] = all(blob.count(new) == 1 for _old, new in PROP_REPLACEMENTS)
        elif name == 'system/bin/init':
            blob = raw[ds:ds + fsize]
            state['init_ok'] = bool(b'\x1f\x04\x00\x71\x00\x01\x00\x54\x00\x00\x80\x52' in blob)

    _walk_cpio(raw, visit)
    state['patched'] = state['cmdline_ok'] and state['prop_ok'] and state['init_ok']
    return state


def patch_boot_image(stock):
    """Return a patched copy of a Quest 3 boot image (100,663,296 bytes)."""
    h = _parse_header(stock)
    comp = stock[h['roff']:h['roff'] + h['rs']]
    raw_stock = _decompress_ramdisk(comp)
    raw_new = bytearray(raw_stock)
    found = {'prop': False, 'init': False}

    def visit(name, ds, fsize):
        if name == 'prop.default':
            for old, new in PROP_REPLACEMENTS:
                if raw_new[ds:ds + fsize].count(old) != 1:
                    raise BootPatchError('prop.default: expected exactly one %r' % old)
                i = bytes(raw_new[ds:ds + fsize]).find(old)
                raw_new[ds + i:ds + i + len(old)] = new
            found['prop'] = True
        elif name == 'system/bin/init':
            hits = []
            start = ds
            while True:
                i = raw_new.find(INIT_PATTERN, start, ds + fsize)
                if i < 0:
                    break
                hits.append(i)
                start = i + 1
            if len(hits) != 1:
                raise BootPatchError('system/bin/init: expected one setenforce patch site, found %d' % len(hits))
            raw_new[hits[0] + 8] = 0x00  # mov w0,#1 -> mov w0,#0
            found['init'] = True

    _walk_cpio(raw_stock, visit)
    if not (found['prop'] and found['init']):
        raise BootPatchError('ramdisk missing prop.default or system/bin/init')
    diffs = [i for i in range(len(raw_stock)) if raw_new[i] != raw_stock[i]]
    if len(diffs) != 5:
        raise BootPatchError('expected exactly 5 ramdisk byte changes, got %d' % len(diffs))

    lz = _compress_ramdisk(bytes(raw_new))
    foff = stock.rfind(b'AVBf')
    if foff < 0:
        raise BootPatchError('AVB footer not found in boot image')
    _magic, _vmaj, _vmin, orig_sz, _vb_off, vb_sz = struct.unpack_from('>4sIIQQQ', stock, foff)
    vbmeta_bytes = stock[orig_sz:orig_sz + vb_sz]
    hdr = bytearray(stock[:h['hs']])
    struct.pack_into('<I', hdr, 12, len(lz))
    cmd_area = bytes(hdr[44:44 + 1536])
    cmdline = cmd_area.split(b'\x00', 1)[0]
    words = cmdline.split()
    if b'enforcing=0' not in words:
        new_cmd = (cmdline + b' enforcing=0') if cmdline else b'enforcing=0'
        if len(new_cmd) >= 1536:
            raise BootPatchError('kernel cmdline too long for enforcing=0')
        hdr[44:44 + 1536] = new_cmd + b'\x00' * (1536 - len(new_cmd))
    koff_new = _align(h['hs'])
    roff_new = _align(koff_new + h['ks'])
    orig_sz_new = roff_new + _align(len(lz))
    if orig_sz_new + vb_sz >= foff:
        raise BootPatchError('patched boot image does not fit before AVB footer')
    img = bytearray(len(stock))
    img[0:h['hs']] = hdr
    img[koff_new:koff_new + h['ks']] = stock[h['koff']:h['koff'] + h['ks']]
    img[roff_new:roff_new + len(lz)] = lz
    img[orig_sz_new:orig_sz_new + vb_sz] = vbmeta_bytes
    footer = bytearray(stock[foff:foff + 64])
    struct.pack_into('>Q', footer, 12, orig_sz_new)
    struct.pack_into('>Q', footer, 20, orig_sz_new)
    img[foff:foff + 64] = footer
    return bytes(img)
