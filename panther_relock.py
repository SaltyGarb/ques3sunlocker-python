#!/usr/bin/env python3
"""Panther-only re-lock (restore locked flags / count=1) via keymaster64 ROP.

Clears state bit0/bit1 (preserving all other bits) and sets
unlocked-reboot-count back to 1. No boot/vbmeta/system writes.
Requires stock partitions and critical-unlocked pre-state. Works with any
panther unit on build 4183210031400610; auto-detects the connected adb device
(or --serial / ANDROID_SERIAL).
WARNING: relocking changes the keymaster-bound /data encryption state;
a factory wipe (metadata/userdata/vision/misc) is normally required afterwards.
"""
import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rop_unlock

PORT = 39527
TMP = '/tmp/opencode/panther_partitions'
BUILD = '4183210031400610'


def load_expected():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets', 'q3_builds.json')
    with open(path) as f:
        entry = json.load(f)['builds'][BUILD]
    return {
        'boot_a': entry['boot_stock_sha256'],
        'vbmeta_a': entry['vbmeta_ota_sha256'],
        'system_a': entry['system_stock_sha256'],
    }


def adb(serial, *args):
    cmd = ['adb']
    if serial:
        cmd += ['-s', serial]
    return subprocess.check_output(cmd + list(args), text=True).strip()


def detect_serial():
    env = os.environ.get('ANDROID_SERIAL')
    if env:
        return env
    out = subprocess.check_output(['adb', 'devices'], text=True)
    ready = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == 'device':
            ready.append(parts[0])
    if len(ready) == 1:
        return ready[0]
    if not ready:
        raise RuntimeError('No authorized adb device found. Pass --serial <serial>.')
    raise RuntimeError('Multiple authorized adb devices (%s). Pass --serial <serial>.'
                       % ', '.join(ready))


def preflight(serial):
    def prop(key):
        return adb(serial, 'shell', 'getprop', key)
    assert prop('ro.product.device') == 'panther', 'not panther'
    assert prop('ro.build.version.incremental') == BUILD, 'unsupported build'
    slot = prop('ro.boot.slot_suffix')
    assert slot in ('_a', '_b'), 'unexpected slot %r' % slot
    assert prop('ro.boot.flash.locked') == '0', 'not unlocked'
    assert prop('ro.boot.verifiedbootstate') == 'orange', 'not orange'
    out = adb(serial, 'shell', 'su -c ' + repr(
        'sha256sum /dev/block/by-name/boot%s /dev/block/by-name/vbmeta%s /dev/block/mapper/system%s'
        % (slot, slot, slot)))
    hashes = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        hashes[parts[1].split('/')[-1]] = parts[0]
    expected = load_expected()
    for part, want in expected.items():
        if hashes.get(part) != want:
            raise RuntimeError('stock hash mismatch for %s - refusing to relock non-stock device' % part)
    print('[+] preflight OK: panther %s slot %s stock boot/vbmeta/system, unlocked/orange'
          % (BUILD, slot), flush=True)


def dump_fn(serial):
    adb(serial, 'shell', 'su -c ' + repr(
        'rm -f /data/local/tmp/rpmb_dump.bin; /data/local/tmp/rpmb_dump 8192 >/dev/null 2>&1'))
    dst = os.path.join(TMP, 'rpmb_dump_relock.bin')
    os.makedirs(TMP, exist_ok=True)
    subprocess.check_call(['adb', '-s', serial, 'pull', '/data/local/tmp/rpmb_dump.bin', dst],
                          stdout=subprocess.DEVNULL)
    return open(dst, 'rb').read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--serial', default=None, help='adb serial (default: auto-detect single device)')
    args = ap.parse_args()
    serial = args.serial or detect_serial()
    print('[*] target device: %s' % serial, flush=True)
    preflight(serial)
    rop_unlock.init_tw('./tw')
    adb(serial, 'shell', 'su -c ' + repr(
        'pkill -x cc_passthrough 2>/dev/null; sleep 0.3; setsid /data/local/tmp/cc_passthrough %d '
        '>/data/local/tmp/cc_pt_stdout.log 2>&1 < /dev/null &' % PORT))
    time.sleep(2)
    subprocess.check_call(['adb', '-s', serial, 'forward', 'tcp:%d' % PORT, 'tcp:%d' % PORT])
    tcp = rop_unlock.TcpIkm(port=PORT)
    hit = rop_unlock.do_stage0(tcp)
    print('[+] stage-0', {k: hex(v) for k, v in hit.items()}, flush=True)
    res = rop_unlock.perform_relock(tcp, hit, lambda: dump_fn(serial))
    print('[+] RESULT', res, flush=True)
    print('[+] Next: adb reboot bootloader; fastboot oem device-info (expect locked: no / green);', flush=True)
    print('    then fastboot erase metadata userdata vision misc; fastboot reboot', flush=True)


if __name__ == '__main__':
    main()
