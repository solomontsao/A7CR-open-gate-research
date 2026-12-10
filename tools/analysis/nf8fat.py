"""Minimal FAT12 reader for nflasha8 (CP partition) inside a decrypted .FDAT.plain."""
import struct, os, sys

PKGS = {
    'a7cr': ('a7cr_2.01.FDAT.plain', 1106142208, 25096192),
    'a7c2': ('a7c2.FDAT.plain', 1105814016, 25102336),
    'a7rv': ('a7rv_4.00.FDAT.plain', 722481664, 24531968),
}

def boot(d):
    bps = struct.unpack('<H', d[0x0b:0x0d])[0]
    spc = d[0x0d]
    rsv = struct.unpack('<H', d[0x0e:0x10])[0]
    nfat = d[0x10]
    rootent = struct.unpack('<H', d[0x11:0x13])[0]
    fatsz = struct.unpack('<H', d[0x16:0x18])[0]
    return bps, spc, rsv, nfat, rootent, fatsz

def members(img):
    bps, spc, rsv, nfat, rootent, fatsz = boot(img[:512])
    root_off = (rsv + nfat * fatsz) * bps
    data_off = root_off + rootent * 32
    clus_bytes = spc * bps
    out = []
    lfn = ''
    for i in range(0, rootent * 32, 32):
        e = img[root_off + i: root_off + i + 32]
        if len(e) < 32 or e[0] == 0:
            break
        if e[0] == 0xe5:
            lfn = ''
            continue
        attr = e[11]
        if attr == 0x0f:
            part = bytes(e[0x1:0x1 + 10]) + bytes(e[0xE:0xE + 12]) + bytes(e[0x1C:0x1C + 4])
            chars = [c for c in part if c not in (0, 0xff) and 0 < c < 0x80]
            lfn = ''.join(chr(c) for c in chars) + lfn
            continue
        name = e[:8].decode('latin1').rstrip()
        ext = e[8:11].decode('latin1').rstrip()
        sfn = name + ('.' + ext if ext else '')
        clus = struct.unpack('<H', e[26:28])[0]
        size = struct.unpack('<I', e[28:32])[0]
        off = data_off + (clus - 2) * clus_bytes
        out.append(dict(sfn=sfn, lfn=lfn, attr=attr, clus=clus, size=size,
                        rel_off=off, root_entry=root_off + i))
        lfn = ''
    return out

def load(key):
    p, off, sz = PKGS[key]
    with open(os.path.join(os.path.dirname(__file__), p), 'rb') as f:
        f.seek(off)
        return f.read(sz), off

if __name__ == '__main__':
    for k in PKGS:
        img, base = load(k)
        print('====', k, 'nflasha8 len', len(img), 'abs base', base)
        for m in members(img):
            print('  %-14s %-16s size=%-9d rel=%-9d abs=%d' % (m['sfn'], m['lfn'] or '-', m['size'], m['rel_off'], base + m['rel_off']))
