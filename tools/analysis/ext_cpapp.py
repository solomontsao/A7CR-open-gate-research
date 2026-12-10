"""Step 1 (v2): extract cpapp-b.bin from .FDAT.plain -> ustar(GNU longname) -> nflasha8 FAT12.

Run: python ext_cpapp.py           extract all three to mod/<tag>_cpapp.bin
     python ext_cpapp.py list      list tar + FAT12 members
"""
import struct, os, sys, hashlib, mmap

HERE = os.path.dirname(os.path.abspath(__file__))
PKGS = {'a7cr': 'a7cr_2.01.FDAT.plain', 'a7c2': 'a7c2.FDAT.plain', 'a7rv': 'a7rv_4.00.FDAT.plain'}


def fw_offset(f):
    f.seek(0x30)
    return struct.unpack('<I', f.read(4))[0]


def tar_members(mm, base):
    off = base
    longname = None
    while off + 512 <= len(mm):
        hdr = mm[off:off + 512]
        if hdr[:1] == b'\x00':
            off += 512
            if off > base + (1 << 20):
                break
            continue
        if hdr[257:262] != b'ustar':
            off += 512
            continue
        name = hdr[0:100].split(b'\x00')[0].decode('latin1')
        prefix = hdr[345:500].split(b'\x00')[0].decode('latin1')
        try:
            size = int(hdr[124:136].split(b'\x00')[0].strip() or b'0', 8)
        except ValueError:
            size = 0
        typ = hdr[156:157]
        data = off + 512
        if typ == b'L':
            longname = mm[data:data + size].split(b'\x00')[0].decode('latin1')
        elif typ == b'K':
            pass
        elif typ in (b'0', b'\x00', b''):
            full = longname or ((prefix + '/' + name) if prefix else name)
            yield full, data, size
            longname = None
        else:
            if typ == b'5':
                yield name.rstrip('/') + '/', data, 0
            longname = None
        off = data + ((size + 511) // 512) * 512


def fat12_walk(mm, base):
    bps = struct.unpack_from('<H', mm, base + 11)[0]
    spc = mm[base + 13]
    rsvd = struct.unpack_from('<H', mm, base + 14)[0]
    nfat = mm[base + 16]
    rootEnt = struct.unpack_from('<H', mm, base + 17)[0]
    spf = struct.unpack_from('<H', mm, base + 22)[0]
    fatOff = base + rsvd * bps
    rootOff = fatOff + nfat * spf * bps
    rootSecs = (rootEnt * 32 + bps - 1) // bps
    dataOff = rootOff + rootSecs * bps
    cb = spc * bps

    def nxt(c):
        o = fatOff + (c * 3) // 2
        v = struct.unpack_from('<H', mm, o)[0]
        n = v >> 4 if (c & 1) else v & 0xFFF
        return None if n >= 0xFF8 else n

    def chain(c):
        out, seen = [], set()
        while c and c < 0xFF8 and c not in seen:
            seen.add(c); out.append(c); c = nxt(c)
            if c is None:
                break
        return out

    def read(c, size):
        b = bytearray()
        for cl in chain(c):
            o = dataOff + (cl - 2) * cb
            b += mm[o:o + cb]
        return bytes(b[:size])

    res = {}

    def parse(data, prefix):
        lfn = []
        for i in range(0, len(data), 32):
            e = data[i:i + 32]
            if len(e) < 32 or e[0] == 0:
                break
            if e[0] == 0xE5:
                lfn = []; continue
            if e[11] == 0x0F:
                lfn.insert(0, e); continue
            nm = e[0:8].decode('ascii', 'replace').strip()
            ext = e[8:11].decode('ascii', 'replace').strip()
            sfn = nm + ('.' + ext if ext else '')
            if lfn:
                s = ''
                for x in lfn:
                    s += (x[1:11].decode('utf-16le', 'ignore') + x[14:26].decode('utf-16le', 'ignore')
                          + x[28:32].decode('utf-16le', 'ignore'))
                name = s.split('\x00')[0]
            else:
                name = sfn
            lfn = []
            clus = struct.unpack_from('<H', e, 26)[0]
            sz = struct.unpack_from('<I', e, 28)[0]
            full = prefix + '/' + name
            if e[11] & 0x10:
                if name not in ('.', '..'):
                    parse(read(clus, 1 << 30), full)
            else:
                res[full] = read(clus, sz)

    parse(mm[rootOff:rootOff + rootSecs * bps], '')
    return res


def run(tag, listing=False):
    p = os.path.join(HERE, PKGS[tag])
    with open(p, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        base = fw_offset(f)
        print('%s: firmwareOffset=%#x' % (tag, base))
        nf = None
        for name, off, size in tar_members(mm, base):
            if listing:
                print('   tar %-52s off=%#010x size=%d' % (name, off, size))
            if name.rstrip('/').endswith('dev/nflasha8'):
                nf = (off, size)
        if nf is None:
            print('  !! nflasha8 not found'); return
        print('  nflasha8 off=%#x size=%d' % nf)
        files = fat12_walk(mm, nf[0])
        for k in sorted(files):
            b = files[k]
            if listing:
                print('   fat %-36s size=%-9d sha256=%s' % (k, len(b), hashlib.sha256(b).hexdigest()[:16]))
            if k.lower().endswith('/cpapp-b.bin'):
                out = os.path.join(HERE, 'mod', '%s_cpapp.bin' % tag)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                open(out, 'wb').write(b)
                print('  WROTE %s size=%d sha256=%s' % (out, len(b), hashlib.sha256(b).hexdigest()))


if __name__ == '__main__':
    ls = len(sys.argv) > 1 and sys.argv[1] == 'list'
    for t in ('a7cr', 'a7c2', 'a7rv'):
        run(t, ls)
