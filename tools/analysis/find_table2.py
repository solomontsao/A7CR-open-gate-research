"""Locate custom-key tables: records = u32 index + flag bytes (0x00/0x01 only)."""
import struct, numpy as np

def load(path):
    d = open(path, 'rb').read()
    shoff = struct.unpack('<Q', d[0x28:0x30])[0]
    ents, num, si = struct.unpack('<HHH', d[0x3A:0x40])
    secs = []
    for i in range(num):
        o = shoff + i * ents
        name, typ, flags, addr, off, size = struct.unpack('<IIQQQQ', d[o:o+40])
        secs.append([name, typ, addr, off, size])
    stroff = secs[si][3]
    for s in secs:
        end = d.index(b'\0', stroff + s[0])
        s[0] = d[stroff + s[0]:end].decode('latin1')
    return d, secs

def scan(path, label, strides=(240, 320, 4), need=4, minrec=6):
    d, secs = load(path)
    s0 = [x for x in secs if x[0] == '.rodata'][0]
    off, size, va = s0[3], s0[4] - (s0[4] % 4), s0[2]
    words = np.frombuffer(d[off:off + size], dtype='<u4').astype(np.int64)
    b = np.frombuffer(d[off:off + size], dtype=np.uint8)
    dirty = np.cumsum((b > 1).astype(np.int32))
    dirty = np.concatenate(([0], dirty))
    out = []
    for stride in range(*strides):
        step = stride // 4
        span = len(words) - step * (need - 1)
        if span <= 0 or stride * minrec >= size: continue
        base = words[:span]
        mask = base < 0x10000
        for j in range(1, need):
            mask &= (words[j * step:j * step + span] == base + j)
        for p in np.flatnonzero(mask):
            p = int(p) * 4
            for n in range(minrec, 27):
                if p + n * stride > size: break
                body = 0; idx = 0
                for j in range(n):
                    r = p + j * stride
                    idx += dirty[r + 4] - dirty[r]
                    body += dirty[r + stride] - dirty[r + 4]
                tot = n * (stride - 4)
                if body / tot > 0.02: break
            else:
                n = 25
            if n >= minrec:
                k = int(words[p // 4])
                out.append((n, stride, k, off + p, va + p, 1 - body / max(tot, 1)))
    out.sort(key=lambda x: (-x[0], -x[5], -x[2]))
    print('%s: %d table-like window(s)' % (label, len(out)))
    for n, stride, k, fo, v, purity in out[:8]:
        print('    records=%2d stride=%3d index0=%5d file_off=%#x va=%#x purity=%.3f' % (n, stride, k, fo, v, purity))
    return out

scan('mod/a7rv_appFw.so', 'A7R V (expect index0=1417 stride=284 @ 0x3efed5c)')
print('---')
scan('mod/a7cr_appFw.so', 'A7CR')
