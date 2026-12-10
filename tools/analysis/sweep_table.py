"""Sweep strides for the custom-key table signature: k, k+1, k+2, k+3 spaced `stride`."""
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

def rodata_words(d, secs):
    s = [x for x in secs if x[0] == '.rodata'][0]
    off, size, va = s[3], s[4] - (s[4] % 4), s[2]
    return np.frombuffer(d[off:off + size], dtype='<u4').astype(np.int64), off, va

def sweep(words, off, va, need=4, label=''):
    res = []
    for stride in range(196, 340, 4):
        step = stride // 4
        span = len(words) - step * (need - 1)
        if span <= 0: continue
        base = words[:span]
        mask = base < 0x10000
        for j in range(1, need):
            mask &= (words[j * step:j * step + span] == base + j)
        hits = np.flatnonzero(mask)
        for p in hits:
            k = int(base[p])
            # require the run to be preceded by a non-matching or start-of-table record
            res.append((stride, k, off + int(p) * 4, va + int(p) * 4))
    print('%s: %d candidate(s) at need=%d' % (label, len(res), need))
    for stride, k, fo, v in sorted(res, key=lambda x: (-x[1], x[0]))[:12]:
        print('    stride=%d index=%d file_off=%#x va=%#x' % (stride, k, fo, v))
    return res

RD = 'mod/a7rv_appFw.so'; CD = 'mod/a7cr_appFw.so'
rd, rs = load(RD); cd, cs = load(CD)
rw, roff, rva = rodata_words(rd, rs)
cw, coff, cva = rodata_words(cd, cs)
print('R5 .rodata off=%#x va=%#x words=%d' % (roff, rva, len(rw)))
print('CR .rodata off=%#x va=%#x words=%d' % (coff, cva, len(cw)))
sweep(rw, roff, rva, 4, 'A7R V (expect ~1417 @ stride 284)')
print('---')
sweep(cw, coff, cva, 4, 'A7CR')
