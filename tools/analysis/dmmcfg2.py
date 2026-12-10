"""DmmCfg.bin parse v2: auto-align id table (16 B) and unit table (20 B)."""
import struct, collections
import nf8fat

def get(key):
    img, base = nf8fat.load(key)
    mem = {m['sfn']: m for m in nf8fat.members(img)}
    m = mem['DMMCFG.BIN']
    return img[m['rel_off']:m['rel_off'] + m['size']], m, base

def ids(d, base):
    out = {}
    for i in range(base, len(d) - 16, 16):
        a, b, c, e = struct.unpack('<IIII', d[i:i + 16])
        if e == 0xffffffff and 0 < a < 0x1000 and b == 0 and 0 < c < 0x1000:
            out.setdefault(a, (c, i))
    return out

def units(d, base):
    gs = collections.OrderedDict()
    cur = None
    for i in range(base, len(d) - 20, 20):
        n, k, sz, blk, pad = struct.unpack('<IIIII', d[i:i + 20])
        if k == 0xffffffff or sz == 0xffffffff:
            if cur:
                gs.setdefault((cur['key'], cur['size']), []).append(cur)
            cur = None
            continue
        if 0 < n < 64 and 0 < k < 0x1000 and 0x100 < sz < 0x8000000 and blk < 0x800 and pad == 0:
            if cur and cur['key'] == k and cur['size'] == sz:
                cur['n'] += 1
            else:
                if cur:
                    gs.setdefault((cur['key'], cur['size']), []).append(cur)
                cur = dict(key=k, size=sz, start=i, n=1, blk=blk)
        else:
            if cur:
                gs.setdefault((cur['key'], cur['size']), []).append(cur)
            cur = None
    return gs

def best(d, fn, rng):
    bests = []
    for b in rng:
        r = fn(d, b)
        bests.append((len(r), b, r))
    bests.sort(key=lambda x: -x[0])
    return bests[0][1], bests[0][2]

for k in ('a7cr', 'a7rv', 'a7c2'):
    d, m, base0 = get(k)
    ib, idt = best(d, ids, range(16))
    ub, ugs = best(d, units, range(20))
    print('==== %s  size=%d abs=%d  id-align=%d ids=%d  unit-align=%d groups=%d' % (k, m['size'], base0 + m['rel_off'], ib, len(idt), ub, len(ugs)))
    for iid in (0x43e, 0x43f, 0x446, 0x498, 0x2d9, 0x295, 0x296):
        if iid in idt:
            key, o = idt[iid]
            lst = ['n=%d size=%d @%#x blk=%#x' % (g['n'], s, g['start'], g['blk']) for (kk, s), v in ugs.items() if kk == key for g in v]
            print('  id %#05x -> key %#05x @%#x : %s' % (iid, key, o, ' | '.join(lst) if lst else 'NO UNIT GROUP'))
        else:
            print('  id %#05x : absent' % iid)
    # biggest unit groups by size
    big = [(s, g['n'], g['start']) for (kk, s), v in ugs.items() for g in v if s > 20000000]
    print('  unit groups >20MB:', ['key=%#x size=%d n=%d @%#x' % (0, 0, 0, 0)][:0])
    for (kk, s), v in sorted(ugs.items(), key=lambda x: -x[0][1]):
        if s > 20000000:
            print('    key=%#05x size=%9d n=%d @%#x blk=%#x' % (kk, s, v[0]['n'], v[0]['start'], v[0]['blk']))
