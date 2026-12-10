"""Step 4b: quantitative similarity metrics between cpapp-b images.

(1) shared 64-byte block ratio (content-level, order-insensitive)
(2) byte-identical ratio at a fixed global delta
(3) delta drift: modal delta per 1 MB window of the source

Run: python align_metrics.py
"""
import os, collections

HERE = os.path.dirname(os.path.abspath(__file__))


def blob(tag):
    return open(os.path.join(HERE, 'mod', '%s_cpapp.bin' % tag), 'rb').read()


def shared_blocks(a, b, bs=64):
    sb = set()
    for i in range(0, len(b) - bs + 1, bs):
        sb.add(b[i:i + bs])
    hit = sum(1 for i in range(0, len(a) - bs + 1, bs) if a[i:i + bs] in sb)
    n = len(range(0, len(a) - bs + 1, bs))
    return hit, n


def byte_eq(a, b, delta=0):
    lo = max(0, -delta); hi = min(len(a), len(b) - delta)
    if hi <= lo:
        return 0, 0
    seg = a[lo:hi]
    t = b[lo + delta:hi + delta]
    same = sum(1 for x, y in zip(seg, t) if x == y)
    return same, len(seg)


def drift(src, tgt, win=1 << 20, A=16, STRIDE=16):
    idx = {}
    for i in range(0, len(tgt) - A + 1, STRIDE):
        idx.setdefault(tgt[i:i + A], []).append(i)
    rows = []
    for w0 in range(0, len(src), win):
        w1 = min(len(src), w0 + win)
        v = collections.Counter()
        for i in range(w0, w1 - A + 1, STRIDE):
            lst = idx.get(src[i:i + A])
            if lst and len(lst) <= 4:
                for j in lst:
                    d = j - i
                    if -(1 << 19) <= d <= (1 << 19):
                        v[round(d / 4096) * 4096] += 1
        if v:
            d, n = v.most_common(1)[0]
            rows.append((w0, d, 100.0 * n / sum(v.values())))
    return rows


if __name__ == '__main__':
    cr, c2, r5 = blob('a7cr'), blob('a7c2'), blob('a7rv')
    for nm, o in (('a7c2', c2), ('a7rv', r5)):
        h, n = shared_blocks(cr, o)
        print('A7CR vs %s : 64B blocks shared %d/%d = %.1f%%' % (nm, h, n, 100.0 * h / n))
        for d in (0, -262144, 262144):
            s, t = byte_eq(cr, o, d)
            print('    byte-identical at delta %+7d : %.1f%% (%d/%d)' % (d, 100.0 * s / t, s, t))
    h, n = shared_blocks(c2, r5)
    print('A7C2 vs A7RV : 64B blocks shared %d/%d = %.1f%%' % (h, n, 100.0 * h / n))
    print('-- delta drift, A7CR vs A7C2 (per 1 MB window)')
    for w0, d, p in drift(cr, c2):
        print('   %5.1f MB  modal delta %+7d (%+4d KB)  %.0f%%' % (w0 / 1048576, d, d // 1024, p))
    print('-- delta drift, A7CR vs A7RV (per 1 MB window)')
    for w0, d, p in drift(cr, r5):
        print('   %5.1f MB  modal delta %+7d (%+4d KB)  %.0f%%' % (w0 / 1048576, d, d // 1024, p))
