"""Step 4: cross-model matrix comparison.

Anchored alignment: unique 16-byte anchors from A7CR are looked up in A7C2 / A7RV;
delta = target_off - src_off histograms show global shift; then per-page identity
at the winning delta measures how much of A7CR is byte-identical to each sibling.

Run: python align_cpapp.py
"""
import os, collections, sys

HERE = os.path.dirname(os.path.abspath(__file__))
A = 16          # anchor length
STRIDE = 16     # anchor stride in source


def blob(tag):
    return open(os.path.join(HERE, 'mod', '%s_cpapp.bin' % tag), 'rb').read()


def index(d):
    m = {}
    for i in range(0, len(d) - A + 1, STRIDE):
        k = d[i:i + A]
        m.setdefault(k, []).append(i)
    return m


def align(src, tgt, srcname, tgtname, delta_bucket=4096, span=512 * 1024):
    ti = index(tgt)
    votes = collections.Counter()
    zero = 0
    pairs = 0
    for i in range(0, len(src) - A + 1, STRIDE):
        lst = ti.get(src[i:i + A])
        if not lst or len(lst) > 4:          # unique-ish only
            continue
        for j in lst:
            d = j - i
            if -span <= d <= span:
                votes[round(d / delta_bucket) * delta_bucket] += 1
                pairs += 1
    if not votes:
        print('  %s -> %s : no anchors in +-%d KB' % (srcname, tgtname, span // 1024))
        return None
    best_d, best_n = votes.most_common(1)[0]
    tot = sum(votes.values())
    print('  %s -> %s : anchors=%d matched=%d | best delta=%+d (%+d KB) votes=%d (%.1f%% of matched)'
          % (srcname, tgtname, pairs, tot, best_d, best_d // 1024, best_n, 100.0 * best_n / tot))
    # exact byte identity at best delta, per page
    PAGE = 4096
    same = tot_pg = 0
    for p in range(0, len(src) - PAGE + 1, PAGE):
        s = src[p:p + PAGE]
        t0 = p + best_d
        if t0 < 0 or t0 + PAGE > len(tgt):
            continue
        tot_pg += 1
        if s == tgt[t0:t0 + PAGE]:
            same += 1
    print('     pages byte-identical at delta: %d/%d (%.1f%%)' % (same, tot_pg, 100.0 * same / max(1, tot_pg)))
    top = votes.most_common(6)
    print('     top deltas:', ', '.join('%+d(%.1f%%)' % (d, 100.0 * n / tot) for d, n in top))
    return best_d, same, tot_pg


if __name__ == '__main__':
    cr, c2, r5 = blob('a7cr'), blob('a7c2'), blob('a7rv')
    print('sizes: a7cr=%d a7c2=%d a7rv=%d' % (len(cr), len(c2), len(r5)))
    print('== A7CR vs A7C2'); align(cr, c2, 'a7cr', 'a7c2')
    print('== A7CR vs A7RV'); align(cr, r5, 'a7cr', 'a7rv')
    print('== A7RV vs A7C2 (reference)'); align(r5, c2, 'a7rv', 'a7c2')
    print('== A7CR vs A7C2 (reverse dir)'); align(c2, cr, 'a7c2', 'a7cr')
