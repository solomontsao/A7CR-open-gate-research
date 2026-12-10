"""Step 5 helper: localise/locate the sensor register matrix ('vwin') table.

Usage:
  python find_vwin.py r5dump                 # hex dump A7RV table at 0xffa4c0
  python find_vwin.py map 0xffa4c0           # map an A7RV file offset into A7CR / A7C2
  python find_vwin.py scan <tag>             # scan <tag> for pointer+R rows (20B data + u32 ptr
                                             #   pointing into 0x01100000..0x011fffff, +4 per row)
  python find_vwin.py dump <tag> <hexoff>    # dump 0x180 bytes
"""
import os, sys, struct, collections

HERE = os.path.dirname(os.path.abspath(__file__))


def blob(tag):
    return open(os.path.join(HERE, 'mod', '%s_cpapp.bin' % tag), 'rb').read()


def anchors_map(tag_src, tag_dst, lo, hi, span=1 << 21, A=16):
    s, d = blob(tag_src), blob(tag_dst)
    idx = {}
    for i in range(0, len(d) - A + 1, 16):
        idx.setdefault(d[i:i + A], []).append(i)
    votes = collections.Counter()
    for i in range(lo, min(hi, len(s) - A), 16):
        lst = idx.get(s[i:i + A])
        if lst and len(lst) <= 4:
            for j in lst:
                dd = j - i
                if -span <= dd <= span:
                    votes[round(dd / 1024) * 1024] += 1
    return votes.most_common(5)


def scan(tag, bs=24):
    d = blob(tag)
    hits = []
    for i in range(0, len(d) - 2 * bs, 4):
        p0 = struct.unpack_from('<I', d, i)[0]
        p1 = struct.unpack_from('<I', d, i + bs)[0]
        if 0x01000000 <= p0 < 0x02000000 and p1 - p0 == 4:
            hits.append((i, p0))
    # group into runs
    runs = []
    cur = None
    for i, p in hits:
        if cur and i == cur[1] + bs:
            cur = (cur[0], i, cur[2] + 1, cur[3])
        else:
            if cur:
                runs.append(cur)
            cur = (i, i, 1, p)
    if cur:
        runs.append(cur)
    runs.sort(key=lambda x: -x[2])
    print('%s: %d pointer-rows, %d runs' % (tag, len(hits), len(runs)))
    for a, b, n, p in runs[:12]:
        print('   %#09x..%#09x  rows=%d  first ptr=%#010x' % (a, b, n, p))


def dump(tag, off, n=0x180):
    d = blob(tag)
    for i in range(off, min(off + n, len(d)), 16):
        print('%08x  %s  |%s|' % (i, d[i:i + 16].hex(' '),
                                  ''.join(chr(c) if 32 <= c < 127 else '.' for c in d[i:i + 16])))


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'r5dump':
        dump('a7rv', 0xffa4c0)
    elif cmd == 'map':
        off = int(sys.argv[2], 16)
        for t in ('a7cr', 'a7c2'):
            print('A7RV %#x -> %s :' % (off, t), anchors_map('a7rv', t, off - 0x800, off + 0x800))
    elif cmd == 'scan':
        scan(sys.argv[2])
    elif cmd == 'dump':
        dump(sys.argv[2], int(sys.argv[3], 16), int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x180)
