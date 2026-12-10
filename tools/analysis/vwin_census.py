"""Step 5c: final table census — how many 24B rows (ptr+20B data) each model has in the
sensor-register-matrix cluster, and where the cluster starts.

Run: python vwin_census.py
"""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))
BS = 24
CL = {'a7rv': (0xffa000, 0xffb200), 'a7cr': (0xff4500, 0xff5600), 'a7c2': (0xff5700, 0xff6900)}
DEPTH = {'a7rv': 0x108000, 'a7cr': None, 'a7c2': None}

for tag, (lo, hi) in CL.items():
    d = open(os.path.join(HERE, 'mod', '%s_cpapp.bin' % tag), 'rb').read()
    rows, runs, cur = [], [], None
    i = lo
    while i < hi - BS:
        p = struct.unpack_from('<I', d, i)[0]
        q = struct.unpack_from('<I', d, i + BS)[0]
        if 0x01000000 <= p < 0x02000000 and q - p in (4, 8):
            rows.append((i, p))
            if cur and i == cur[1] + BS:
                cur = (cur[0], i, cur[2] + 1)
            else:
                if cur:
                    runs.append(cur)
                cur = (i, i, 1)
            i += BS
        else:
            if cur:
                runs.append(cur); cur = None
            i += 4
    if cur:
        runs.append(cur)
    runs.sort(key=lambda x: -x[2])
    print('%s: cluster %#x..%#x rows=%d  runs=%s' % (tag, lo, hi, len(rows),
          [r[2] for r in runs[:8]]))
    print('   first row %#x ptr=%#010x | last row %#x ptr=%#010x'
          % (rows[0][0], rows[0][1], rows[-1][0], rows[-1][1]))
