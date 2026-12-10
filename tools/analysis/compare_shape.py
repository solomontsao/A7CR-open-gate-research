"""Shape-match: locate the A7CR analogue of the A7R V custom-key table.

Template = pointer mask of the R5 table (20 records x 284 B) taken from the
published design (item VA 0x3efee78). Score = fraction of template pointer
slots that hold a pointer into .rodata at the same relative position.
"""
import struct, sys

def load_elf(path):
    d = open(path, 'rb').read()
    if d[:4] != b'\x7fELF': raise SystemExit('not ELF: ' + path)
    shoff = struct.unpack('<Q', d[0x28:0x30])[0]
    shentsize, shnum, shstrndx = struct.unpack('<HHH', d[0x3A:0x40])
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size = struct.unpack('<IIQQQQ', d[o:o+40])
        secs.append(dict(name=name, type=typ, addr=addr, off=off, size=size))
    stroff = secs[shstrndx]['off']
    for s in secs:
        end = d.index(b'\0', stroff + s['name'])
        s['sname'] = d[stroff + s['name']:end].decode('latin1')
    return d, secs

def v2o(secs, va):
    for s in secs:
        if s['type'] != 8 and s['addr'] and s['addr'] <= va < s['addr'] + s['size']:
            return s['off'] + (va - s['addr'])
    return None

def ranges(secs, names):
    out = []
    for s in secs:
        if s['sname'] in names and s['type'] != 8:
            out.append((s['addr'], s['addr'] + s['size']))
    return out

def in_ranges(v, rs):
    return any(a <= v < b for a, b in rs)

RS = r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/mod/a7rv_appFw.so"
CR = r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/mod/a7cr_appFw.so"

rd, rsecs = load_elf(RS)
cd, csecs = load_elf(CR)
print('R5 size %d | A7CR size %d' % (len(rd), len(cd)))
print('R5  .data.rel.ro %s' % [(hex(a), hex(s)) for a, s in [(s['addr'], s['size']) for s in rsecs if s['sname'] == '.data.rel.ro']])
print('CR  .data.rel.ro %s' % [(hex(a), hex(s)) for a, s in [(s['addr'], s['size']) for s in csecs if s['sname'] == '.data.rel.ro']])
r_ro = ranges(rsecs, {'.rodata', '.data.rel.ro'})
c_ro = ranges(csecs, {'.rodata'})

STRIDE, N = 284, 20
r_off = v2o(rsecs, 0x3efee78)
print('R5 table file offset', hex(r_off))
tab = rd[r_off:r_off + STRIDE * N]

# build pointer mask: which 8-byte slots inside a record point into rodata
def ptr_slots(buf, stride, n, ros):
    slots = {}
    for slot in range(0, stride - 7, 8):
        cnt = 0
        for r in range(n):
            q = struct.unpack('<Q', buf[r * stride + slot:r * stride + slot + 8])[0]
            if in_ranges(q, ros): cnt += 1
        if cnt >= n * 0.8:
            slots[slot] = cnt
    return slots

tpl = ptr_slots(tab, STRIDE, N, r_ro)
print('template pointer slots (>80%% of records):', {hex(k): v for k, v in tpl.items()})

# scan A7CR .data.rel.ro for windows whose pointer layout matches the template
s = [x for x in csecs if x['sname'] == '.data.rel.ro'][0]
base_va, base_off, size = s['addr'], s['off'], s['size']
best = []
pos = base_off
end = base_off + size - STRIDE * N
step = 8
while pos <= end:
    q = struct.unpack('<Q', cd[pos:pos + 8])[0]
    if in_ranges(q, c_ro):
        hit = 0; tot = 0
        for slot, _ in tpl.items():
            for r in range(N):
                tot += 1
                v = struct.unpack('<Q', cd[pos + r * STRIDE + slot:pos + r * STRIDE + slot + 8])[0]
                if in_ranges(v, c_ro): hit += 1
        if tot:
            score = hit / tot
            if score > 0.6:
                best.append((score, pos, hit, tot))
    pos += step
best.sort(reverse=True)
print('top windows (stride %d):' % STRIDE)
for sc, p, h, t in best[:5]:
    print('  score=%.3f file_off=%#x va=%#x (%d/%d)' % (sc, p, base_va + (p - base_off), h, t))
print('candidates >0.6:', len(best))
