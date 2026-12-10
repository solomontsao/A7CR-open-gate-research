import struct, mmap, hashlib, sys

class Fat12:
    def __init__(self, mm, base, size):
        self.mm=mm; self.base=base; self.size=size
        bs = mm[base:base+512]
        self.bps = struct.unpack_from('<H',bs,11)[0]
        self.spc = bs[13]
        self.rsvd= struct.unpack_from('<H',bs,14)[0]
        self.nfat= bs[16]
        self.rootEnt = struct.unpack_from('<H',bs,17)[0]
        self.totSec = struct.unpack_from('<H',bs,19)[0] or struct.unpack_from('<I',bs,32)[0]
        self.spf = struct.unpack_from('<H',bs,22)[0]
        self.fatOff = base + self.rsvd*self.bps
        self.rootOff = self.fatOff + self.nfat*self.spf*self.bps
        self.rootSecs = (self.rootEnt*32 + self.bps-1)//self.bps
        self.dataOff = self.rootOff + self.rootSecs*self.bps
        self.clusterBytes = self.spc*self.bps
        self.nclusters = (self.totSec - (self.rsvd + self.nfat*self.spf + self.rootSecs))//self.spc

    def next_cluster(self, c):
        o = self.fatOff + (c*3)//2
        v = struct.unpack_from('<H', self.mm, o)[0]
        n = v>>4 if (c & 1) else v & 0xFFF
        return None if n >= 0xFF8 else n

    def chain(self, c, limit=200000):
        out=[]; seen=set()
        while c and c < 0xFF8 and c not in seen and len(out)<limit:
            seen.add(c); out.append(c); c=self.next_cluster(c)
            if c is None: break
        return out

    def read_chain(self, c, size=None):
        buf=bytearray()
        for cl in self.chain(c):
            o = self.dataOff + (cl-2)*self.clusterBytes
            buf += self.mm[o:o+self.clusterBytes]
        return bytes(buf[:size]) if size else bytes(buf)

    def lfn_name(self, entries):
        s=''
        for e in entries:
            s += e[1:11].decode('utf-16le','ignore') + e[14:26].decode('utf-16le','ignore') + e[28:32].decode('utf-16le','ignore')
        return s.split('\x00')[0]

    def parse_dir(self, data):
        ents=[]; lfn=[]; name=None
        for i in range(0, len(data), 32):
            e = data[i:i+32]
            if len(e)<32 or e[0]==0: break
            if e[0]==0xE5: lfn=[]; continue
            attr = e[11]
            if attr == 0x0F:
                lfn.insert(0,e); continue
            nm = e[0:8].decode('ascii','replace').strip()
            ext = e[8:11].decode('ascii','replace').strip()
            if lfn: nm2 = self.lfn_name(reversed(lfn))
            else: nm2 = (nm + ('.'+ext if ext else ''))
            lfn=[]
            clus = struct.unpack_from('<H',e,26)[0]  # FAT12: low word only
            sz = struct.unpack_from('<I',e,28)[0]
            ents.append((nm2, attr, clus, sz, e))
        return ents

    def walk(self, clus, prefix=''):
        data = self.read_chain(clus) if clus else self.mm[self.rootOff:self.rootOff+self.rootSecs*self.bps]
        for nm, attr, c, sz, e in self.parse_dir(data):
            if nm in ('.','..'): continue
            p = prefix+'/'+nm
            yield p, attr, c, sz
            if attr & 0x10:
                yield from self.walk(c, p)
