import sys, struct, mmap, hashlib, os
sys.path.insert(0, r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw")
from fat12 import Fat12
FO = 1253888
PACKS = {
 'a7cr': (r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/a7cr_2.01.FDAT.plain", 799454720, 32755712),
 'a7c2': (r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/a7c2.FDAT.plain", 799411712, 32752640),
 'a7rv': (r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/a7rv_4.00.FDAT.plain", 440411136, 31803392),
}
OUT = r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw/mod"
for tag,(p,off,sz) in PACKS.items():
    f=open(p,'rb'); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    fs=Fat12(mm, FO+off, sz)
    tgt=None
    for path, attr, c, size in fs.walk(None):
        if path.upper()=='/AV-CAM.BIN':
            tgt=(path,c,size)
    path,clus,size = tgt
    ch = fs.chain(clus)
    abs0 = fs.dataOff + (clus-2)*fs.clusterBytes
    contig = all(ch[i+1]==ch[i]+1 for i in range(len(ch)-1))
    buf = fs.read_chain(clus, size)
    h = hashlib.sha256(buf).hexdigest()
    out = os.path.join(OUT, 'a7cr_avcam.bin' if tag=='a7cr' else ('a7c2_avcam.bin' if tag=='a7c2' else 'a7rv_avcam.bin'))
    open(out,'wb').write(buf)
    print('%-5s path=%s clus0=%d nclus=%d contig=%s' % (tag, path, clus, len(ch), contig))
    print('      abs=0x%x (%d) end=0x%x  size=%d sha256=%s' % (abs0, abs0, abs0+size, size, h))
    print('      chain head=%s tail=%s' % (ch[:6], ch[-3:]))
    mm.close(); f.close()
