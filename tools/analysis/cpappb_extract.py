import sys, struct, mmap, hashlib, os
sys.path.insert(0, r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw")
from fat12 import Fat12
# nflasha8 (CP partition) locations from nf8fat.py PKGS
PKGS = {
 'a7cr': ('a7cr_2.01.FDAT.plain', 1106142208, 25096192),
 'a7c2': ('a7c2.FDAT.plain',     1105814016, 25102336),
 'a7rv': ('a7rv_4.00.FDAT.plain', 722481664, 24531968),
}
D = r"C:/Users/Solomon/WorkBuddy/spaces/2026_12_10_12-30-01/work/fw"
OUT = os.path.join(D, 'mod')
for tag,(p,off,sz) in PKGS.items():
    f=open(os.path.join(D,p),'rb'); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    fs=Fat12(mm, off, sz)
    tgt=None
    for path, attr, c, size in fs.walk(None):
        if path.upper()=='/CPAPP-B.BIN':
            tgt=(path,c,size)
    path,clus,size = tgt
    ch = fs.chain(clus)
    abs0 = fs.dataOff + (clus-2)*fs.clusterBytes
    contig = all(ch[i+1]==ch[i]+1 for i in range(len(ch)-1))
    buf = fs.read_chain(clus, size)
    out = os.path.join(OUT, tag+'_cpappb.bin')
    open(out,'wb').write(buf)
    print('%-5s clus0=%d nclus=%d contig=%s size=%d' % (tag, clus, len(ch), contig, size))
    print('      first abs=0x%x  sha256=%s' % (abs0, hashlib.sha256(buf).hexdigest()))
    print('      chain head=%s tail=%s' % (ch[:4], ch[-3:]))
    mm.close(); f.close()
