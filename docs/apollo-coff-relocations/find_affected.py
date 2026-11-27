# Apollo COFF files (magic 0x197) with relocations of a non-zero field: the
# words the apollo-12.0 ApolloCoffRelocationHandler doubles (see README.md).
# Usage: find_affected.py <install root>
# Prints, tab-separated: path (root written as $R), count, count per section.
import struct,sys,os
root=sys.argv[1]
for dp,dn,fn in os.walk(root):
    for n in sorted(fn):
        p=os.path.join(dp,n)
        try:
            with open(p,'rb') as f:
                if f.read(2)!=b'\x01\x97': continue
                f.seek(0); d=f.read()
        except OSError: continue
        nscn,opthdr=struct.unpack('>H',d[2:4])[0],struct.unpack('>H',d[16:18])[0]
        off=20+opthdr; total=0; per={}
        for i in range(nscn):
            name,pa,va,sz,sp,rp,lp,nr,nl,fl=struct.unpack('>8sIIIIIIHHI',d[off:off+40]); off+=40
            name=name.rstrip(b'\0').decode('latin1') or '?'
            for k in range(nr):
                rv,si,ty=struct.unpack('>IIH',d[rp+10*k:rp+10*k+10])
                fo=sp+(rv-va)
                if sp and 0<=fo<=len(d)-4 and struct.unpack('>I',d[fo:fo+4])[0]!=0:
                    total+=1; per[name]=per.get(name,0)+1
        if total: print("%s\t%d\t%s"%(p.replace(root,'$R'),total,' '.join("%s:%d"%kv for kv in per.items())))
