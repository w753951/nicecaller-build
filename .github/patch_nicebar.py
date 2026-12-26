import os, struct, collections
os.makedirs('out', exist_ok=True)
from capstone import *
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

SRC='ncpatch/NiceBarX.bin'
b=bytearray(open(SRC,'rb').read())

def slices(data):
    magic=struct.unpack('>I', data[:4])[0]
    if magic==0xcafebabe:
        n=struct.unpack('>I', data[4:8])[0]
        out=[]
        for i in range(n):
            off=struct.unpack('>I', data[8+i*20+8:8+i*20+12])[0]
            sz=struct.unpack('>I', data[8+i*20+12:8+i*20+16])[0]
            out.append((off,sz))
        return out
    return [(0,len(data))]

def sections(data, base, size):
    if struct.unpack('<I', data[base:base+4])[0] != 0xfeedfacf: return None
    ncmds=struct.unpack('<I', data[base+16:base+20])[0]
    p=base+32; secs=[]
    for _ in range(ncmds):
        cmd,cmdsz=struct.unpack('<II', data[p:p+8])
        if cmd==0x19:
            nsects=struct.unpack('<I', data[p+64:p+68])[0]
            sp=p+72
            for j in range(nsects):
                q=sp+j*80
                sect=data[q:q+16].split(b'\0')[0].decode('latin1')
                seg=data[q+16:q+32].split(b'\0')[0].decode('latin1')
                addr=struct.unpack('<Q', data[q+32:q+40])[0]
                sz=struct.unpack('<Q', data[q+40:q+48])[0]
                off=struct.unpack('<I', data[q+48:q+52])[0]
                secs.append((seg,sect,addr,sz,off))
        p+=cmdsz
    return secs

report=open('out/report.txt','w')
total=0
for si,(base,sz) in enumerate(slices(b)):
    if base+sz>len(b): continue
    secs=sections(b,base,sz)
    if not secs: continue
    text=[s for s in secs if s[1]=='__text']
    if not text: continue
    seg,sect,addr,tsz,toff=text[0]
    report.write('SLICE %d base=%x text=%x size=%x off=%x\n'%(si,base,addr,tsz,toff))
    md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
    code=bytes(b[base+toff:base+toff+tsz])
    insns=list(md.disasm(code,addr))
    report.write('insns %d\n'%len(insns))
    # most common bl target
    cnt=collections.Counter()
    for ins in insns:
        if ins.mnemonic=='bl' and ins.operands and ins.operands[0].type==ARM64_OP_IMM:
            cnt[ins.operands[0].imm]+=1
    common=cnt.most_common(3)
    report.write('common bl targets: %s\n'%[(hex(t),c) for t,c in common])
    objc_stub=common[0][0] if common else None
    pages={}
    for i,ins in enumerate(insns):
        ops=ins.operands; mn=ins.mnemonic
        if mn=='adrp' and len(ops)==2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_IMM:
            pages[ops[0].reg]=ops[1].imm
        elif mn=='ldr' and len(ops)>=2 and ops[1].type==ARM64_OP_MEM and ops[1].mem.base in pages and ops[1].mem.index==0:
            t=pages[ops[1].mem.base]+ops[1].mem.disp
            fo=base+t
            if 0<=fo<len(b)-8:
                q=struct.unpack('<Q', bytes(b[fo:fo+8]))[0] & 0xfffffffff
                so=base+q
                if 0<=so<len(b)-4:
                    e=b.find(b'\0', so, min(len(b), so+120))
                    if e>so:
                        s=bytes(b[so:e])
                        if all(0x20<=c<0x7f for c in s) and (s.startswith(b'showLoading') or b'activing' in s or b'Activing' in s):
                            report.write('HIT %x %r\n'%(ins.address, s.decode('latin1')))
                            # find next bl within 20 insns matching objc stub
                            for j in range(i+1, min(len(insns), i+25)):
                                jj=insns[j]
                                if jj.mnemonic=='bl' and jj.operands and jj.operands[0].type==ARM64_OP_IMM and jj.operands[0].imm==objc_stub:
                                    off=base+jj.address
                                    v=struct.unpack('<I', bytes(b[off:off+4]))[0]
                                    report.write('  BL %x %x target %x\n'%(jj.address, v, jj.operands[0].imm))
                                    b[off:off+4]=struct.pack('<I', 0xD503201F)
                                    total+=1
                                    break
report.write('TOTAL PATCHED %d\n'%total)
report.close()
open('out/NiceBarX_patched.bin','wb').write(bytes(b))
print(open('out/report.txt').read())
