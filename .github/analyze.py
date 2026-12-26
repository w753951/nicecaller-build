import os; os.makedirs('out', exist_ok=True)
import struct, sys, os
from capstone import *
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

KEYS=[b'tip_activing', b'activedok', b'Actived', b'unactived', b'actived']

def slices(b):
    magic=struct.unpack('>I', b[:4])[0]
    if magic==0xcafebabe:
        n=struct.unpack('>I', b[4:8])[0]
        out=[]
        for i in range(n):
            off=struct.unpack('>I', b[8+i*20+8:8+i*20+12])[0]
            sz=struct.unpack('>I', b[8+i*20+12:8+i*20+16])[0]
            out.append((off,sz))
        return out
    return [(0,len(b))]

def sections(b, base, size):
    if struct.unpack('<I', b[base:base+4])[0] != 0xfeedfacf: return None
    ncmds=struct.unpack('<I', b[base+16:base+20])[0]
    p=base+32; secs=[]
    for _ in range(ncmds):
        cmd,cmdsz=struct.unpack('<II', b[p:p+8])
        if cmd==0x19:
            nsects=struct.unpack('<I', b[p+64:p+68])[0]
            sp=p+72
            for j in range(nsects):
                q=sp+j*80
                sect=b[q:q+16].split(b'\0')[0].decode('latin1')
                seg=b[q+16:q+32].split(b'\0')[0].decode('latin1')
                addr=struct.unpack('<Q', b[q+32:q+40])[0]
                sz=struct.unpack('<Q', b[q+40:q+48])[0]
                off=struct.unpack('<I', b[q+48:q+52])[0]
                secs.append((seg,sect,addr,sz,base+off))
        p+=cmdsz
    return secs

for path in ['ncpatch/NiceCaller.bin','ncpatch/NiceCaller.dylib','ncpatch/NiceCallerCore.dylib','ncpatch/NiceCallerUI.dylib']:
    b=open(path,'rb').read()
    sl=slices(b)
    print('FILE',path,'size',len(b),'slices',[(hex(s[0]),hex(s[1])) for s in sl])
    for si,(base,sz) in enumerate(sl):
        if base+sz>len(b): continue
        secs=sections(b,base,sz)
        if not secs: continue
        text=[s for s in secs if s[1]=='__text']
        if not text: continue
        seg,sect,addr,tsz,toff=text[0]
        print(' SLICE',si,'text addr',hex(addr),'size',hex(tsz),'off',hex(toff))
        # map file offsets of key strings to vm addrs
        targets=[]
        for k in KEYS:
            idx=0
            while True:
                i=b.find(k, idx)
                if i<0: break
                idx=i+1
                for (sg,sc,sa,ss,so) in secs:
                    if so<=i<so+ss:
                        targets.append((sa+(i-so), k.decode()))
                        break
        print(' targets',[(hex(a),k) for a,k in targets][:40])
        tmap={a:k for a,k in targets}
        md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
        code=b[toff:toff+tsz]
        insns=list(md.disasm(code,addr))
        print(' disasm',len(insns))
        pages={}
        out=open('out/'+os.path.basename(path)+'.s%d.hits.txt'%si,'w')
        full=open('out/'+os.path.basename(path)+'.s%d.dis.txt'%si,'w')
        for i,ins in enumerate(insns):
            full.write('%x: %s %s\n'%(ins.address,ins.mnemonic,ins.op_str))
            ops=ins.operands
            mn=ins.mnemonic
            if mn=='adrp' and len(ops)==2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_IMM:
                pages[ops[0].reg]=ops[1].imm
            elif mn in ('adr',) and len(ops)==2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_IMM:
                if ops[1].imm in tmap:
                    print('HIT',ops[1].imm,ins.address,ins.mnemonic,ins.op_str)
                    for j in range(max(0,i-150),min(len(insns),i+150)):
                        out.write('%x: %s %s\n'%(insns[j].address,insns[j].mnemonic,insns[j].op_str))
                    out.write('\n')
            elif mn in ('add','adds','sub') and len(ops)==3 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM:
                if ops[1].reg in pages:
                    val=pages[ops[1].reg]+ops[2].imm
                    if val in tmap or any(abs(val-a)<0x1000 for a,_ in targets):
                        pass
                    if val in tmap:
                        out.write('HITADDR %x %s\n'%(val,ins.address))
                        print('HIT',hex(val),tmap[val],ins.address,mn,ins.op_str)
                        for j in range(max(0,i-150),min(len(insns),i+150)):
                            out.write('%x: %s %s\n'%(insns[j].address,insns[j].mnemonic,insns[j].op_str))
                        out.write('\n')
            elif mn in ('ldr',) and len(ops)>=2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_MEM:
                m=ops[1].mem
                if m.base in pages and m.index==0:
                    val=pages[m.base]+m.disp
                    if val in tmap:
                        print('HITLDR',hex(val),tmap[val],ins.address,mn,ins.op_str)
                        for j in range(max(0,i-150),min(len(insns),i+150)):
                            out.write('%x: %s %s\n'%(insns[j].address,insns[j].mnemonic,insns[j].op_str))
                        out.write('\n')
        out.close(); full.close()
