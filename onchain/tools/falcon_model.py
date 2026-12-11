import hashlib
Q=12289; N=512; BOUND=34034726
def decode_pk(pk):
    if len(pk)!=897 or pk[0]!=0x09: return None
    acc=0; bits=0; h=[]
    for byte in pk[1:]:
        acc=(acc<<8)|byte; bits+=8
        if bits>=14:
            bits-=14; w=(acc>>bits)&0x3fff
            if w>=Q: return None
            h.append(w)
    if acc & ((1<<bits)-1): return None
    return h
def decode_sig(buf):
    acc=0; accl=0; v=0; out=[]
    for u in range(N):
        if v>=len(buf): return None
        acc=((acc<<8)|buf[v])&0xffffffff; v+=1
        b=acc>>accl; s=b&128; m=b&127
        while True:
            if accl==0:
                if v>=len(buf): return None
                acc=((acc<<8)|buf[v])&0xffffffff; v+=1; accl=8
            accl-=1
            if (acc>>accl)&1: break
            m+=128
            if m>2047: return None
        if s and m==0: return None
        out.append(-m if s else m)
    if acc & ((1<<accl)-1): return None
    if v!=len(buf): return None
    return out
def hash_to_point(data):
    out=[]; k=2048
    while True:
        st=hashlib.shake_256(data).digest(k); out=[]
        for i in range(0,k,2):
            w=(st[i]<<8)|st[i+1]
            if w<61445:
                out.append(w%Q)
                if len(out)==N: return out
        k*=2
def polymul(a,b):
    r=[0]*N
    for i,x in enumerate(a):
        if x==0: continue
        for j,y in enumerate(b):
            k=i+j
            if k<N: r[k]+=x*y
            else: r[k-N]-=x*y
    return [x%Q for x in r]
def verify(pk,msg,sig):
    """sig = 0x39 || nonce40 || comp(s2)"""
    h=decode_pk(pk)
    if h is None or len(sig)<42 or sig[0]!=0x39: return False
    s2=decode_sig(sig[41:])
    if s2 is None: return False
    c=hash_to_point(sig[1:41]+msg)
    t=polymul([x%Q for x in s2],h)
    s1=[(c[i]-t[i])%Q for i in range(N)]
    s1=[x-Q if x>Q//2 else x for x in s1]
    return sum(x*x for x in s1)+sum(x*x for x in s2)<=BOUND
def from_sm(sm):
    sl=(sm[0]<<8)|sm[1]; nonce=sm[2:42]; msg=sm[42:len(sm)-sl]; esig=sm[len(sm)-sl:]
    assert esig[0]==0x29
    return msg, bytes([0x39])+nonce+esig[1:]
