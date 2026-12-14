"""A second FIPS 205 verifier for the 128s SHA-2 Pure parameter set.
No E0 or Glaux imports. Keep the full ADRS until the instant of hashing.
"""
from hashlib import sha256
from io import BytesIO
from struct import pack

def u(n, size):
    return n.to_bytes(size, 'big')

def digits(x, width, count):
    bits = ''.join(format(octet,'08b') for octet in x)
    assert width*count <= len(bits)
    return [int(bits[j:j+width],2) for j in range(0,width*count,width)]

def verify(pk, context, message, signature):
    trace, checksums, steps = [], [], []
    if len(pk)!=32 or len(context)>255 or len(signature)!=7856:
        return False, trace, checksums, steps
    def digest(b):
        trace.append(b)
        return sha256(b).digest()
    def node(kind, data, keypair=0, left=0, right=0):
        adrs = u(layer,4) + u(tree,12) + pack('>IIII',kind,keypair,left,right)
        assert len(adrs)==32 and adrs[:3]+adrs[4:8]+adrs[16:19] == bytes(10)
        ac = adrs[3:4]+adrs[8:16]+adrs[19:]
        return digest(pk[:16].ljust(64,b'\0')+ac+data)[:16]
    sig = BytesIO(signature)
    def take():
        v = sig.read(16)
        assert len(v)==16
        return v
    def ascend(val, addrtype, kp, index, depth):
        for t in range(depth):
            pair = [val,val]
            pair[1-((index>>t)%2)] = take()
            val = node(addrtype,b''.join(pair),kp,t+1,index//(2**(t+1)))
        return val

    r = take()
    mprime = b'\x00'+u(len(context),1)+context+message
    seed = r+pk[:16]+digest(r+pk+mprime)
    d = digest(seed+u(0,4))[:30]
    tree = int.from_bytes(d[21:28],'big') % 2**54
    leaf = int.from_bytes(d[28:],'big') % 512
    layer = 0
    roots = []
    for i, ix in enumerate(digits(d[:21],12,14)):
        global_index = 4096*i+ix
        val = node(3,take(),leaf,0,global_index)
        roots.append(ascend(val,3,leaf,global_index,12))
    assert sig.tell()==2928
    val = node(4,b''.join(roots),leaf)
    for layer in range(7):
        starts = digits(val,4,32)
        c = sum(15-x for x in starts)
        checksums.append(c)
        starts += digits(u(c*16,2),4,3)
        count = 0
        ends = []
        for j, start in enumerate(starts):
            v = take()
            for b in range(start,15):
                v = node(0,v,leaf,j,b)
                count += 1
            ends.append(v)
        steps.append(count)
        val = ascend(node(1,b''.join(ends),leaf),2,0,leaf,9)
        tree, leaf = divmod(tree,512)
    assert sig.tell()==len(signature) and tree==leaf==0
    return val==pk[16:],trace,checksums,steps

def fingerprint(trace):
    h = sha256()
    for b in trace:
        h.update(u(len(b),4)+b)
    return h.hexdigest()
