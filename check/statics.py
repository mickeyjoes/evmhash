"""Count successful fixed-path instructions from raw code, and add SHA-256 tariffs.
No compiler, emulator, stored phase totals or E0 cost functions are used.
"""
import csv, math
from collections import Counter

def q(x):
    return (x+31)//32

def mem(n):
    return 3*n+n*n//512

def price(n):
    return 60+12*q(n)

def walk(data):
    pos=0
    while pos<len(data):
        op=data[pos]
        words=(op-95 if 96<=op<=127 else 0)
        assert pos+words<len(data)
        yield pos,op
        pos += 1+words

def opcode_cost(op):
    if op in (0xf3,0xfd): return 0
    if op==0x5b: return 1
    if op in (0x34,0x36,0x3d,0x50,0x5a,0x5f): return 2
    if 0x60<=op<=0x9f or op in (1,3,0x10,0x11,0x14,0x15,0x16,0x17,0x18,0x1b,0x1c,0x35,0x37,0x51,0x52,0x53): return 3
    if op in (2,6): return 5
    if op==0x56: return 8
    if op==0x57: return 10
    if op==0xfa: return 100
    raise ValueError(hex(op))

def static_counts(e0, name):
    data=(e0/'build'/(name+'.bin')).read_bytes()
    compact=name=='E0Compact'
    assert len(data)==(3905 if compact else 13962)
    ops=dict(walk(data))
    for pc,x in ops.items():
        opcode_cost(x)
        if x==0x5a: assert ops[pc+1]==0xfa
        if x==0xfa: assert data[pc-3:pc]==bytes.fromhex('60025a')
    # Recover all suffix copies directly from the raw bytes.
    part=lambda j: bytes([0x5b,0x60,j])+bytes.fromhex('6055536010605660665f60025afa3d1b16')
    tape=b''.join(map(part,range(15)))+b'\x5b'
    starts=[pc for pc,x in ops.items() if x==91 and data.startswith(tape,pc)]
    assert len(starts)==(1 if compact else 35)
    assert all(ops[pc+20*i]==91 for pc in starts for i in range(16))
    assert compact is False or data[starts[0]+301:]==b'\x90\x56'
    step_price=sum(opcode_cost(x) for _,x in walk(part(0)))+price(102)
    assert step_price==242
    # Normal execution passes the checks, runs two fixed loops, takes 35
    # computed branches per layer and ends at the first RETURN. Count each
    # suffix's exit but none of its 15 variable steps in the fixed term.
    js=[pc for pc,x in ops.items() if x==0x57]
    loops=[(int.from_bytes(data[p-2:p],'big'),p) for p in js
           if data[p-3]==0x61 and int.from_bytes(data[p-2:p],'big')<p]
    assert len(loops)==2 and all(ops[a]==91 for a,b in loops)
    (a,b),(c,d)=loops
    assert a==570 and c==1404
    stop=next(p for p,x in ops.items() if x==0xf3)
    jumps=[p for p,x in ops.items() if x==0x56 and p<stop]
    assert len(jumps)==35
    for i,p in enumerate(jumps):
        assert data[p-7:p]==b'\x60\x14\x02\x61'+(starts[0 if compact else i]).to_bytes(2,'big')+b'\x01'
        if compact:
            assert ops[p+1]==91
            assert b'\x61'+(p+1).to_bytes(2,'big')+b'\x90\x82' in data[p-24:p]
    counts=Counter()
    for pc,x in ops.items():
        if pc>stop: break
        if any(start<=pc<start+300 for start in starts): continue
        counts[x]+=14 if a<=pc<=b else 7 if c<=pc<=d else 1
    if compact:
        for _,op in walk(data[starts[0]+300:]): counts[op]+=35*7
    assert counts[0xfa]==counts[0x5a]==255
    assert counts[0x37]==2+14*12+7*9
    assert counts[0x56]==245*(1+int(compact))
    ordinary=sum(v*opcode_cost(k) for k,v in counts.items() if k!=0xfa)
    fixed=dict(ordinary_instructions_including_copy_base=ordinary,warm_access=255*100,
               sha=sum(map(price,[82,68]+[102]*14+[118]*(168+63)+[310]+[646]*7)),
               copy_words=(1+168+63)*3,memory=mem(34))
    base=sum(fixed.values())
    assert base==(110625 if compact else 106215)
    return dict(fixed=fixed,base=base,step=step_price,tape_copies=len(starts),
                loop_pc_pairs=[list(x) for x in loops],static_SHA_sites=sum(x==0xfa for x in ops.values()),
                successful_fixed_opcode_counts={hex(k):n for k,n in sorted(counts.items())},
                schedule_min=base+315*step_price,schedule_max=base+3570*step_price)

def frame(base,w,m,c):
    return base+242*w+(price(50+c+m)-price(82))+3*(q(c)+q(m)-1)+mem(max(34,q(306+c+m)))-mem(34)

def law(e0):
    # Inclusion-exclusion, then Kronecker substitution. Each coefficient is
    # at most 2^896, so base 2^897 prevents inter-coefficient carries.
    one=Counter()
    for c in range(481):
        n=sum((-1)**i*math.comb(32,i)*math.comb(c-16*i+31,31) for i in range(c//16+1))
        assert n>0
        cost=c+sum(15-int(x,16) for x in f'{c:03x}')
        assert cost==45+15*(c//16+c//256)
        one[cost]+=n
    assert sum(one.values())==2**128
    unit=1<<897
    packed=sum(n*unit**(w//15) for w,n in one.items())**7
    seven={}
    i=0
    while packed:
        packed,n=divmod(packed,unit)
        if n: seven[15*i]=n
        i+=1
    assert sum(seven.values())==2**896
    for suffix,tab in [('layer',one),('seven',seven)]:
        with open(e0/'evidence'/('pmf_'+suffix+'.csv')) as f:
            expected={int(v['F_steps']):int(v['multiplicity']) for v in csv.DictReader(f)}
        assert tab==expected
    def dist(values):
        t=0
        r={'lo':min(values),'hi':max(values),'mean':sum(k*n for k,n in values.items())/2**896}
        for k,n in sorted(values.items()):
            t+=n
            for p in (500,950,990,999):
                if t*1000 >= p*2**896: r.setdefault('p'+str(p/10),k)
        return r
    out={}
    for k,fn in [('W',lambda w:w),('compact',lambda w:110625+242*w),('wide',lambda w:106215+242*w),
                 ('sha_warm',lambda w:1476+208*(255+w)),('with_stack',lambda w:1476+218*(255+w))]:
        vals={fn(w):n for w,n in seven.items()}
        out[k]=dist(vals)
        if k!='W': out[k]['probability_over_495999']=sum(n for x,n in vals.items() if x>495999)/2**896
    return dict(checked_checksum_values=481,layer_support_size=len(one),seven_support_size=len(seven),
                matched_both_integer_multiplicity_tables=True,independent_uniform_model=out)
