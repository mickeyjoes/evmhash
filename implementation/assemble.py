#!/usr/bin/env python3
"""CryptoOps EVMHASH E0. Emit standalone EVM bytecode for the verifyPure ABI.
SPDX-License-Identifier: MIT
Stack notation below is bottom to top. The top is the first operand of SUB, LT, etc.
Run from the E0 root. Only Python's standard library is needed.
"""
import json
from pathlib import Path

OP = dict(ADD=1, MUL=2, SUB=3, MOD=6, LT=16, GT=17, EQ=20, ISZERO=21, AND=22,
          OR=23, XOR=24, SHL=27, SHR=28, CALLVALUE=52, CALLDATALOAD=53,
          CALLDATASIZE=54, CALLDATACOPY=55, RETURNDATASIZE=61,
          POP=80, MLOAD=81, MSTORE=82, MSTORE8=83, JUMP=86, JUMPI=87, GAS=90,
          JUMPDEST=91, RETURN=243, STATICCALL=250, REVERT=253)
for i in range(1, 17):
    OP[f'DUP{i}'] = 127 + i
    OP[f'SWAP{i}'] = 143 + i

class Emitter:
    def __init__(self):
        self.buf = bytearray()
        self.address_bytes = set()
        self.labels, self.patches, self.zones = {}, [], {}

    def push(self, n, size=None):
        assert 0 <= n < 2**256
        width = (n.bit_length()+7)//8 if size is None else size
        self.buf += bytes([0x5f + width]) + n.to_bytes(width, 'big')

    def __call__(self, *xs):
        for x in xs:
            if type(x) == int:
                self.push(x)
            else:
                for s in x.split():
                    if s.startswith('@'):
                        self.patches.append((len(self.buf)+1, s[1:]))
                        self.push(0, 2)
                    else:
                        self.buf.append(OP[s])

    def adrs(self, *xs):
        # Attribution marker only. Includes direct address composition and stores,
        # excludes index extraction, child placement and path traversal.
        pos=len(self.buf)
        self(*xs)
        self.address_bytes.update(range(pos,len(self.buf)))

    def label(self, name):
        assert name not in self.labels
        self.labels[name] = len(self.buf)
        self('JUMPDEST')

    def zone(self, name):
        self.zones[len(self.buf)] = name

    def finish(self):
        for pos, name in self.patches:
            self.buf[pos:pos+2] = self.labels[name].to_bytes(2, 'big')
        assert len(self.buf) <= 24576
        return bytes(self.buf)

# During ABI decoding use 0..255 for offsets/lengths. H_msg starts at 256.
# Afterwards use [0,118) for F/H and [128,774) for T, with disjoint prefixes.
# [800,1088) stores persistent words. 16-byte nodes are always left aligned.
SIG, ROOT, TREE, LEAF, DIG, LAYER, CUR, I, BASE = range(800, 1088, 32)
MASK = 1 << 32
STRIDE = 20

def front(e):
    e.zone('ABI')
    e('CALLVALUE @fail JUMPI',132,'CALLDATASIZE LT @fail JUMPI',
      0,'CALLDATALOAD',224,'SHR',0x3187b2d4,'EQ ISZERO @fail JUMPI')
    # Four dynamic bytes arguments, including the solc 0.8.28 uint64 bounds.
    # Check all tails before reporting any typed length error as false.
    for i in range(4):
        e(4+32*i,'CALLDATALOAD',2**64-1,'DUP2 GT @fail JUMPI',
          36,'ADD CALLDATASIZE DUP2 GT @fail JUMPI',
          'DUP1',64*i,'MSTORE',32,'SWAP1 SUB CALLDATALOAD',
          2**64-1,'DUP2 GT @fail JUMPI','DUP1',64*i+32,'MSTORE',
          64*i,'MLOAD ADD CALLDATASIZE LT @fail JUMPI')
    e(32,'MLOAD',32,'EQ ISZERO @no JUMPI',224,'MLOAD',7856,
      'EQ ISZERO @no JUMPI',255,96,'MLOAD GT @no JUMPI')
    e.zone('H_msg')
    # R[16] || PK[32] || 00 || ctxlen || ctx || m, then R || seed || inner || 00000000.
    e(192,'MLOAD CALLDATALOAD',256,'MSTORE',0,'MLOAD CALLDATALOAD',272,'MSTORE',
      0,304,'MSTORE8',96,'MLOAD',305,'MSTORE8',
      96,'MLOAD',64,'MLOAD',306,'CALLDATACOPY',
      160,'MLOAD',128,'MLOAD',306,96,'MLOAD ADD CALLDATACOPY')
    e(32,288,50,96,'MLOAD ADD',160,'MLOAD ADD',256,2,
      'GAS STATICCALL RETURNDATASIZE',32,'EQ AND ISZERO @herr JUMPI')
    e(0,320,'MSTORE',32,256,68,256,2,
      'GAS STATICCALL RETURNDATASIZE',32,'EQ AND ISZERO @herr JUMPI')
    e.zone('setup')
    e(256,'MLOAD DUP1',DIG,'MSTORE DUP1',32,'SHR',2**54-1,'AND',TREE,
      'MSTORE',16,'SHR',511,'AND',LEAF,'MSTORE')
    e(192,'MLOAD DUP1',SIG,'MSTORE',16,'ADD',CUR,'MSTORE',
      0,'MLOAD DUP1',16,'ADD CALLDATALOAD',128,'SHR',ROOT,'MSTORE',
      'CALLDATALOAD DUP1',0,'MSTORE',128,'MSTORE')
    # The ABI/message scratch contains arbitrary bytes. Zero both prefix paddings.
    for p in (0,128):
        e(0,p+16,'MSTORE',0,p+48,'MSTORE')
    e.adrs(TREE,'MLOAD',104,'SHL',LEAF,'MLOAD',64,'SHL OR',3<<96,'OR',BASE,'MSTORE')
    e(0,I,'MSTORE',MASK)

def checked(e):
    # Stack ... ok outSize outPos inSize inPos. Keep exactly bit 32 iff every
    # call succeeded with exactly 32 return bytes. SHL by >=256 also gives 0.
    e(2,'GAS STATICCALL RETURNDATASIZE SHL AND')

def path_hash(e, n, initial=False, last=False):
    # Stack: pos base idx ok. Route 16 output bytes directly into the appropriate
    # child slot for the NEXT hash, without ever copying the 16 unused digest bytes.
    e(16)
    if last:
        if n == 12:
            e(I,'MLOAD',4,'SHL',214,'ADD')
        else:
            e(86)
    else:
        e('DUP3',4,'SHL',16,'AND',86,'ADD')
    if initial and n==9:
        e(646,128)
    else:
        e(102 if initial else 118,0)
    checked(e)

def path(e, n):
    # pos points at SK_i for FORS and at the first auth node for XMSS.
    path_hash(e,n,initial=True)
    for j in range(1,n+1):
        off = 16*(j if n==12 else j-1)
        e(16,'DUP5',off,'ADD DUP4',4,'SHL',16,'AND',102,'SUB CALLDATACOPY',
          'SWAP1',1,'SHR SWAP1')
        e.adrs('DUP2 DUP4 OR',j<<32,'OR',54,'MSTORE')
        path_hash(e,n,last=j==n)
    e('SWAP3 POP POP POP')  # only ok remains

def fors(e):
    e.zone('FORS')
    e.label('fors')
    # Stack after preparation: pos base globalIndex ok
    e(CUR,'MLOAD SWAP1',BASE,'MLOAD SWAP1',DIG,'MLOAD',
      I,'MLOAD',12,'MUL',244,'SUB SHR',4095,'AND',I,'MLOAD',12,'SHL OR SWAP1')
    e.adrs('DUP2 DUP4 OR',54,'MSTORE')
    e('DUP4 CALLDATALOAD',86,'MSTORE')
    path(e,12)
    e(CUR,'MLOAD',208,'ADD',CUR,'MSTORE',I,'MLOAD',1,
      'ADD DUP1',I,'MSTORE',14,'EQ ISZERO @fors JUMPI')
    e.adrs(BASE,'MLOAD',7<<96,'XOR',182,'MSTORE')
    e(16,86,310,128)
    checked(e)     # FORS_TREE type 3 XOR 7 = FORS_ROOTS type 4
    e(0,LAYER,'MSTORE')

def steps(e,name):
    # Exactly 20 bytes per suffix entry. All 16 computed targets are JUMPDESTs.
    # Digit 15 jumps directly to the exit. Keep PUSH1 0 for j=0.
    start = len(e.buf)
    for j in range(15):
        e.label(name if j==0 else name+'_'+str(j))
        e.address_bytes.add(len(e.buf))
        e.push(j,1)
        e.adrs(85,'MSTORE8')
        e(16,86,102,0)
        checked(e)
        assert len(e.buf)==start+STRIDE*(j+1)
    e.label(name+'_15')

def wots(e, shared):
    e.zone('WOTS setup')
    e.label('layer')
    # Address at 54 occupies the final ten padding bytes (zero) and ADRSc.
    e.adrs(LAYER,'MLOAD',168,'SHL',TREE,'MLOAD',104,'SHL OR DUP1',
      2<<96,'OR',BASE,'MSTORE',LEAF,'MLOAD',64,'SHL OR DUP1',
      54,'MSTORE',1<<96,'OR',182,'MSTORE')
    # Nibble sum: two lanes, each <=240, each exactly reduced modulo 255.
    m = int('0f'*16,16)
    e(86,'MLOAD',128,'SHR DUP1',m,'AND',255,'SWAP1 MOD DUP2',
      4,'SHR',m,'AND',255,'SWAP1 MOD ADD',480,'SUB SWAP1',12,'SHL OR')
    e(CUR,'MLOAD SWAP2')  # pos digits ok
    e.zone('WOTS chains')
    for i in range(35):
        e.adrs(i,81,'MSTORE8')
        e('DUP3',16*i,'ADD CALLDATALOAD',86,'MSTORE')
        if shared:
            e('@back'+str(i),'SWAP1 DUP3')
        else:
            e('DUP2')
        name = 'steps' if shared else 'steps'+str(i)
        e(136-4*i,'SHR',15,'AND',STRIDE,'MUL','@'+name,'ADD JUMP')
        if shared:
            e.label('back'+str(i))
        else:
            steps(e,name)
        # Ascending stores overwrite the ignored tail of the preceding node.
        e(86,'MLOAD',214+16*i,'MSTORE')
    e('SWAP1 POP SWAP1',560,'ADD SWAP1',BASE,'MLOAD SWAP1',LEAF,'MLOAD SWAP1')
    # Stack: first auth position, TREE address prefix, leaf index, status mask.

def build(shared):
    e = Emitter()
    front(e)
    fors(e)
    wots(e,shared)
    e.zone('XMSS')
    path(e,9)
    e(TREE,'MLOAD DUP1',511,'AND',LEAF,'MSTORE',9,'SHR',TREE,'MSTORE',
      CUR,'MLOAD',704,'ADD',CUR,'MSTORE',LAYER,'MLOAD',1,'ADD DUP1',
      LAYER,'MSTORE',7,'EQ ISZERO @layer JUMPI')
    e.zone('return')
    e('ISZERO @fail JUMPI',86,'MLOAD',128,'SHR',ROOT,'MLOAD EQ',0,'MSTORE',32,0,'RETURN')
    e.label('no')
    e(0,0,'MSTORE',32,0,'RETURN')
    e.label('fail')
    e(0,0,'REVERT')
    e.label('herr')
    e(0xdd5cab3e,0,'MSTORE',4,28,'REVERT')
    if shared:
        e.zone('WOTS steps')
        steps(e,'steps')
        e('SWAP1 JUMP')
    return e.finish(), e

if __name__ == '__main__':
    out=Path('build')
    out.mkdir(exist_ok=True)
    for shared, name in [(False,'E0Wide'),(True,'E0Compact')]:
        b, e = build(shared)
        # A 10-byte constructor for local tooling. No network interaction.
        init=b'\x61'+len(b).to_bytes(2,'big')+bytes.fromhex('80600a5f395ff3')+b
        (out/(name+'.init.hex')).write_text('0x'+init.hex()+'\n')
        (out/(name+'.runtime.hex')).write_text('0x'+b.hex()+'\n')
        (out/(name+'.map.json')).write_text(json.dumps(dict(zones=e.zones,labels=e.labels),indent=2)+'\n')
        print(name,len(b),'bytes')
