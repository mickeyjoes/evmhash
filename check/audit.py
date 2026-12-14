"""E1 offline reconciliation. Inputs are public fixtures. No chain connection."""
from collections import Counter
import csv, hashlib, json, math, statistics, subprocess, sys, tempfile
from pathlib import Path
from reference import verify, u, fingerprint
from statics import static_counts, law, frame, price, q

if not __debug__:
    raise RuntimeError('Remove -O')
root = Path(__file__).resolve().parent.parent
e0 = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
out.mkdir(exist_ok=True,parents=True)
def unhex(s):
    assert s.startswith('0x')
    return bytes.fromhex(s[2:])
def read(p):
    return json.loads(p.read_text())
def rows(p):
    return [json.loads(s) for s in p.read_text().splitlines()]
def put(p,obj):
    (out/p).write_text(json.dumps(obj,indent=2)+'\n')
def h(b):
    return hashlib.sha256(b).hexdigest()
def fields(v):
    return tuple(unhex(v[k]) for k in ('pk','ctx','message','sig'))
def encode(parts):
    heads, tails = bytearray(),bytearray()
    for x in parts:
        heads+=u(128+len(tails),32)
        tails+=u(len(x),32)+x+bytes(-len(x)%32)
    return bytes.fromhex('3187b2d4')+heads+tails
def fees(data,gas):
    t = 4*len(data)-3*data.count(0)
    return max(21000+4*t+gas,21000+10*t)
def openssl_sign(sk,pk,ctx,msg):
    # NIST algorithm identifier for the public sample. No user keys.
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p/'sample.der').write_bytes(bytes.fromhex('3052020100300b06096086480165030403140440')+sk)
        (p/'public.der').write_bytes(bytes.fromhex('3030300b0609608648016503040314032100')+pk)
        (p/'msg').write_bytes(msg)
        common=['openssl','pkeyutl','-rawin','-keyform','DER','-in','msg']
        if ctx: common+=['-pkeyopt','hexcontext-string:'+ctx.hex()]
        subprocess.run(common+['-sign','-inkey','sample.der','-pkeyopt','deterministic:1','-out','sig'],cwd=p,check=True)
        subprocess.run(common+['-verify','-inkey','public.der','-pubin','-sigfile','sig'],cwd=p,check=True,stdout=subprocess.PIPE)
        return (p/'sig').read_bytes()

quick=(len(sys.argv)==4 and sys.argv[3]=='quick')
source=read(root/'inputs/source-ledger.json')
for o in source['objects']:
    key=o['e0_path']
    if not quick and key and key.startswith('node_modules/'):
        d=(e0/key).read_bytes()
        assert hashlib.sha1(b'blob %d\0'%len(d)+d).hexdigest()==o['git_blob'],key
corpus=e0/'upstream/bench/corpus'
frozen=rows(corpus/'pure-empty.jsonl')+rows(corpus/'pure-context.jsonl')+rows(corpus/'domain-negatives.jsonl')+rows(corpus/'malformed.jsonl')
extension=rows(e0/'fixtures/pure-context-extended.jsonl')
old=rows(corpus/'pure-context.jsonl')
assert extension[:len(old)]==old and len(extension)==len(old)+34
extra=extension[len(old):]
fresh=rows(e0/'build/samples.jsonl')
tail=read(e0/'fixtures/tail-546.jsonl')
allrows=frozen+extra+fresh+[tail]
assert (len(frozen),len(fresh),len(allrows))==(106,128,269)
assert len(set(v['id'] for v in allrows))==269
base=rows(root/'evidence/baseline/reports/conformance.jsonl')
assert len(base)==954 and all(v['match'] for v in base)
assert len({(v['id'],v['profile'],v['transport']) for v in base})==954
assert set(v['id'] for v in base)==set(v['id'] for v in frozen)
forks=[]
for fork in ('prague','osaka'):
    log=(root/'evidence'/(fork+'.log')).read_text()
    assert ('FORK '+fork) in log and '7 tests passed, 0 failed' in log
    arr=[line.split() for line in log.splitlines() if line.strip().startswith('E0 ')]
    data={a[1]:a[2:] for a in arr}
    assert len(data)==len(arr)==269
    forks.append(data)
assert forks[0]==forks[1]
with open(root/'evidence/rows.csv') as f:
    gas={r['id']:r for r in csv.DictReader(f)}
assert len(gas)==269
# E1 reference hashes and comparison with two fresh sets of Forge frame records.
codes={n: static_counts(e0,n) for n in ('E0Compact','E0Wide')}
sigcounts=Counter()
checks={}
samples=[]
transcripts=[]
def probe(tag,parts,expected,saved=None):
    pk,ctx,msg,sig=parts
    ok,trace,cs,ws=verify(*parts)
    assert ok is expected, tag
    b=encode(parts)
    W=sum(ws)
    S=sum(price(len(x)) for x in trace)
    f={'id':tag,'valid':ok,'context_bytes':len(ctx),'message_bytes':len(msg),'calldata_sha256':h(b),
       'sha_input_stream':fingerprint(trace),'sha_calls':len(trace),'W':W,'sha_cost':S}
    if trace:
        assert all(w==45+15*(c//16+c//256) for w,c in zip(ws,cs))
        assert len(trace)==W+255 and S==108*len(trace)+1476+12*(q(50+len(ctx)+len(msg))-3)
        assert sum((len(x)+72)//64 for x in trace)==574+2*W+(59+len(ctx)+len(msg)+63)//64
        for key in ('Compact','Wide'):
            f[key.lower()]=frame(codes['E0'+key]['base'],W,len(msg),len(ctx))
    else:
        assert not ok
        f['compact']=f['wide']=668 if len(pk)!=32 else 696 if len(sig)!=7856 else 721
    if saved:
        verdict,g,w,c,a,d=forks[0][tag]
        assert verdict==str(int(ok)) and d=='0x'+h(b)
        assert [int(saved[k]) for k in ['glaux','wide','compact','fast']]==list(map(int,[g,w,c,a]))
        assert saved['valid']==str(ok)
        assert all(int(saved[k])==f[k] for k in ['wide','compact','sha_cost','sha_calls','W'])
        assert saved['C_by_layer']==' '.join(map(str,cs)) and saved['W_by_layer']==' '.join(map(str,ws))
        assert int(saved['warm_cost'])==100*len(trace)
        assert all(fees(b,int(saved[k]))==int(saved[k+'_tx']) for k in ['glaux','wide','compact','fast'])
        transcripts.append(f.copy())
        sigcounts['valid' if ok else 'hashed_negative' if trace else 'length_reject']+=1
    if saved is None or tag in ('openssl-message-32','fresh-546','context-256-extended'):
        f.update(checksums=cs,per_layer=ws,distinct_SHA_inputs=len(set(trace)),
                 warm=100*len(trace),sha_plus_warm=S+100*len(trace),with_stack=S+110*len(trace))
        checks[tag]=f.copy()
        samples.append(dict(**f,**{k:'0x'+x.hex() for k,x in zip(['pk','ctx','message','sig'],parts)}))
        if saved:
            samples[-1].update(glaux=int(saved['glaux']),fast=int(saved['fast']))
        # The independent VM checks every byte of every SHA input for these rows.
        with open(out/(tag+'.stream'),'wb') as ff:
            for arg in trace: ff.write(u(len(arg),4)+arg)
    return f
for v in allrows:
    probe(v['id'],fields(v),v['expected'],gas[v['id']])
assert sigcounts=={'valid':156,'hashed_negative':86,'length_reject':27}
assert checks['fresh-546']['sha_plus_warm']==497556
assert checks['fresh-546']['distinct_SHA_inputs']==2385
assert checks['openssl-message-32']['sha_input_stream']==read(root/'evidence/trace.json')['E0Compact']['matched_transcript_sha256']
with open(out/'transcripts.csv','w',newline='') as f:
    writer=csv.DictWriter(f,fieldnames=transcripts[0].keys(),lineterminator='\n')
    writer.writeheader()
    writer.writerows(transcripts)
def inventory(arr):
    return dict(rows=len(arr),distinct_ABI=len({encode(fields(v)) for v in arr}),positive=sum(v['expected'] for v in arr),
                min_message=min(len(fields(v)[2]) for v in arr),max_message=max(len(fields(v)[2]) for v in arr))
counts={k:inventory(arr) for k,arr in [('original',frozen),('extension',extra),('combined',frozen+extra),('sequential',fresh),('all',allrows)]}
# Confirm all 14 Pure ACVP verification cases are present unaltered.
acvp=lambda group:read(corpus/'acvp'/(group+'.json'))['vectors']
def nist_parts(v):
    return tuple(unhex(v[k]) for k in ['pk','context','message','signature'])
pure=acvp('sigver-tg19')
observed={(fields(v),v['expected']) for v in frozen}
assert len(pure)==14 and all((nist_parts(x),x['testPassed']) in observed for x in pure)
if quick:
    ref=read(root/'evidence/independent.json')
    assert ref['static_counts']==codes and ref['distribution']==law(e0)
    assert ref['corpus']==counts and ref['outcomes']==dict(sigcounts)
    assert (out/'transcripts.csv').read_bytes()==(root/'evidence/transcripts.csv').read_bytes()
    print('PASS | E1 disassembly, integer distributions, ABI encoding, 269 reference transcripts and recorded frames')
    sys.exit(0)
# Positive controls from the separate deterministic and randomized generation groups.
for g in ['siggen-tg19','siggen-tg55']:
    for x in acvp(g):
        assert x['expectedPure'] is True
        probe(x['id'],nist_parts(x),True)
keys=acvp('keygen-tg01')
def synthetic(idx,c,m):
    k=keys[idx]
    sk,pk=unhex(k['sk']),unhex(k['pk'])
    ctx=hashlib.shake_256(b'E1 context'+bytes([idx])).digest(c)
    msg=hashlib.shake_256(b'E1 message'+bytes([idx])).digest(m)
    sig=openssl_sign(sk,pk,ctx,msg)
    probe('E1-'+str(idx),(pk,ctx,msg,sig),True)
    bad=msg[:-1]+bytes([msg[-1]^1])
    probe('E1-'+str(idx)+'-changed',(pk,ctx,bad,sig),False)
# Cross the 64-byte inner-input tariff and 1088-byte memory high-water boundary.
for idx,(c,m) in enumerate([(0,14),(1,14),(255,527),(255,528),(33,65536)],1):
    synthetic(idx,c,m)
# Sign the exact E0 operation hashes. Ethers reconstructs them from scratch in evm.mjs.
account=read(root/'evidence/account.json')
for shape in ['empty','rotation']:
    row=account['aa_'+shape]
    for label,hx in [('large',row['hash']),('cap',row['capped_E0Wide']['digest'])]:
        k=keys[0]
        sk,pk=unhex(k['sk']),unhex(k['pk'])
        digest=bytes.fromhex(hx)
        sig=openssl_sign(sk,pk,b'',digest)
        probe('op-'+shape+'-'+label,(pk,b'',digest,sig),True)
stats={}
for name in ['glaux','fast','compact','wide']:
    a=sorted(int(gas[x['id']][name]) for x in fresh)
    b=sorted(int(gas[x['id']][name+'_tx']) for x in fresh)
    sample=int(gas['openssl-message-32'][name])
    stats[name]=dict(frame=sample,n=len(a),min=a[0],mean=statistics.mean(a),
        median=statistics.median(a),p95=a[math.ceil(.95*len(a))-1],max=a[-1],mean_tx=statistics.mean(b),
        sample_tx=int(gas['openssl-message-32'][name+'_tx']),
        fixture_saving={base:1-sample/int(gas['openssl-message-32'][base]) for base in ['glaux','fast']},
        mean_saving={base:1-sum(a)/sum(int(gas[x['id']][base]) for x in fresh) for base in ['glaux','fast']})
put('independent.json',dict(static_counts=codes,distribution=law(e0),corpus=counts,outcomes=dict(sigcounts),
    matched_original_comparisons=len(base),matched_verifier_executions=len(forks[0])*8,matched_ACVP_sigVer_tg19=len(pure),
    fresh_statistics=stats,selected_and_additional=checks))
put('cases.json',samples)
print('PASS | 954 original results, 269 Pure verdicts, 2152 four-build frame records, 14 Pure sigVer matches')
print('PASS | 14 Pure sigGen checks, five new positive/negative pairs, four operation signatures')
print('PASS | bytecode counts, exact multiplicities, gas equations, ABI hashes and transaction accounting')
