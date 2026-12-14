"""Render the benchmark CSV and check the publication figures against measured files."""
import csv, json, sys
from pathlib import Path
from reference import verify, fingerprint
root=Path(__file__).resolve().parent.parent
ev=root/'evidence'
def load(name): return json.loads((ev/name).read_text())
ref=load('independent.json')
for name in ('openssl-message-32','fresh-546','op-rotation-cap'):
    item=json.loads((root/'inputs'/(name+'.json')).read_text())
    d=ref['selected_and_additional'][name]
    assert all(item[k]==v for k,v in d.items())
    parts=[bytes.fromhex(item[k][2:]) for k in ['pk','ctx','message','sig']]
    ok,preimages,cs,ws=verify(*parts)
    assert ok is True and fingerprint(preimages)==item['sha_input_stream']
    assert len(set(preimages))==item['distinct_SHA_inputs']
    assert cs==item['checksums'] and ws==item['per_layer']
test=load('ethereumjs-frames.json')['transactions']
ctrl=load('ethereumjs-controls.json')
ops=load('ethereumjs-wallet.json')['operations']
trace=load('trace.json')
assert len(test)+len(ctrl)==62 and len(ops)==8
assert sum(x['matched_SHA_inputs'] for x in test+ctrl+ops if x.get('result')!='AA23 reverted')==124500
assert sum(1 for x in ops if x['result']=='AA23 reverted' and x['verifier_forwarded']==484513)==4
assert {x['name']:x['plus_4000'] for x in ops if x['id']=='op-empty-large'}=={'E0Wide':608317,'E0Compact':612727}
assert len(load('boundaries.json')['abi'])==29 and len(load('boundaries.json')['precompile_failure'])==16
assert all(x['matched_transcript_sha256']==ref['selected_and_additional']['openssl-message-32']['sha_input_stream'] for x in trace.values())
r0=ref['fresh_statistics']['glaux']
builds={'glaux':'GlauxSlhVerifier','fast':'FastAdapter','compact':'E0Compact','wide':'E0Wide'}
with open(sys.argv[1],'w',newline='') as f:
    wr=csv.writer(f,lineterminator='\n')
    wr.writerow('build runtime_bytes runtime_keccak256 fixture_frame fixture_tx frame_reduction_vs_glaux_pct frame_reduction_vs_fast_pct tx_reduction_vs_glaux_pct sample_n sample_min sample_mean sample_median sample_p95_nearest_rank sample_max sample_frame_reduction_vs_glaux_pct sample_frame_reduction_vs_fast_pct sample_tx_mean'.split())
    for k,name in builds.items():
        r=ref['fresh_statistics'][k]
        match=[x for x in test if x['id']=='openssl-message-32' and x['name']==name]
        assert {x['fork'] for x in match}=={'prague','osaka'}
        assert all(x['frame']==r['frame']==trace[name]['frame'] and x['total']==r['sample_tx'] for x in match)
        def pct(v):return f'{v*100:.5f}'
        def saved(metric,base): return pct(r[metric][base]) if k in ('wide','compact') or base=='glaux' else ''
        wr.writerow([name,trace[name]['runtime_bytes'],trace[name]['keccak'],r['frame'],r['sample_tx'],
                     saved('fixture_saving','glaux'),saved('fixture_saving','fast'),pct(1-r['sample_tx']/r0['sample_tx']),
                     r['n'],r['min'],r['mean'],r['median'],r['p95'],r['max'],
                     saved('mean_saving','glaux'),saved('mean_saving','fast'),r['mean_tx']])
print('PASS | 62 standalone VM transactions and 8 EntryPoint runs | benchmark CSV')
