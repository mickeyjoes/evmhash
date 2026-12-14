"""Verify and extract the pinned input into a clean work directory."""
import hashlib, json, sys, zipfile
from pathlib import Path, PurePosixPath

if not __debug__:
    raise RuntimeError('Use normal Python, without -O')
root = Path(__file__).resolve().parent.parent
work = Path(sys.argv[1]).resolve()
zpath = root / 'inputs/CRYPTOOPS_EVMHASH_E0.zip'
expected = 'efac18ba80a930579714e052ca098ca41fc7802d46a924330cf7467aa98ebd04'
assert hashlib.sha256(zpath.read_bytes()).hexdigest() == expected
base = 'CRYPTOOPS_EVMHASH_E0/'
with zipfile.ZipFile(zpath) as z:
    names = z.namelist()
    assert len(names) == len(set(names)) == 152 and z.testzip() is None
    assert all(n.startswith(base) and '..' not in PurePosixPath(n).parts for n in names)
    lines = z.read(base+'SHA256SUMS').decode().splitlines()
    sums = {base+x[66:]: x[:64] for x in lines}
    assert len(sums) == len(lines) == 151 and set(sums) == set(names)-{base+'SHA256SUMS'}
    for name, h in sums.items():
        assert hashlib.sha256(z.read(name)).hexdigest() == h, name
    assert not (work/base).exists(), 'Select a clean output directory'
    z.extractall(work)
e0 = work/base
pairs = []
for obj in json.loads((root/'inputs/source-ledger.json').read_text())['objects']:
    name = obj['e0_path']
    if not name or name.startswith('node_modules/'):
        continue
    d = (e0 / name).read_bytes()
    assert hashlib.sha1(b'blob %d\0'%len(d)+d).hexdigest() == obj['git_blob'], name
    pairs.append(name)
for p in (root/'implementation/build').glob('E0Compact.*'):
    assert p.read_bytes() == (e0/'build'/p.name).read_bytes()
for name in ['assemble.py','IE0.sol']:
    assert (root/'implementation'/name).read_bytes() == (e0/'src'/name).read_bytes()
print(f'E0 {expected} | CRC 152/152 | SHA-256 151/151 | full coverage except SHA256SUMS')
print(f'{len(pairs)} archive-to-GitHub blob comparisons passed. Compact files byte-identical.')
