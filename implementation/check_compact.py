"""Regenerate Compact in memory and compare every distribution form."""
import hashlib,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
from assemble import build

if not __debug__:
    raise RuntimeError('Run without -O')
out=Path(__file__).resolve().parent/'build'
code,meta=build(True)
assert len(code)==3905
assert hashlib.sha256(code).hexdigest()=='cdb18f2c0267c29eec31e4d2c688e7199e139721cac31e44620d211a7cfbdf8b'
assert (out/'E0Compact.bin').read_bytes()==code
assert (out/'E0Compact.runtime.hex').read_text().strip()=='0x'+code.hex()
constructor=bytes.fromhex('61')+len(code).to_bytes(2,'big')+bytes.fromhex('80600a5f395ff3')
assert (out/'E0Compact.init.hex').read_text().strip()=='0x'+(constructor+code).hex()
assert json.loads((out/'E0Compact.map.json').read_text())==dict(zones={str(k):v for k,v in meta.zones.items()},labels=meta.labels)
print('PASS | Compact 3905 bytes | constructor, runtime, jump labels and phase map')
