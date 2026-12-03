#!/usr/bin/env python3
"""Generate rns/testdata/stamps_upstream.json from upstream RNS.

Pins the SPEC §5.7.2 fixed-point stamp math (cost_to_fp, target_from_fp,
stamp_value, stamp_valid) and the §4.7 / §6.1.1 stamp forms so the Go port
in rns/stamps.go can be checked byte for byte.

Run in a throwaway venv:  pip install rns==1.6.2 lxmf==1.3.2
    python -I rns/testdata/gen_stamps_upstream.py > rns/testdata/stamps_upstream.json
"""
import hashlib, json, random, sys

import RNS
import RNS.Stamps as S

rng = random.Random(0x5EED)

# Every target from fp 0 to the cap, hashed in order: the Go side
# recomputes all 25601 and compares the digest.
h = hashlib.sha256()
for fp in range(0, RNS.Transport.STAMP_COST_CAP * S.COST_FP + 1):
    t = S.target_from_fp(fp)
    h.update(t.to_bytes(33, "big"))
targets_digest = h.hexdigest()

samples = []
for fp in [0, 1, 255, 256, 257, 3200, 3201, 4045, 5760, 6016, 6400, 6528, 12800, 25599, 25600]:
    samples.append({"fp": fp, "target": "%066x" % S.target_from_fp(fp)})

costs = []
for c in [0, 0.001, 0.5, 3.25, 12.5, 15.8, 19.5, 22.5, 23.2, 23.5, 25.0, 31.5, 99.999, 100, 150, -3]:
    costs.append({"cost": c, "fp": S.cost_to_fp(c)})

values = []
for i in range(800):
    wb = rng.randbytes(rng.choice([16, 32, 48, 90]))
    st = rng.randbytes(rng.choice([14, 32]))
    # Bias some digests toward many leading zeros by searching a little.
    if i % 3 == 0:
        for _ in range(4096):
            if S.stamp_value_legacy(wb, st) >= 8: break
            st = rng.randbytes(len(st))
    values.append({
        "workblock": wb.hex(), "stamp": st.hex(),
        "value_fp": S.cost_to_fp(S.stamp_value(wb, st)),
        "valid_12_5": S.stamp_valid(st, 12.5, wb),
        "valid_3_25": S.stamp_valid(st, 3.25, wb),
    })

json.dump({
    "generator": "rns/testdata/gen_stamps_upstream.py",
    "rns_version": RNS.__version__ if hasattr(RNS, "__version__") else __import__("importlib.metadata").metadata.version("rns"),
    "targets_digest_33be": targets_digest,
    "targets": samples,
    "costs": costs,
    "values": values,
}, sys.stdout, separators=(",", ":"))
print()
