#!/usr/bin/env python3
"""Validate Go-built announces with upstream RNS (SPEC §4.5, §4.7).

Reads a JSON list on stdin of
  {"wire_hex", "dest_hash_hex", "app_data_hex", "link_cost", "expect"}
and runs each through RNS.Identity.validate_announce with RNS 1.6.2's
defaults (STAMPS_ENFORCED on), the way a receiving node would. "expect"
is True (must validate, with the trailer stripped and lr_cost recalled)
or the string upstream must signal ("no_stamp" / "invalid_stamp").
Prints a JSON list of failures; empty means all passed.

Used by rns/announce_stamp_interop_test.go (-tags interop_python).
"""
import json, os, sys, tempfile

import RNS


def main():
    cases = json.load(sys.stdin)
    cfg = tempfile.mkdtemp(prefix="rnsgo-announce-")
    with open(os.path.join(cfg, "config"), "w") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    RNS.Reticulum(configdir=cfg, loglevel=0)
    T = RNS.Transport
    failures = []
    if not (T.STAMPS_ENABLED and T.STAMPS_ENFORCED):
        failures.append("upstream is not enforcing announce stamps")
    for i, c in enumerate(cases):
        raw = bytes.fromhex(c["wire_hex"])
        dst = bytes.fromhex(c["dest_hash_hex"])
        RNS.Identity.known_destinations.pop(dst, None)
        RNS.Identity._reset_validation_caches()
        p = RNS.Packet(None, raw)
        p.unpack()
        r = RNS.Identity.validate_announce(p, signal_stamp=True)
        want = c["expect"]
        if r != want:
            failures.append(f"case {i}: validate_announce = {r!r}, want {want!r}")
            continue
        if want is True:
            app = bytes.fromhex(c["app_data_hex"]) or None
            got = RNS.Identity.recall_app_data(dst)
            if got != app:
                failures.append(f"case {i}: recalled app_data {got!r}, want {app!r}")
            lc = RNS.Identity.recall_link_cost(dst)
            if lc != c["link_cost"]:
                failures.append(f"case {i}: recalled lr_cost {lc!r}, want {c['link_cost']!r}")
    print(json.dumps(failures))


if __name__ == "__main__":
    main()
