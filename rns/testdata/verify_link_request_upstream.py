#!/usr/bin/env python3
"""Cross-check SPEC §6.1.1 link-request stamps against upstream RNS.

stdin JSON:
  {"responder_prv_hex", "app", "aspect", "link_cost" (float or null),
   "requests": [{"wire_hex", "expect"}]}

1. Builds the responder as an upstream IN destination with that identity
   and link cost, and runs each Go-built LINKREQUEST through
   Link.validate_request under RNS 1.6.2 defaults (LR_STAMPS_ENFORCED).
   "expect" says whether upstream must accept it.
2. Has upstream initiate links to the same destination with announced
   lr_cost 6 and with none (stamped at LR_COST), and returns those
   LINKREQUESTs for the Go side to validate.

Prints {"failures": [...], "upstream_requests": [{"wire_hex", "cost"}]}.
Used by rns/link_request_stamp_interop_test.go (-tags interop_python).
"""
import json, os, sys, tempfile, time

import RNS
from RNS.Link import Link


class Capture:
    def __init__(self):
        self.requests, self.real = [], RNS.Transport.outbound

    def __enter__(self):
        def fake(packet):
            if packet.packet_type == RNS.Packet.LINKREQUEST:
                self.requests.append(packet)
            return True
        RNS.Transport.outbound = staticmethod(fake)
        return self

    def __exit__(self, *a):
        RNS.Transport.outbound = self.real


def main():
    c = json.load(sys.stdin)
    cfg = tempfile.mkdtemp(prefix="rnsgo-lr-")
    with open(os.path.join(cfg, "config"), "w") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    RNS.Reticulum(configdir=cfg, loglevel=0)
    T = RNS.Transport
    failures = []
    if not T.LR_STAMPS_ENFORCED:
        failures.append("upstream is not enforcing link-request stamps")

    ident = RNS.Identity.from_bytes(bytes.fromhex(c["responder_prv_hex"]))
    owner = RNS.Destination(ident, RNS.Destination.IN, RNS.Destination.SINGLE, c["app"], c["aspect"])
    if c["link_cost"] is not None:
        owner.set_link_cost(c["link_cost"])

    for i, r in enumerate(c["requests"]):
        p = RNS.Packet(None, bytes.fromhex(r["wire_hex"]))
        p.unpack()
        p.destination = owner
        with Capture():
            link = Link.validate_request(owner, p.data, p)
        if (link is not None) != r["expect"]:
            failures.append(f"request {i}: upstream accepted={link is not None}, want {r['expect']}")

    out_dest = RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, c["app"], c["aspect"])
    upstream = []
    for cost in (6.0, None):
        RNS.Identity.remember(os.urandom(32), out_dest.hash, ident.get_public_key(), None, lr_cost=cost)
        with Capture() as cap:
            Link(destination=out_dest)
            deadline = time.time() + 60
            while not cap.requests and time.time() < deadline:
                time.sleep(0.05)
        if not cap.requests:
            failures.append(f"upstream emitted no LINKREQUEST for lr_cost {cost!r}")
            continue
        upstream.append({"wire_hex": cap.requests[0].raw.hex(), "cost": cost if cost is not None else T.LR_COST})
    print(json.dumps({"failures": failures, "upstream_requests": upstream}))


if __name__ == "__main__":
    main()
