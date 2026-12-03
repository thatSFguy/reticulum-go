"""Feed a Go-built split Resource into a REAL upstream receiver Link.

Driven by TestUpstreamReceivesGoSplitResource (rns, -tags interop_python).
Reads JSON on stdin:

    {"key_hex": <64-byte link key>,
     "segments": [{"adv_hex": <ADV plaintext>, "parts_hex": [...]}, ...]}

and writes JSON on stdout describing what upstream made of each segment
(status, app_flag, split, total_size, i/l, the PRF it sent) and the sha256
of the body it reassembled.

Harness as in the spec repo's tools/verify_resource_wire.py: an upstream
initiator/responder Link pair activated over a stubbed
RNS.Transport.outbound. Both ends are then re-keyed to the Go side's key so
the Go-encrypted ADV and parts decrypt. The ADV is sent as a packet from
the upstream initiator (which encrypts it with that key), and the parts are
pushed straight after it: each segment is at most WINDOW (4) parts, so the
receiver's first REQ already covers all of them.
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time

import RNS
from RNS.Cryptography.Token import Token
from RNS.Link import Link

CTX_RESOURCE, CTX_ADV, CTX_PRF = 0x01, 0x02, 0x05
LRPROOF, LRRTT = 0xFF, 0xFE


class Wire:
    def __init__(self):
        self.lock = threading.Lock()
        self.queue = []

    def outbound(self, packet):
        with self.lock:
            self.queue.append(packet)
        return True

    def pop_all(self):
        with self.lock:
            q, self.queue = self.queue, []
        return q


WIRE = Wire()


def reparse(packet):
    p = RNS.Packet(None, packet.raw)
    if not p.unpack():
        raise RuntimeError("packet does not re-parse")
    return p


def link_pair():
    T = RNS.Transport
    bob_id = RNS.Identity()
    bob_in = RNS.Destination(bob_id, RNS.Destination.IN, RNS.Destination.SINGLE, "go_split_interop", "rx")
    bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "go_split_interop", "rx")
    WIRE.pop_all()
    T.ALWAYS_STAMP_LRS = False
    T.LR_STAMPS_ENFORCED = False
    init = Link(destination=bob_out)
    deadline = time.time() + 10
    lr = None
    while lr is None and time.time() < deadline:
        for p in WIRE.pop_all():
            if p.packet_type == RNS.Packet.LINKREQUEST:
                lr = p
        time.sleep(0.01)
    inbound = reparse(lr)
    inbound.destination = bob_in
    resp = Link.validate_request(bob_in, inbound.data, inbound)
    proof = [p for p in WIRE.pop_all() if p.context == LRPROOF]
    init.validate_proof(reparse(proof[0]))
    rtt = [p for p in WIRE.pop_all() if p.context == LRRTT]
    resp.receive(reparse(rtt[0]))
    if init.status != Link.ACTIVE or resp.status != Link.ACTIVE:
        raise RuntimeError("link pair did not activate")
    return init, resp


def deliver(init, resp, pkt):
    pkt.pack()
    p = reparse(pkt)
    p.link = resp
    resp.receive(p)


def main():
    req = json.load(sys.stdin)
    key = bytes.fromhex(req["key_hex"])
    cfg_dir = tempfile.mkdtemp(prefix="go-split-interop-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    RNS.Reticulum(configdir=cfg_dir, loglevel=0)
    RNS.Transport.outbound = staticmethod(WIRE.outbound)
    out = {"rns_version": RNS.__version__, "segments": []}
    try:
        init, resp = link_pair()
        for lk in (init, resp):
            lk.derived_key = key
            lk.token = Token(key)

        done = {}
        resp.set_resource_strategy(Link.ACCEPT_ALL)

        def concluded(r):
            if r.status == RNS.Resource.COMPLETE and hasattr(r.data, "read"):
                done["sha256"] = hashlib.sha256(r.data.read()).hexdigest()
            done["status"] = r.status
        resp.set_resource_concluded_callback(concluded)

        started = []
        resp.set_resource_started_callback(lambda r: started.append(r))

        for seg in req["segments"]:
            WIRE.pop_all()
            before = len(started)
            deliver(init, resp, RNS.Packet(init, bytes.fromhex(seg["adv_hex"]), context=RNS.Packet.RESOURCE_ADV))
            if len(started) != before + 1:
                out["segments"].append({"accepted": False})
                break
            r = started[-1]
            for ph in seg["parts_hex"]:
                deliver(init, resp, RNS.Packet(init, bytes.fromhex(ph), context=RNS.Packet.RESOURCE))
            deadline = time.time() + 10
            prf = None
            while prf is None and time.time() < deadline:
                for p in WIRE.pop_all():
                    if p.context == CTX_PRF:
                        prf = p.data
                time.sleep(0.01)
            out["segments"].append({
                "accepted": True,
                "status": r.status,
                "app_flag": bool(r.app_flag),
                "split": bool(r.split),
                "total_size": r.total_size,
                "segment_index": r.segment_index,
                "total_segments": r.total_segments,
                "prf_hex": prf.hex() if prf else None,
            })
        deadline = time.time() + 5
        while "status" not in done and time.time() < deadline:
            time.sleep(0.01)
        out["final_status"] = done.get("status")
        out["final_sha256"] = done.get("sha256")
        json.dump(out, sys.stdout)
        sys.stdout.write("\n")
        # Flush BEFORE exit_handler: upstream's exit handler ends the
        # process, so anything printed after it is lost.
        sys.stdout.flush()
    finally:
        shutil.rmtree(cfg_dir, ignore_errors=True)
        try:
            RNS.Reticulum.exit_handler()
        except Exception:
            pass


if __name__ == "__main__":
    main()
