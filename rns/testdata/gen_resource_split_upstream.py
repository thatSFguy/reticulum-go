"""Generate rns/testdata/resource_split_upstream.json from upstream RNS.

SPEC §10.4 / §10.11: a split (multi-segment) Resource advertises
`d = total size across ALL segments` on every segment, and sets the split
flag `s` (0x04) on every segment. This captures real upstream transfers so
the Go receiver is tested against bytes upstream actually emits.

Run with a venv holding the pinned upstream (rns==1.6.2):

    venv/bin/python -I rns/testdata/gen_resource_split_upstream.py \
        > rns/testdata/resource_split_upstream.json

Two transfers, both between a REAL upstream initiator/responder Link pair
(Link.validate_request; RNS.Transport.outbound stubbed so every packet is
captured, re-parsed from its raw bytes and fed to the other side's
Link.receive) — the harness of the spec repo's tools/verify_resource_wire.py:

  * "full": MAX_EFFICIENT_SIZE untouched, payload 2*MAX_EFFICIENT_SIZE+5000
    bytes -> 3 segments. Only the decrypted advertisement bodies are
    kept (the parts are ~2 MiB). With 3 segments `d` (~2 MiB) is past
    one segment's cap, which is what refused upstream before.
  * "small": Resource.MAX_EFFICIENT_SIZE patched down to SMALL_MES so a
    few-KB payload splits into 3 segments with a handful of parts each.
    The split logic is the same code path (RNS/Resource.py __init__);
    only the boundary moves. Everything a receiver needs is kept: the
    64-byte link key, and per segment the decrypted ADV body, the raw
    RESOURCE part bodies in hashmap order, and the receiver's PRF body.
    Segment 2 is compressible, so upstream sets c=1 on it alone.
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
import RNS.vendor.umsgpack as umsgpack
from RNS.Link import Link
from RNS.Resource import Resource

CTX_RESOURCE, CTX_ADV, CTX_PRF = 0x01, 0x02, 0x05
LRPROOF, LRRTT = 0xFF, 0xFE
SMALL_MES = 1500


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
_pair_n = 0


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def reparse(packet):
    p = RNS.Packet(None, packet.raw)
    if not p.unpack():
        die("captured packet does not re-parse")
    return p


def link_pair():
    global _pair_n
    _pair_n += 1
    T = RNS.Transport
    bob_id = RNS.Identity()
    bob_in = RNS.Destination(bob_id, RNS.Destination.IN, RNS.Destination.SINGLE, "gen_resource_split", str(_pair_n))
    bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "gen_resource_split", str(_pair_n))
    WIRE.pop_all()
    saved = (T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED)
    T.ALWAYS_STAMP_LRS = False
    T.LR_STAMPS_ENFORCED = False
    try:
        init = Link(destination=bob_out)
        deadline = time.time() + 10
        lr = None
        while lr is None and time.time() < deadline:
            for p in WIRE.pop_all():
                if p.packet_type == RNS.Packet.LINKREQUEST:
                    lr = p
            time.sleep(0.01)
        if lr is None:
            die("no LINKREQUEST")
        inbound = reparse(lr)
        inbound.destination = bob_in
        resp = Link.validate_request(bob_in, inbound.data, inbound)
    finally:
        T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED = saved
    proof = [p for p in WIRE.pop_all() if p.context == LRPROOF]
    init.validate_proof(reparse(proof[0]))
    rtt = [p for p in WIRE.pop_all() if p.context == LRRTT]
    resp.receive(reparse(rtt[0]))
    if init.status != Link.ACTIVE or resp.status != Link.ACTIVE:
        die("link pair did not activate")
    if init.mtu != 500:
        die(f"expected base MTU 500, got {init.mtu}")
    return init, resp


def pump(init, resp, done, log, timeout=300.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        batch = WIRE.pop_all()
        for pkt in batch:
            if pkt.destination is init:
                d, target = "i>r", resp
            elif pkt.destination is resp:
                d, target = "r>i", init
            else:
                continue
            p = reparse(pkt)
            p.link = target
            log.append((d, p))
            target.receive(p)
        if done():
            return
        if not batch:
            time.sleep(0.002)
    die("transfer did not complete")


def transfer(payload):
    init, resp = link_pair()
    got = {}
    resp.set_resource_strategy(Link.ACCEPT_ALL)

    def concluded(r):
        got["out"] = r.data.read() if r.status == Resource.COMPLETE else None
        got["r"] = r
    resp.set_resource_concluded_callback(concluded)
    sent = {}
    Resource(payload, init, auto_compress=True, callback=lambda r: sent.setdefault("r", r))
    log = []
    pump(init, resp, lambda: "r" in got and "r" in sent, log)
    if sent["r"].status != Resource.COMPLETE or got.get("out") != payload:
        die("upstream transfer did not reassemble the payload")
    return init.derived_key, log


def segments_from_log(key_link, log):
    """Group the captured packets by segment: each ADV opens one."""
    segs = []
    for d, p in log:
        if d == "i>r" and p.context == CTX_ADV:
            adv_body = key_link.decrypt(p.data)
            adv = umsgpack.unpackb(adv_body)
            segs.append({"adv": adv_body, "adv_dict": adv, "parts": {}, "prf": None})
        elif d == "i>r" and p.context == CTX_RESOURCE:
            seg = segs[-1]
            seg["parts"][hashlib.sha256(p.data + seg["adv_dict"]["r"]).digest()[:4]] = p.data
        elif d == "r>i" and p.context == CTX_PRF:
            segs[-1]["prf"] = p.data
    return segs


def main():
    cfg_dir = tempfile.mkdtemp(prefix="gen-resource-split-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    RNS.Reticulum(configdir=cfg_dir, loglevel=0)
    real_outbound = RNS.Transport.outbound
    RNS.Transport.outbound = staticmethod(WIRE.outbound)
    real_mes = Resource.MAX_EFFICIENT_SIZE
    try:
        # --- full-size split: advertisements only ----------------------
        full_total = 2 * real_mes + 5000
        full_payload = hashlib.shake_256(b"reticulum-go split full").digest(full_total)
        key_full, log_full = transfer(full_payload)
        # The initiator Link object is gone; decrypt with a throwaway
        # Token keyed the same way the link derives it.
        from RNS.Cryptography.Token import Token
        tok_full = Token(key_full)
        full_segs = segments_from_log(tok_full, log_full)
        if len(full_segs) != 3:
            die(f"full transfer produced {len(full_segs)} segments, want 3")

        # --- small split: everything a receiver needs -----------------
        Resource.MAX_EFFICIENT_SIZE = SMALL_MES
        seg1 = hashlib.shake_256(b"reticulum-go split small 1").digest(SMALL_MES)
        seg2 = (b"compressible segment two " * 200)[:SMALL_MES]
        seg3 = hashlib.shake_256(b"reticulum-go split small 3").digest(700)
        small_payload = seg1 + seg2 + seg3
        key_small, log_small = transfer(small_payload)
        tok_small = Token(key_small)
        small_segs = segments_from_log(tok_small, log_small)
        if len(small_segs) != 3:
            die(f"small transfer produced {len(small_segs)} segments, want 3")

        def seg_json(s, with_parts):
            out = {
                "adv_hex": s["adv"].hex(),
                "i": s["adv_dict"]["i"], "l": s["adv_dict"]["l"],
                "f": s["adv_dict"]["f"], "d": s["adv_dict"]["d"],
                "t": s["adv_dict"]["t"], "n": s["adv_dict"]["n"],
                "h_hex": s["adv_dict"]["h"].hex(), "o_hex": s["adv_dict"]["o"].hex(),
            }
            if with_parts:
                m = s["adv_dict"]["m"]
                order = [m[i:i + 4] for i in range(0, len(m), 4)]
                if len(order) != s["adv_dict"]["n"]:
                    die("small segment needs an HMU; shrink SMALL_MES")
                out["parts_hex"] = [s["parts"][mh].hex() for mh in order]
                out["prf_hex"] = s["prf"].hex()
            return out

        json.dump({
            "_about": "SPEC §10.4/§10.11 split Resources captured from real upstream transfers "
                      "between an upstream Link pair. adv_hex is the DECRYPTED advertisement body. "
                      "See gen_resource_split_upstream.py.",
            "rns_version_at_generation": RNS.__version__,
            "max_efficient_size": real_mes,
            "full": {
                "total_size": full_total,
                "payload_sha256_hex": hashlib.sha256(full_payload).hexdigest(),
                "segments": [seg_json(s, False) for s in full_segs],
            },
            "small": {
                "patched_max_efficient_size": SMALL_MES,
                "link_key_hex": key_small.hex(),
                "payload_hex": small_payload.hex(),
                "segments": [seg_json(s, True) for s in small_segs],
            },
        }, sys.stdout, indent=1)
        sys.stdout.write("\n")
        # Flush BEFORE exit_handler: upstream's exit handler ends the
        # process, so anything printed after it is lost.
        sys.stdout.flush()

    finally:
        Resource.MAX_EFFICIENT_SIZE = real_mes
        shutil.rmtree(cfg_dir, ignore_errors=True)
        RNS.Transport.outbound = real_outbound
        try:
            RNS.Reticulum.exit_handler()
        except Exception:
            pass


if __name__ == "__main__":
    main()
