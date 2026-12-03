#!/usr/bin/env python3
"""Generate lxmf/testdata/lxmf13_upstream.json from upstream LXMF 1.3.2.

Pins the LXMF 1.3 wire changes the Go side must read and produce:

  - §5.8.5 propagation-node announce app_data: the 8-element form with
    fractional costs in [7], at LXMF 1.3.2's default costs and at a
    fractional set, plus the 7-element LXMF <= 1.2 shape.
  - §4.3 delivery announce app_data: the 4-element form, no cost and 8.5.
  - §5.7.2 a delivery-stamped message packed by upstream itself, whose
    stamp is ground over the non-expanded message_id (LXMF 1.3.2).
  - §5.7.2 a propagation stamp over a transient_id, non-expanded.

Run in a throwaway venv:  pip install rns==1.6.2 lxmf==1.3.2
    python -I lxmf/testdata/gen_lxmf13_upstream.py > lxmf/testdata/lxmf13_upstream.json
"""
import contextlib, hashlib, json, os, sys, tempfile, types
from importlib.metadata import version

import RNS
import LXMF
from LXMF import LXMessage, LXStamper
from LXMF.LXMRouter import LXMRouter


def main():
    cfg = tempfile.mkdtemp(prefix="lxmf13-gen-")
    with open(os.path.join(cfg, "config"), "w") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    with contextlib.redirect_stdout(sys.stderr):
        RNS.Reticulum(configdir=cfg, loglevel=0)

    def pn(cost, flex, peering):
        meta = {LXMF.PN_META_IMPL_NAME: "lxmd", LXMF.PN_META_VERSION: version("lxmf")}
        stub = types.SimpleNamespace(
            get_propagation_node_announce_metadata=lambda: meta,
            propagation_node=True, from_static_only=False,
            propagation_stamp_cost=cost, propagation_stamp_cost_flexibility=flex,
            peering_cost=peering, propagation_per_transfer_limit=256,
            propagation_per_sync_limit=10240)
        return LXMRouter.get_propagation_node_app_data(stub)

    def delivery_app_data(name, cost):
        dest = types.SimpleNamespace(stamp_cost=cost, display_name=name)
        stub = types.SimpleNamespace(delivery_destinations={b"d": dest})
        return LXMRouter.get_announce_app_data(stub, b"d")

    pn_default = pn(LXMRouter.PROPAGATION_COST, LXMRouter.PROPAGATION_COST_FLEX, LXMRouter.PEERING_COST)
    pn_frac = pn(17.75, 2.5, 20.25)
    legacy7 = RNS.vendor.umsgpack.unpackb(pn_frac)[:7]
    pn_legacy7 = RNS.vendor.umsgpack.packb(legacy7)

    alice, bob = RNS.Identity(), RNS.Identity()
    with contextlib.redirect_stdout(sys.stderr):
        src = RNS.Destination(alice, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
        dst = RNS.Destination(bob, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
        lxm = LXMessage(dst, src, "stamped by upstream", "t", desired_method=LXMessage.DIRECT, stamp_cost=8)
        lxm.defer_stamp = False
        lxm.pack()
    ne_valid = LXStamper.stamp_valid(lxm.stamp, 8, lxm.message_id)

    transient = hashlib.sha256(b"some lxmf_data").digest()
    with contextlib.redirect_stdout(sys.stderr):
        pstamp, _ = LXStamper.generate_stamp(transient, 8, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_PN)

    json.dump({
        "generator": "lxmf/testdata/gen_lxmf13_upstream.py",
        "rns_version": version("rns"), "lxmf_version": version("lxmf"),
        "pn_default": {"app_data_hex": pn_default.hex(), "cost": LXMRouter.PROPAGATION_COST,
                       "flex": LXMRouter.PROPAGATION_COST_FLEX, "peering": LXMRouter.PEERING_COST},
        "pn_fractional": {"app_data_hex": pn_frac.hex(), "cost": 17.75, "flex": 2.5, "peering": 20.25},
        "pn_legacy7": {"app_data_hex": pn_legacy7.hex()},
        "delivery_no_cost": {"app_data_hex": delivery_app_data("Reticulum5", None).hex()},
        "delivery_cost_8_5": {"app_data_hex": delivery_app_data("Reticulum5", 8.5).hex()},
        "stamped_message": {
            "packed_hex": lxm.packed.hex(), "sender_pub_hex": alice.get_public_key().hex(),
            "message_id_hex": lxm.message_id.hex(), "cost": 8, "non_expanded_valid": ne_valid,
        },
        "propagation_stamp": {"transient_id_hex": transient.hex(), "stamp_hex": pstamp.hex(), "cost": 8},
    }, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
