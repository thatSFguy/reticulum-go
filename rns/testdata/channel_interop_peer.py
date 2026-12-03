"""
Live upstream peer for rns/channel_interop_test.go (SPEC §6.7, §6.8.4).

Runs a real RNS instance whose only interface is a TCPServerInterface on
127.0.0.1:<port>; the Go side dials it. Two modes:

  serve <port>
      Upstream is the link RESPONDER. Announces an IN/SINGLE
      destination and waits for the Go side to link to it. Then:
        1. on the Go peer's "ping-from-go", answers with channel.send()
           and records whether that envelope's PacketReceipt resolved
           DELIVERED and after how many tries — tries == 1 means the Go
           side proved the CHANNEL packet the first time;
        2. waits for "still-there", which the Go side sends only after
           idling past upstream's stale_time + grace — proof the Go
           initiator's keepalives satisfied this responder's watchdog.

  dial <port> <go_dest_hex>
      Upstream is the link INITIATOR. Waits for the Go destination's
      announce, links to it, and over a Channel:
        1. sends "ping-from-python", recording delivery and tries;
        2. on the Go peer's "pong-from-go", idles past its own
           stale_time + grace — kept alive only if the Go responder
           pongs our keepalives — then sends "still-there", recording
           delivery and tries again.

Prints one JSON line {"dest": <hex>} (serve) or {"ready": true} (dial)
once listening, and one JSON line {"result": {...}} at the end.
Everything else on stdout is RNS logging (level from the
RNS_INTEROP_LOGLEVEL environment variable, default LOG_ERROR); the Go
test prints it when it fails.
"""

import json
import os
import sys
import tempfile
import threading
import time

import RNS
from RNS.Channel import MessageBase

APP, ASPECT = "gointerop", "channel"


class Msg(MessageBase):
    MSGTYPE = 0x0101

    def __init__(self, data=b""):
        self.data = data

    def pack(self):
        return self.data

    def unpack(self, raw):
        self.data = raw


def start_rns(port):
    cfg = tempfile.mkdtemp(prefix="rns-go-channel-interop-")
    with open(os.path.join(cfg, "config"), "w") as f:
        f.write(f"""
[reticulum]
  enable_transport = False
  share_instance = No
  panic_on_interface_error = No

[logging]
  loglevel = 2

[interfaces]
  [[Go peer]]
    type = TCPServerInterface
    enabled = Yes
    listen_ip = 127.0.0.1
    listen_port = {port}
""")
    # Stamps (SPEC §4.7, §6.1.1) are outside what this test exercises, and
    # the Go side runs with cheap test difficulties (TestMain), which RNS
    # 1.6.2's defaults would refuse. Don't require them of the Go peer, and
    # grind our own announce stamp to 8 bits rather than DESTINATION_VALUE's
    # 25, which takes Python longer than the test waits. Everything after the
    # handshake runs on upstream defaults.
    RNS.Transport.LR_STAMPS_ENFORCED = False
    RNS.Transport.STAMPS_ENFORCED = False
    RNS.Transport.DESTINATION_VALUE = 8
    RNS.Reticulum(configdir=cfg, loglevel=int(os.environ.get("RNS_INTEROP_LOGLEVEL", RNS.LOG_ERROR)))


def await_delivery(env, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = env.packet.receipt
        if r is not None and r.status == RNS.PacketReceipt.DELIVERED:
            break
        time.sleep(0.005)
    r = env.packet.receipt
    return (r is not None and r.status == RNS.PacketReceipt.DELIVERED), env.tries


def idle_for(link):
    # Past stale_time and the 5s grace (SPEC §6.7.2), with margin.
    return link.stale_time + 5 + 3


def serve(result, done):
    ident = RNS.Identity()
    dest = RNS.Destination(ident, RNS.Destination.IN, RNS.Destination.SINGLE, APP, ASPECT)
    established_evt = threading.Event()

    def established(link):
        result["link_rtt"] = link.rtt
        result["link_keepalive"] = link.keepalive
        ch = link.get_channel()
        ch.register_message_type(Msg)

        def closed(l):
            result["closed_reason"] = l.teardown_reason
            done.set()

        link.set_link_closed_callback(closed)

        def handler(msg):
            text = msg.data.decode()
            if text == "ping-from-go":
                result["rx"] = text
                env = ch.send(Msg(b"pong-from-python"))

                def watch():
                    result["reply_delivered"], result["reply_tries"] = await_delivery(env)

                threading.Thread(target=watch, daemon=True).start()
            elif text == "still-there":
                result["second_rx"] = True
                done.set()
            return True

        ch.add_message_handler(handler)
        established_evt.set()

    dest.set_link_established_callback(established)
    print(json.dumps({"dest": dest.hash.hex()}), flush=True)

    deadline = time.time() + 20
    while not established_evt.is_set() and time.time() < deadline:
        dest.announce()
        established_evt.wait(0.5)


def dial(result, done, dest_hash):
    print(json.dumps({"ready": True}), flush=True)
    deadline = time.time() + 20
    while RNS.Identity.recall(dest_hash) is None:
        if time.time() > deadline:
            result["error"] = "no announce from the Go peer"
            done.set()
            return
        time.sleep(0.05)
    remote = RNS.Destination(RNS.Identity.recall(dest_hash), RNS.Destination.OUT,
                             RNS.Destination.SINGLE, APP, ASPECT)

    def closed(l):
        result["closed_reason"] = l.teardown_reason
        done.set()

    def established(link):
        result["link_rtt"] = link.rtt
        result["link_keepalive"] = link.keepalive
        ch = link.get_channel()
        ch.register_message_type(Msg)

        def handler(msg):
            if msg.data.decode() == "pong-from-go":
                result["rx"] = "pong-from-go"

                def later():
                    time.sleep(idle_for(link))
                    result["status_after_idle"] = link.status
                    if link.status != RNS.Link.ACTIVE:
                        done.set()
                        return
                    env = ch.send(Msg(b"still-there"))
                    result["second_delivered"], result["second_tries"] = await_delivery(env)
                    done.set()

                threading.Thread(target=later, daemon=True).start()
            return True

        ch.add_message_handler(handler)

        def first():
            # Let the Go side see the link and open its Channel.
            time.sleep(1)
            env = ch.send(Msg(b"ping-from-python"))
            result["sent_delivered"], result["sent_tries"] = await_delivery(env)

        threading.Thread(target=first, daemon=True).start()

    RNS.Link(remote, established_callback=established, closed_callback=closed)


def main():
    mode, port = sys.argv[1], int(sys.argv[2])
    start_rns(port)
    result, done = {}, threading.Event()
    if mode == "serve":
        serve(result, done)
    else:
        dial(result, done, bytes.fromhex(sys.argv[3]))
    done.wait(90)
    print(json.dumps({"result": result}), flush=True)
    os._exit(0)


if __name__ == "__main__":
    main()
