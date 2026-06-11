#!/usr/bin/env python3
"""
Scapy packet-list fuzzer for authorized lab targets.

Ubuntu 24 usage:
  sudo apt install -y python3-scapy tcpdump ethtool iputils-ping
  sudo python3 scapy_fuzzer.py <target-ip-or-mac[,target2,...]> <capture.pcap> <pps> <monitor-ip> <iface>

Example:
  sudo python3 scapy_fuzzer.py 192.0.2.10 run.pcap 5 192.0.2.10 eth0
  sudo python3 scapy_fuzzer.py 192.0.2.10,192.0.2.11 run.pcap 5 192.0.2.1 eth0
"""

from __future__ import annotations

import argparse
import ipaddress
import math
import os
import random
import re
import shlex
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

# Fail before importing Scapy or touching packet/socket setup.
if hasattr(os, "geteuid") and os.geteuid() != 0:
    print("Run this script as root, for example with sudo.", flush=True)
    raise SystemExit(1)

try:
    from scapy.all import (
        ARP,
        DNS,
        DNSQR,
        Ether,
        ICMP,
        IP,
        Raw,
        StreamSocket,
        TCP,
        UDP,
        conf,
        fuzz,
        get_if_addr,
        get_if_hwaddr,
        getmacbyip,
    )
    from scapy.packet import NoPayload, Packet
except ImportError as exc:
    print("Required Python package missing: scapy. Install it with: sudo apt install -y python3-scapy", flush=True)
    raise SystemExit(1) from exc


# ---------------------------------------------------------------------------
# Main configuration knobs. The CLI intentionally stays minimal.
# ---------------------------------------------------------------------------

# Pick one: "l3", "l2", or "tcp_stream".
SEND_MODE = "l3"

# Pick one: "os" or "scapy".
# "os" keeps Scapy for packet construction/fuzzing but uses Python sockets to send.
SEND_BACKEND = "os"

# If non-empty, this list overrides the CLI target argument.
# Leave empty to use the first CLI argument instead.
TARGETS: list[str] = []

# Each packet definition is fuzzed and sent this many times before moving on.
PACKETS_PER_DEFINITION = 100

# Keep a Scapy/OS send socket open for this many attempted sends before reopening it.
# Set to 0 to keep it open until the target/mode/backend requires a different socket.
SOCKET_SENDS_PER_OPEN = 100

# OS socket send buffer. Set to 0 to leave the system default.
OS_SOCKET_SNDBUF = 4 * 1024 * 1024

# Fuzzed packets can be invalid enough that serialization or OS send rejects them.
CONTINUE_ON_SEND_ERROR = True
SEND_ERROR_LOG_LIMIT = 20

# 0 means run forever. Any positive value is the number of full corpus cycles.
CYCLES = 0

# Optional extra pass for fields Scapy fuzz() tends to leave alone.
# Each generated packet gets a fresh random subset of fields set to field.randval().
ENABLE_FIELD_RAND_PASS = False
FIELD_RAND_PERCENT = 10.0

# Startup and periodic liveness checks.
ENABLE_MONITORING = True
MONITOR_INTERVAL_SECONDS = 10.0
MONITOR_TIMEOUT_SECONDS = 1.0
MONITOR_FAILURE_LIMIT = 3
STOP_ON_MONITOR_FAILURE = True
MONITOR_BIND_TO_INTERFACE = True

# Startup capture and offload handling.
TCPDUMP_FILTER = ""
TCPDUMP_SNAPLEN = 0
ETHTOOL_FEATURES_TO_DISABLE = (
    "rx",
    "tx",
    "sg",
    "tso",
    "gso",
    "gro",
    "lro",
    "rxvlan",
    "txvlan",
)

# Common target service ports used by the example packet definitions.
TCP_DPORT = 80
UDP_DPORT = 161
DNS_QNAME = b"fuzz.example."
DEFAULT_PAYLOAD = b"scapy-fuzz"
CUSTOM_ETHERTYPE = 0x88B5

# TCP stream mode sends bytes(fuzz(packet_definition)) over this TCP socket.
TCP_STREAM_PORT = 80
TCP_STREAM_TIMEOUT_SECONDS = 3.0

# Linux AF_PACKET protocol used by the OS L2 backend.
# 0x0003 is ETH_P_ALL: let the Ethernet frame decide its own ethertype.
OS_L2_ETHERTYPE = 0x0003


# TargetInfo is just a small dot-access bag, similar to a dict but nicer in packet lambdas.
TargetInfo = SimpleNamespace
PacketBuilder = Callable[[TargetInfo], Packet]
PacketDefinition = PacketBuilder | Packet


# Add packet definitions here. Keep each entry as a plain Scapy packet or a
# one-argument builder. Builders receive target_ip, target_mac, source_ip,
# source_mac, iface, monitor, and target on the target info object.
# The examples use "c" as a short name for that target info object.
L3_PACKET_DEFINITIONS: list[PacketDefinition] = [
    lambda c: IP(src=c.source_ip, dst=c.target_ip) / ICMP() / Raw(load=DEFAULT_PAYLOAD),
    lambda c: IP(src=c.source_ip, dst=c.target_ip)
    / UDP(dport=UDP_DPORT)
    / Raw(load=DEFAULT_PAYLOAD),
    lambda c: IP(src=c.source_ip, dst=c.target_ip)
    / UDP(dport=53)
    / DNS(rd=1, qd=DNSQR(qname=DNS_QNAME)),
    lambda c: IP(src=c.source_ip, dst=c.target_ip) / TCP(dport=TCP_DPORT, flags="S"),
]

L2_PACKET_DEFINITIONS: list[PacketDefinition] = [
    lambda c: Ether(src=c.source_mac, dst=c.target_mac or "ff:ff:ff:ff:ff:ff")
    / ARP(
        op=1,
        hwsrc=c.source_mac,
        hwdst=c.target_mac or "00:00:00:00:00:00",
        psrc=c.source_ip,
        pdst=c.target_ip,
    ),
    lambda c: Ether(src=c.source_mac, dst=c.target_mac)
    / IP(src=c.source_ip, dst=c.target_ip)
    / ICMP()
    / Raw(load=DEFAULT_PAYLOAD),
    lambda c: Ether(src=c.source_mac, dst=c.target_mac, type=CUSTOM_ETHERTYPE)
    / Raw(load=DEFAULT_PAYLOAD),
]

TCP_STREAM_PACKET_DEFINITIONS: list[PacketDefinition] = [
    Raw(load=b"GET / HTTP/1.1\r\nHost: fuzz.local\r\n\r\n"),
]


PACKET_DEFINITIONS_BY_MODE: dict[str, list[PacketDefinition]] = {
    "l3": L3_PACKET_DEFINITIONS,
    "l2": L2_PACKET_DEFINITIONS,
    "tcp_stream": TCP_STREAM_PACKET_DEFINITIONS,
}


stop_requested = False


def main() -> int:
    global stop_requested

    def request_stop(signum: int, _frame: object) -> None:
        global stop_requested
        stop_requested = True
        print(f"\nreceived signal {signum}; stopping after current send", flush=True)

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    parser = argparse.ArgumentParser(
        description="Fuzz a configured list of Scapy packet definitions against an authorized target.",
    )
    parser.add_argument("target", help="Target IPv4/MAC, or comma-separated targets.")
    parser.add_argument("output", help="tcpdump output pcap filename.")
    parser.add_argument("rate", type=float, help="Transmit rate in packets per second.")
    parser.add_argument("monitor", help="IPv4 address used for liveness checks.")
    parser.add_argument("iface", help="Ethernet interface, for example eth0.")
    args = parser.parse_args()

    # Fail early on configuration mistakes before touching the interface.
    if SEND_MODE not in PACKET_DEFINITIONS_BY_MODE:
        valid = ", ".join(PACKET_DEFINITIONS_BY_MODE)
        print(f"SEND_MODE must be one of: {valid}", flush=True)
        return 1
    if SEND_BACKEND not in {"os", "scapy"}:
        print('SEND_BACKEND must be "os" or "scapy".', flush=True)
        return 1
    if args.rate <= 0:
        print("Transmit rate must be greater than zero.", flush=True)
        return 1
    if SOCKET_SENDS_PER_OPEN < 0:
        print("SOCKET_SENDS_PER_OPEN must be 0 or greater.", flush=True)
        return 1
    if FIELD_RAND_PERCENT < 0:
        print("FIELD_RAND_PERCENT must be 0 or greater.", flush=True)
        return 1
    ping_timeout = str(max(1, math.ceil(MONITOR_TIMEOUT_SECONDS)))

    try:
        if not isinstance(ipaddress.ip_address(args.monitor), ipaddress.IPv4Address):
            print("The monitor address must be an IPv4 address.", flush=True)
            return 1
    except ValueError:
        print("The monitor address must be an IPv4 address.", flush=True)
        return 1

    required_programs = ["ethtool", "tcpdump"]
    if ENABLE_MONITORING:
        required_programs.append("ping")
    for program in required_programs:
        if shutil.which(program) is None:
            print(f"Required program not found in PATH: {program}", flush=True)
            return 1

    monitor_ping_cmd: list[str] = []
    if ENABLE_MONITORING:
        monitor_ping_cmd = ["ping"]
        if MONITOR_BIND_TO_INTERFACE:
            monitor_ping_cmd.extend(["-I", args.iface])
        monitor_ping_cmd.extend(["-c", "1", "-W", ping_timeout, args.monitor])

    def set_send_buffer(sock: socket.socket) -> None:
        if OS_SOCKET_SNDBUF <= 0:
            return
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, OS_SOCKET_SNDBUF)
        except OSError as exc:
            print(f"warning: could not set socket send buffer: {exc}", flush=True)

    # Targets are intentionally simple: either edit TARGETS above or pass
    # a comma-separated list as the target CLI argument.
    targets = [target.strip() for target in TARGETS if target.strip()]
    if not targets:
        targets = [target.strip() for target in args.target.split(",") if target.strip()]
    if not targets:
        print("No targets configured.", flush=True)
        return 1

    # Build one lightweight target info object per target so packet lambdas stay simple.
    conf.iface = args.iface
    source_mac = get_if_hwaddr(args.iface)
    definitions = PACKET_DEFINITIONS_BY_MODE[SEND_MODE]
    if not definitions:
        print(f"No packet definitions configured for mode {SEND_MODE}", flush=True)
        return 1

    target_infos: list[TargetInfo] = []
    mac_pattern = re.compile(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}")
    for target in targets:
        try:
            target_ip = target if isinstance(ipaddress.ip_address(target), ipaddress.IPv4Address) else None
        except ValueError:
            target_ip = None

        target_mac = target.lower() if mac_pattern.fullmatch(target) else None
        if target_ip is None and target_mac is None:
            print(f"Target must be an IPv4 address or MAC address: {target}", flush=True)
            return 1
        if SEND_MODE in {"l3", "tcp_stream"} and target_ip is None:
            print(f"{SEND_MODE} mode requires an IPv4 target: {target}", flush=True)
            return 1
        if SEND_MODE == "l2" and target_ip is None:
            # MAC-only L2 fuzzing still needs an IP value for IP-bearing examples.
            target_ip = args.monitor

        source_ip = get_if_addr(args.iface)
        if not source_ip or source_ip == "0.0.0.0":
            route = conf.route.route(target_ip or args.monitor)
            source_ip = route[1]
        if not source_ip or source_ip == "0.0.0.0":
            print(f"Could not determine local source IPv4 address for {target}", flush=True)
            return 1

        if SEND_MODE == "l2" and target_mac is None:
            # L2 packets need a destination MAC; resolve it when the user supplied an IP.
            print(f"resolving target MAC for {target_ip} on {args.iface}", flush=True)
            target_mac = getmacbyip(target_ip)
            if target_mac is None:
                print(f"Could not resolve target MAC for {target_ip}", flush=True)
                return 1

        target_infos.append(
            TargetInfo(
                target=target,
                monitor=args.monitor,
                iface=args.iface,
                target_ip=target_ip,
                target_mac=target_mac,
                source_ip=source_ip,
                source_mac=source_mac,
            )
        )

    print(
        f"mode={SEND_MODE} backend={SEND_BACKEND} targets={len(target_infos)} "
        f"monitor={args.monitor} iface={args.iface}",
        flush=True,
    )
    for target_info in target_infos:
        print(
            f"target={target_info.target} source_ip={target_info.source_ip} "
            f"source_mac={target_info.source_mac} target_mac={target_info.target_mac}",
            flush=True,
        )

    # Prepare the interface and capture before sending any fuzzed traffic.
    print(f"disabling selected offload features on {args.iface}", flush=True)
    for feature in ETHTOOL_FEATURES_TO_DISABLE:
        result = subprocess.run(
            ["ethtool", "-K", args.iface, feature, "off"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if result.returncode != 0:
            reason = (result.stderr or result.stdout).strip()
            print(f"warning: could not disable {feature}: {reason}", flush=True)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # -U flushes packets as they arrive so the pcap stays useful if the run crashes.
    tcpdump_cmd = [
        "tcpdump",
        "-i",
        args.iface,
        "-s",
        str(TCPDUMP_SNAPLEN),
        "-U",
        "-w",
        str(output),
    ]
    if TCPDUMP_FILTER:
        tcpdump_cmd.extend(shlex.split(TCPDUMP_FILTER))

    print(f"starting tcpdump: {' '.join(tcpdump_cmd)}", flush=True)
    tcpdump_proc = subprocess.Popen(
        tcpdump_cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.5)
    if tcpdump_proc.poll() is not None:
        stderr = b""
        if tcpdump_proc.stderr is not None:
            stderr = tcpdump_proc.stderr.read()
        print(f"tcpdump exited during startup: {stderr.decode(errors='replace')}", flush=True)
        return 1

    # These variables track the currently-open send socket and when to rotate it.
    channel = None
    extra_channel = None
    channel_backend = ""
    channel_key = None
    sends_on_channel = 0
    send_errors = 0

    try:
        # The monitor can be the fuzz target or another address that proves the
        # device/network path is still alive.
        if ENABLE_MONITORING:
            print(f"checking monitor target {args.monitor}", flush=True)
            ping_result = subprocess.run(
                monitor_ping_cmd,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if ping_result.returncode != 0:
                print(f"Monitor target {args.monitor} is not reachable; refusing to fuzz.", flush=True)
                return 1

        if ENABLE_MONITORING:
            print("monitor target is up; beginning fuzz loop", flush=True)
        else:
            print("monitoring disabled; beginning fuzz loop", flush=True)
        interval = 1.0 / args.rate
        next_monitor = time.monotonic() + max(MONITOR_INTERVAL_SECONDS, 0)
        monitor_failures = 0
        cycle = 0

        # Fuzzing order is intentionally simple:
        # cycles -> targets -> packet definitions -> repeated sends per definition.
        while not stop_requested and (CYCLES == 0 or cycle < CYCLES):
            cycle += 1
            print(f"starting corpus cycle {cycle}", flush=True)

            for target_info in target_infos:
                if stop_requested:
                    break

                print(f"fuzzing target: {target_info.target}", flush=True)

                for definition_index, definition in enumerate(definitions, start=1):
                    if stop_requested:
                        break

                    if isinstance(definition, Packet):
                        definition_name = definition.__class__.__name__
                    else:
                        definition_name = getattr(definition, "__name__", "")
                        if not definition_name or definition_name == "<lambda>":
                            definition_name = f"definition_{definition_index:03d}"

                    print(f"fuzzing definition: {definition_name}", flush=True)

                    for _ in range(PACKETS_PER_DEFINITION):
                        if stop_requested:
                            break

                        # Keep liveness checks outside the hot send path until the interval expires.
                        now = time.monotonic()
                        if ENABLE_MONITORING and MONITOR_INTERVAL_SECONDS > 0 and now >= next_monitor:
                            ping_result = subprocess.run(
                                monitor_ping_cmd,
                                check=False,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                            if ping_result.returncode == 0:
                                monitor_failures = 0
                                print("monitor check passed", flush=True)
                            else:
                                monitor_failures += 1
                                print(
                                    f"monitor check failed ({monitor_failures}/{MONITOR_FAILURE_LIMIT})",
                                    flush=True,
                                )
                                if STOP_ON_MONITOR_FAILURE and monitor_failures >= MONITOR_FAILURE_LIMIT:
                                    print("monitor failure limit reached; stopping fuzz loop", flush=True)
                                    stop_requested = True
                                    break
                            next_monitor = now + MONITOR_INTERVAL_SECONDS

                        if stop_requested:
                            break

                        # Raw L2/L3 sockets can be reused across targets on the same interface.
                        # TCP stream sockets are target-specific and reconnect when the target changes.
                        if SEND_MODE == "tcp_stream":
                            desired_key = (SEND_BACKEND, SEND_MODE, target_info.target_ip, TCP_STREAM_PORT)
                        else:
                            desired_key = (SEND_BACKEND, SEND_MODE, args.iface)

                        if (
                            channel is None
                            or channel_key != desired_key
                            or (SOCKET_SENDS_PER_OPEN > 0 and sends_on_channel >= SOCKET_SENDS_PER_OPEN)
                        ):
                            # Close before reopening so repeated socket batches do not leak descriptors.
                            if channel is not None:
                                channel.close()
                            if extra_channel is not None and extra_channel is not channel:
                                extra_channel.close()
                            channel = None
                            extra_channel = None
                            channel_backend = ""
                            channel_key = None
                            sends_on_channel = 0

                            # Open the configured backend only when needed; socket opens are expensive.
                            print(f"opening {SEND_MODE}/{SEND_BACKEND} send channel", flush=True)
                            if SEND_BACKEND == "os":
                                if SEND_MODE == "l2":
                                    af_packet = getattr(socket, "AF_PACKET", None)
                                    if af_packet is None:
                                        print("OS L2 backend requires Linux AF_PACKET sockets.", flush=True)
                                        return 1
                                    channel = socket.socket(
                                        af_packet,
                                        socket.SOCK_RAW,
                                        socket.htons(OS_L2_ETHERTYPE),
                                    )
                                    set_send_buffer(channel)
                                    channel.bind((args.iface, 0))
                                    channel_backend = "os_l2"
                                elif SEND_MODE == "l3":
                                    channel = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
                                    set_send_buffer(channel)
                                    channel.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                                    channel_backend = "os_l3"
                                elif SEND_MODE == "tcp_stream":
                                    channel = socket.create_connection(
                                        (target_info.target_ip, TCP_STREAM_PORT),
                                        timeout=TCP_STREAM_TIMEOUT_SECONDS,
                                    )
                                    set_send_buffer(channel)
                                    channel.settimeout(TCP_STREAM_TIMEOUT_SECONDS)
                                    channel_backend = "os_tcp_stream"
                            else:
                                if SEND_MODE == "l2":
                                    channel = conf.L2socket(iface=args.iface)
                                elif SEND_MODE == "l3":
                                    channel = conf.L3socket(iface=args.iface)
                                elif SEND_MODE == "tcp_stream":
                                    extra_channel = socket.create_connection(
                                        (target_info.target_ip, TCP_STREAM_PORT),
                                        timeout=TCP_STREAM_TIMEOUT_SECONDS,
                                    )
                                    set_send_buffer(extra_channel)
                                    extra_channel.settimeout(TCP_STREAM_TIMEOUT_SECONDS)
                                    channel = StreamSocket(extra_channel, Raw)
                                channel_backend = "scapy"

                            channel_key = desired_key

                        if isinstance(definition, Packet):
                            # Copy static packet objects so fuzzing one send does not mutate the template.
                            base_packet = definition.copy()
                        else:
                            base_packet = definition(target_info)

                        fuzzed_packet = fuzz(base_packet)

                        # Optional extra randomization for fields Scapy fuzz() tends to leave alone.
                        if ENABLE_FIELD_RAND_PASS and FIELD_RAND_PERCENT > 0:
                            # Collect every field descriptor from every packet layer, then pick
                            # a fresh percentage of them for this one packet.
                            candidates = []
                            current_layer = fuzzed_packet
                            while isinstance(current_layer, Packet) and not isinstance(current_layer, NoPayload):
                                for field in current_layer.fields_desc:
                                    if getattr(field, "name", None) and callable(getattr(field, "randval", None)):
                                        candidates.append((current_layer, field))
                                current_layer = current_layer.payload

                            if candidates:
                                percentage = min(FIELD_RAND_PERCENT, 100.0)
                                count = max(1, math.ceil(len(candidates) * percentage / 100.0))
                                for layer, field in random.sample(candidates, min(count, len(candidates))):
                                    try:
                                        layer.setfieldval(field.name, field.randval())
                                    except Exception as exc:
                                        print(
                                            f"warning: could not set {layer.name}.{field.name} to randval: {exc}",
                                            flush=True,
                                        )

                        try:
                            # Scapy still builds the packet; the OS backend just avoids Scapy's send overhead.
                            if channel_backend == "os_l2":
                                channel.send(bytes(fuzzed_packet))
                            elif channel_backend == "os_l3":
                                channel.sendto(bytes(fuzzed_packet), (target_info.target_ip, 0))
                            elif channel_backend == "os_tcp_stream":
                                channel.sendall(bytes(fuzzed_packet))
                            elif channel_backend == "scapy":
                                channel.send(fuzzed_packet)
                            else:
                                raise RuntimeError("send channel was not opened")
                        except Exception as exc:
                            # Invalid fuzz output is expected; log a few examples and keep coverage moving.
                            send_errors += 1
                            if send_errors <= SEND_ERROR_LOG_LIMIT:
                                print(f"warning: send failed: {exc}", flush=True)
                            elif send_errors == SEND_ERROR_LOG_LIMIT + 1:
                                print("warning: further send errors suppressed", flush=True)
                            if not CONTINUE_ON_SEND_ERROR:
                                raise
                        finally:
                            sends_on_channel += 1

                        time.sleep(interval)

        return 0
    finally:
        if channel is not None:
            channel.close()
        if extra_channel is not None and extra_channel is not channel:
            extra_channel.close()

        if tcpdump_proc.poll() is None:
            print("stopping tcpdump", flush=True)
            tcpdump_proc.send_signal(signal.SIGINT)
            try:
                tcpdump_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tcpdump_proc.terminate()
                try:
                    tcpdump_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    tcpdump_proc.kill()
                    tcpdump_proc.wait(timeout=3)


if __name__ == "__main__":
    raise SystemExit(main())
