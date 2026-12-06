#!/usr/bin/env python3
"""
analyze_pcap.py - a small network forensics helper.

What it does, in order:
  1. summarise the capture (packets, time span, protocol mix)
  2. list the endpoints that talked, with byte counts
  3. pull out DNS questions and the addresses they resolved to
  4. pull out plain HTTP requests and responses (port 80)
  5. pull out TLS ClientHello details: server name (SNI) and a JA3 fingerprint
  6. rebuild FTP control sessions (port 21) and the files pushed or pulled
  7. write extracted files to an evidence folder and print indicators

It reads a .pcap/.pcapng with scapy and does its own TCP stream rebuild, so
every number it prints comes straight from the packets.

usage: python3 analyze_pcap.py capture.pcap [--outdir evidence]
"""

import argparse
import datetime
import hashlib
import json
import os
import struct
from collections import Counter, OrderedDict, defaultdict

from scapy.all import rdpcap, IP, TCP, UDP, DNS


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------

def ts(t):
    """packet timestamp -> 'HH:MM:SS.mmm' in UTC"""
    return datetime.datetime.utcfromtimestamp(float(t)).strftime("%H:%M:%S.%f")[:-3]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def stream_key(pkt):
    a = (pkt[IP].src, int(pkt[TCP].sport))
    b = (pkt[IP].dst, int(pkt[TCP].dport))
    return tuple(sorted([a, b]))


class Stream:
    """one TCP conversation, payload reassembled per direction by sequence number"""

    def __init__(self, key):
        self.key = key
        self.first = None
        self.last = None
        self.packets = 0
        self.bytes = 0
        self.segs = defaultdict(dict)     # src -> {seq: (time, payload)}

    def add(self, pkt):
        t = float(pkt.time)
        self.first = t if self.first is None else min(self.first, t)
        self.last = t if self.last is None else max(self.last, t)
        self.packets += 1
        payload = bytes(pkt[TCP].payload)
        if payload:
            self.bytes += len(payload)
            self.segs[pkt[IP].src][int(pkt[TCP].seq)] = (t, payload)

    def payload_from(self, src):
        """concatenated payload that this endpoint sent, in sequence order"""
        out = b""
        for seq in sorted(self.segs.get(src, {})):
            out += self.segs[src][seq][1]
        return out

    def lines_from(self, src):
        """[(time, payload)] for one direction, in sequence order"""
        return [self.segs[src][seq] for seq in sorted(self.segs.get(src, {}))]

    def other(self, ip):
        return [i for i, _ in self.key if i != ip][0]


def parse_client_hello(data):
    """minimal TLS ClientHello parser -> dict with version, ciphers, extensions,
    curves, point formats and SNI. Returns None if this is not a ClientHello."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9
        version = struct.unpack("!H", data[p:p + 2])[0]
        p += 2 + 32
        p += 1 + data[p]
        cs_len = struct.unpack("!H", data[p:p + 2])[0]
        p += 2
        ciphers = [struct.unpack("!H", data[p + i:p + i + 2])[0] for i in range(0, cs_len, 2)]
        p += cs_len
        p += 1 + data[p]
        ext_len = struct.unpack("!H", data[p:p + 2])[0]
        p += 2
        end = p + ext_len
        sni, curves, point_fmts, exts = None, [], [], []
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", data[p:p + 4])
            body = data[p + 4:p + 4 + elen]
            exts.append(etype)
            if etype == 0 and len(body) > 5:
                nlen = struct.unpack("!H", body[3:5])[0]
                sni = body[5:5 + nlen].decode("ascii", "replace")
            elif etype == 10 and len(body) > 2:
                glen = struct.unpack("!H", body[0:2])[0]
                curves = [struct.unpack("!H", body[2 + i:4 + i])[0] for i in range(0, glen, 2)]
            elif etype == 11 and len(body) > 1:
                point_fmts = list(body[1:1 + body[0]])
            p += 4 + elen
        ja3 = ",".join([
            str(version),
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in exts),
            "-".join(str(c) for c in curves),
            "-".join(str(f) for f in point_fmts),
        ])
        return {"version": version, "ciphers": ciphers, "extensions": exts,
                "curves": curves, "point_formats": point_fmts, "sni": sni,
                "ja3": ja3, "ja3_hash": hashlib.md5(ja3.encode()).hexdigest()}
    except Exception:
        return None


def mask(line):
    """hide the argument of an FTP PASS command so reports can be shared"""
    parts = line.split(" ", 1)
    if len(parts) == 2 and parts[0].upper() == "PASS":
        return f"PASS [redacted, {len(parts[1])} characters]"
    return line


def split_messages(data, markers):
    """split a concatenated keep-alive stream into separate messages"""
    starts = sorted({i for i in range(len(data)) for m in markers if data.startswith(m, i)})
    out = []
    for n, i in enumerate(starts):
        j = starts[n + 1] if n + 1 < len(starts) else len(data)
        out.append(data[i:j])
    return out


def parse_http_request(msg):
    head, _, body = msg.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    parts = lines[0].split()
    return {"line": lines[0], "method": parts[0] if parts else "",
            "uri": parts[1] if len(parts) > 1 else "",
            "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "headers": headers, "body": body}


def parse_http_response(msg):
    head, _, body = msg.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"status": lines[0], "headers": headers, "body": body}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--outdir", default="evidence")
    ap.add_argument("--show-secrets", action="store_true",
                    help="print credentials in clear instead of redacting them")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    packets = rdpcap(args.pcap)
    t0, t1 = float(packets[0].time), float(packets[-1].time)

    # ---------------- 1. capture summary -----------------------------------
    print("=" * 78)
    print("CAPTURE SUMMARY")
    print("=" * 78)
    print(f"file            : {os.path.basename(args.pcap)}")
    print(f"size            : {os.path.getsize(args.pcap):,} bytes")
    print(f"sha256          : {sha256(open(args.pcap,'rb').read())}")
    print(f"packets         : {len(packets):,}")
    print(f"first packet    : {ts(t0)} UTC")
    print(f"last packet     : {ts(t1)} UTC")
    print(f"duration        : {t1 - t0:.1f} s")

    # ---------------- 2. protocol mix --------------------------------------
    streams = OrderedDict()
    proto = Counter()
    for pkt in packets:
        if IP not in pkt:
            proto["non-IP"] += 1
            continue
        if TCP in pkt:
            k = stream_key(pkt)
            if k not in streams:
                streams[k] = Stream(k)
            streams[k].add(pkt)
            ports = [p for _, p in k]
            if 80 in ports:
                proto["HTTP"] += 1
            elif 21 in ports:
                proto["FTP control"] += 1
            elif 443 in ports:
                proto["TLS"] += 1
            else:
                proto["TCP other"] += 1
        elif UDP in pkt:
            proto["DNS" if DNS in pkt else "UDP other"] += 1
        else:
            proto["IP other"] += 1

    print("\n" + "=" * 78)
    print("PROTOCOL MIX (packet counts)")
    print("=" * 78)
    for name, n in proto.most_common():
        print(f"  {name:<14} {n:>5}  {100*n/len(packets):5.1f}%")

    # ---------------- 3. endpoints and conversations -----------------------
    talkers = Counter()
    convos = defaultdict(lambda: [0, 0])
    for pkt in packets:
        if IP not in pkt:
            continue
        talkers[pkt[IP].src] += 1
        talkers[pkt[IP].dst] += 1
        if TCP in pkt:
            pair = tuple(sorted([pkt[IP].src, pkt[IP].dst]))
            convos[pair][0] += 1
            convos[pair][1] += len(pkt)

    print("\n" + "=" * 78)
    print("ENDPOINTS (packets sent or received)")
    print("=" * 78)
    for ip, n in talkers.most_common():
        print(f"  {ip:<18} {n:>5}")

    print("\n" + "=" * 78)
    print("TCP CONVERSATIONS (packets / bytes on the wire)")
    print("=" * 78)
    for pair, (n, b) in sorted(convos.items(), key=lambda kv: -kv[1][1]):
        print(f"  {pair[0]:<16} <-> {pair[1]:<16} {n:>5} pkts  {b:>9,} bytes")

    # ---------------- 4. DNS ------------------------------------------------
    print("\n" + "=" * 78)
    print("DNS")
    print("=" * 78)
    dns_rows = []
    for pkt in packets:
        if DNS not in pkt:
            continue
        d = pkt[DNS]
        if d.qd is None:
            continue
        qname = d.qd.qname.decode("latin-1").rstrip(".")
        if d.qr == 0:
            dns_rows.append({"time": ts(pkt.time), "query": qname, "answers": []})
        else:
            answers = []
            ans = d.an if isinstance(d.an, list) else ([d.an] if d.an else [])
            for an in ans:
                if an is None or an.__class__.__name__ != "DNSRR":
                    continue
                rd = an.rdata
                if isinstance(rd, bytes):
                    rd = rd.decode("latin-1").rstrip(".")
                answers.append(f"{an.type}:{rd}")
            for row in reversed(dns_rows):
                if row["query"] == qname and not row["answers"]:
                    row["answers"] = answers
                    break
    for row in dns_rows:
        print(f"  {row['time']}  {row['query']:<32} -> {', '.join(row['answers']) or '(no answer seen)'}")

    # ---------------- 5. HTTP ----------------------------------------------
    print("\n" + "=" * 78)
    print("HTTP (port 80)")
    print("=" * 78)
    http_sessions = []
    for k, st in streams.items():
        if 80 not in [p for _, p in k]:
            continue
        client = [ip for ip, p in k if p != 80][0]
        server = st.other(client)
        reqs = []
        for seg_time, payload in st.lines_from(client):
            for raw in split_messages(payload, [b"GET ", b"POST ", b"HEAD "]):
                reqs.append((seg_time, raw))
        resps = split_messages(st.payload_from(server), [b"HTTP/1."])
        for i, (req_time, raw) in enumerate(reqs):
            r = parse_http_request(raw)
            resp = parse_http_response(resps[i]) if i < len(resps) else None
            print(f"\n  {ts(req_time)}  {client} -> {server}:80")
            print(f"    {r['line']}")
            print(f"    Host: {r['host']}")
            print(f"    User-Agent: {r['user_agent']}")
            if resp:
                print(f"    -> {resp['status']}  body {len(resp['body'])} bytes")
                print(f"    body: {resp['body'][:200].decode('latin-1').replace(chr(13)+chr(10),' ')}")
            http_sessions.append({
                "time": ts(req_time), "client": client, "server": server,
                "request": {k2: v for k2, v in r.items() if k2 not in ("headers", "body")},
                "status": resp["status"] if resp else None,
                "response_body": resp["body"].decode("latin-1", "replace") if resp else None,
            })

    # ---------------- 6. TLS -----------------------------------------------
    print("\n" + "=" * 78)
    print("TLS (port 443) - server names and JA3 fingerprints")
    print("=" * 78)
    tls_rows = []
    for k, st in streams.items():
        if 443 not in [p for _, p in k]:
            continue
        client = [ip for ip, p in k if p != 443][0]
        server = st.other(client)
        hello = parse_client_hello(st.payload_from(client))
        if not hello:
            continue
        row = {"time": ts(st.first), "client": client, "server": server,
               "sni": hello["sni"], "ja3": hello["ja3"], "ja3_hash": hello["ja3_hash"],
               "client_bytes": len(st.payload_from(client)),
               "server_bytes": len(st.payload_from(server)),
               "duration": round(st.last - st.first, 2)}
        tls_rows.append(row)
        print(f"\n  {row['time']}  {client} -> {server}")
        print(f"    SNI           : {row['sni']}")
        print(f"    JA3           : {row['ja3_hash']}")
        print(f"    client bytes  : {row['client_bytes']:,}   server bytes: {row['server_bytes']:,}")
        print(f"    duration      : {row['duration']} s")

    # ---------------- 7. FTP ----------------------------------------------
    print("\n" + "=" * 78)
    print("FTP (port 21) - control dialogue and file transfers")
    print("=" * 78)
    ftp_sessions = []
    for k, st in streams.items():
        if 21 not in [p for _, p in k]:
            continue
        client = [ip for ip, p in k if p != 21][0]
        server = st.other(client)

        # merge both directions into one time-ordered dialogue
        events = []
        for src in (client, server):
            for t, payload in st.lines_from(src):
                for line in payload.decode("latin-1").split("\r\n"):
                    if line.strip():
                        text = line.strip() if args.show_secrets else mask(line.strip())
                        events.append({"time": t, "who": "client" if src == client else "server",
                                       "line": text})
        events.sort(key=lambda e: e["time"])

        print(f"\n  control channel {client} -> {server}:21")
        for e in events:
            print(f"    {ts(e['time'])}  {'C>' if e['who']=='client' else 'S>'} {e['line']}")

        # passive data ports and file names, in the order they appear
        pasv_ports = []
        names = []
        for e in events:
            if e["who"] == "server" and e["line"].startswith("227"):
                nums = e["line"].split("(")[1].split(")")[0].split(",")
                pasv_ports.append(int(nums[4]) * 256 + int(nums[5]))
            if e["who"] == "client" and (e["line"].startswith("STOR") or e["line"].startswith("RETR")):
                names.append((e["line"].split()[0], e["line"].split(" ", 1)[1]))

        transfers = []
        for idx, port in enumerate(pasv_ports):
            data = b""
            start = end = None
            for k2, st2 in streams.items():
                if (server, port) not in st2.key:
                    continue
                data = st2.payload_from(client)
                start, end = st2.first, st2.last
            if not data:
                continue
            verb, name = names[idx] if idx < len(names) else ("?", "unknown")
            path = os.path.join(args.outdir, os.path.basename(name))
            with open(path, "wb") as f:
                f.write(data)
            transfers.append({"time": ts(start), "verb": verb, "file": name,
                              "bytes": len(data), "sha256": sha256(data),
                              "duration": round(end - start, 3) if start else None,
                              "path": path,
                              "preview": data[:400].decode("latin-1", "replace")})
            print(f"\n    data transfer ({verb}) -> {name}")
            print(f"      bytes    : {len(data):,}")
            print(f"      sha256   : {sha256(data)}")
            print(f"      duration : {round(end-start,3)} s")
            print(f"      saved    : {path}")
        ftp_sessions.append({"client": client, "server": server,
                             "events": [{"time": ts(e["time"]), **{k2: v for k2, v in e.items() if k2 != "time"}} for e in events],
                             "transfers": transfers})

    # ---------------- 8. connection cadence --------------------------------
    print("\n" + "=" * 78)
    print("CONNECTION CADENCE (sessions the victim opened to each server)")
    print("=" * 78)
    per_server = defaultdict(list)
    for k, st in streams.items():
        clients = [ip for ip, p in k if p > 1024]
        if len(clients) == 1:
            per_server[st.other(clients[0])].append(st.first)
    for server, times in sorted(per_server.items()):
        times.sort()
        print(f"  {server:<16} {len(times):>3} session(s)  first {ts(times[0])}  last {ts(times[-1])}")

    # ---------------- 9. indicators ----------------------------------------
    print("\n" + "=" * 78)
    print("INDICATORS EXTRACTED FROM THE CAPTURE")
    print("=" * 78)
    indicators = {
        "external_ips": sorted({ip for ip in talkers
                                if not ip.startswith(("10.", "192.168.", "172.", "127."))}),
        "domains": sorted({r["query"] for r in dns_rows}),
        "http_user_agents": sorted({s["request"]["user_agent"] for s in http_sessions
                                    if s["request"]["user_agent"]}),
        "tls_sni": sorted({r["sni"] for r in tls_rows if r["sni"]}),
        "ja3_hashes": sorted({r["ja3_hash"] for r in tls_rows}),
        "ftp_files": sorted({t["file"] for s in ftp_sessions for t in s["transfers"]}),
        "ftp_credentials": [e["line"] for s in ftp_sessions for e in s["events"]
                            if e["who"] == "client" and e["line"].split()[0] in ("USER", "PASS")],
    }
    for key, val in indicators.items():
        print(f"  {key}:")
        for v in val:
            print(f"    - {v}")

    summary = {"capture": os.path.basename(args.pcap), "packets": len(packets),
               "duration_s": round(t1 - t0, 1), "protocol_mix": dict(proto),
               "dns": dns_rows, "http": http_sessions, "tls": tls_rows,
               "ftp": ftp_sessions, "indicators": indicators}
    out = os.path.join(args.outdir, "summary.json")
    with open(out, "w") as f:
        json.dump(summary, f, indent=2, default=str)
    print(f"\nJSON summary written to {out}")


if __name__ == "__main__":
    main()
