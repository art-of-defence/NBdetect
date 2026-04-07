#!/usr/bin/env python3
"""
Bayesian Network Traffic Threat Classifier
Modes: train | run | live
"""

import argparse
import csv
import json
import os
import pickle
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Optional imports for live capture
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

import math

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

MODEL_PATH = "bayes_model.pkl"
FEATURE_COLUMNS = [
    "protocol",            # IP protocol
    "l7_proto",            # Layer-7 protocol bucket
    "dst_port",            # destination port (binned)
    "pkt_size_bin",        # avg packet size bucket
    "flow_duration_bin",   # flow duration bucket
    "bytes_per_pkt_bin",   # bytes/packet bucket
    "throughput_ratio",    # src->dst vs dst->src throughput ratio
    "retransmit_ratio",    # retransmitted packets ratio
    "pkt_size_spread",     # longest - shortest pkt spread bucket
    "iat_avg_bin",         # inter-packet arrival time bucket
    "flag_syn",            # SYN flag
    "flag_fin",            # FIN flag
    "flag_rst",            # RST flag
    "flag_ack",            # ACK flag
    "flag_psh",            # PSH flag
    "icmp_type_bin",       # ICMP type bucket (or "none")
]

# ─────────────────────────────────────────────
# BINNING HELPERS
# ─────────────────────────────────────────────

def bin_port(port: int) -> str:
    port = int(port)
    if port <= 0:        return "invalid"
    elif port <= 1023:   return "well_known"
    elif port <= 49151:  return "registered"
    else:                return "dynamic"

def bin_size(size: float) -> str:
    size = float(size)
    if size < 64:        return "tiny"
    elif size < 512:     return "small"
    elif size < 1500:    return "medium"
    else:                return "large"

def bin_duration(sec: float) -> str:
    sec = float(sec)
    if sec < 0.01:       return "instant"
    elif sec < 1.0:      return "short"
    elif sec < 30.0:     return "medium"
    else:                return "long"

def bin_bytes_per_pkt(bpp: float) -> str:
    bpp = float(bpp)
    if bpp < 40:         return "tiny"
    elif bpp < 200:      return "small"
    elif bpp < 800:      return "medium"
    else:                return "large"

def bin_throughput_ratio(src2dst: float, dst2src: float) -> str:
    """Ratio of src->dst to dst->src throughput — detects asymmetric flows."""
    src2dst, dst2src = float(src2dst), float(dst2src)
    if dst2src == 0 and src2dst == 0: return "zero"
    if dst2src == 0:                  return "upload_only"
    ratio = src2dst / (dst2src + 1e-9)
    if ratio < 0.1:    return "mostly_download"
    elif ratio < 0.5:  return "download_heavy"
    elif ratio < 2.0:  return "balanced"
    elif ratio < 10.0: return "upload_heavy"
    else:              return "mostly_upload"

def bin_retransmit_ratio(retrans_pkts: float, total_pkts: float) -> str:
    total_pkts = float(total_pkts) or 1
    r = float(retrans_pkts) / total_pkts
    if r == 0:       return "none"
    elif r < 0.02:   return "low"
    elif r < 0.10:   return "moderate"
    else:            return "high"

def bin_pkt_spread(longest: float, shortest: float) -> str:
    spread = float(longest) - float(shortest)
    if spread < 10:    return "uniform"
    elif spread < 100: return "low_var"
    elif spread < 500: return "med_var"
    else:              return "high_var"

def bin_iat(iat_avg_ms: float) -> str:
    ms = float(iat_avg_ms)
    if ms < 1:      return "burst"
    elif ms < 10:   return "fast"
    elif ms < 100:  return "normal"
    elif ms < 1000: return "slow"
    else:           return "idle"

def bin_l7_proto(proto_num: float) -> str:
    """Bucket well-known nDPI/nProbe L7 protocol IDs."""
    p = int(float(proto_num))
    # nProbe/nDPI common IDs (subset)
    DNS   = {53}
    HTTP  = {7, 80}
    HTTPS = {91, 443}
    SSH   = {92}
    FTP   = {1, 21}
    SMTP  = {3, 25}
    if p in DNS:   return "dns"
    if p in HTTP:  return "http"
    if p in HTTPS: return "https"
    if p in SSH:   return "ssh"
    if p in FTP:   return "ftp"
    if p in SMTP:  return "smtp"
    if p == 0:     return "unknown"
    return "other"

def bin_icmp_type(icmp_encoded: float) -> str:
    """ICMP_TYPE field = type*256 + code."""
    v = int(float(icmp_encoded))
    if v == 0:   return "none"
    t = v >> 8
    if t == 0:   return "echo_reply"
    elif t == 3: return "unreachable"
    elif t == 8: return "echo_request"
    elif t == 11: return "ttl_exceeded"
    else:        return "other"

def parse_tcp_flags(flags_val) -> dict[str, str]:
    """Parse cumulative TCP flags bitmask into individual flag features."""
    try:
        f = int(float(str(flags_val)))
    except (ValueError, TypeError):
        f = 0
    return {
        "flag_fin": str(int(bool(f & 0x01))),
        "flag_syn": str(int(bool(f & 0x02))),
        "flag_rst": str(int(bool(f & 0x04))),
        "flag_psh": str(int(bool(f & 0x08))),
        "flag_ack": str(int(bool(f & 0x10))),
    }

# ─────────────────────────────────────────────
# NAIVE BAYES MODEL
# ─────────────────────────────────────────────

def _dd_int():
    return defaultdict(int)

def _dd_dd_int():
    return defaultdict(_dd_int)

def _dd_dd_dd_int():
    return defaultdict(_dd_dd_int)

def _dd_set():
    return defaultdict(set)

@dataclass
class NaiveBayesModel:
    class_counts:     dict = field(default_factory=_dd_int)
    feature_counts:   dict = field(default_factory=_dd_dd_dd_int)
    feature_values:   dict = field(default_factory=_dd_set)
    total_samples:    int  = 0
    classes:          list = field(default_factory=list)

    def train(self, features: dict, label: str):
        self.class_counts[label] += 1
        self.total_samples += 1
        for feat, val in features.items():
            val = str(val)
            self.feature_counts[label][feat][val] += 1
            self.feature_values[feat].add(val)
        if label not in self.classes:
            self.classes.append(label)

    def predict(self, features: dict) -> tuple[str, dict]:
        """Returns (best_class, {class: log_prob}) with Laplace smoothing."""
        log_probs = {}
        for cls in self.classes:
            prior = (self.class_counts[cls] + 1) / (self.total_samples + len(self.classes))
            lp = math.log(prior)
            for feat, val in features.items():
                val = str(val)
                vocab = len(self.feature_values.get(feat, set())) + 1
                count = self.feature_counts[cls][feat].get(val, 0)
                total = self.class_counts[cls]
                lp += math.log((count + 1) / (total + vocab))
            log_probs[cls] = lp

        best = max(log_probs, key=log_probs.get)
        # Convert to normalised probabilities
        max_lp = max(log_probs.values())
        exp_scores = {c: math.exp(lp - max_lp) for c, lp in log_probs.items()}
        total_exp = sum(exp_scores.values())
        probs = {c: round(v / total_exp, 4) for c, v in exp_scores.items()}
        return best, probs

    def summary(self) -> str:
        lines = ["=== Model Summary ==="]
        lines.append(f"  Total training samples : {self.total_samples}")
        lines.append(f"  Classes                : {', '.join(self.classes)}")
        for cls in self.classes:
            lines.append(f"    {cls:<20} {self.class_counts[cls]} samples")
        return "\n".join(lines)

# ─────────────────────────────────────────────
# FEATURE EXTRACTION
# ─────────────────────────────────────────────

def _get(row: dict, *keys, default=0):
    """Return first matching key value from row, case-insensitive."""
    for k in keys:
        v = row.get(k, row.get(k.lower(), None))
        if v is not None and str(v).strip() != "":
            try:
                return v
            except Exception:
                pass
    return default

def extract_features_from_row(row: dict) -> dict:
    """
    Extract and bin features from a CSV row.
    Supports the custom nProbe-style schema (netflow_v3) as well as
    generic/CIC-IDS-style columns.
    """
    # ── Protocol ──────────────────────────────────────────────
    proto_raw = str(_get(row, "PROTOCOL", "protocol", "proto", default="0"))
    try:
        proto_num = int(float(proto_raw))
        proto = {1: "icmp", 6: "tcp", 17: "udp"}.get(proto_num, proto_raw.lower())
    except ValueError:
        proto = proto_raw.lower()

    # ── Ports ─────────────────────────────────────────────────
    dst_port = _get(row, "L4_DST_PORT", "dst_port", "destination_port", default=0)

    # ── Packet counts & bytes ─────────────────────────────────
    in_pkts   = float(_get(row, "IN_PKTS",  "in_pkts",  "total_fwd_packets", default=1) or 1)
    out_pkts  = float(_get(row, "OUT_PKTS", "out_pkts", "total_bwd_packets", default=0))
    in_bytes  = float(_get(row, "IN_BYTES",  "in_bytes",  "total_fwd_bytes", default=0))
    out_bytes = float(_get(row, "OUT_BYTES", "out_bytes", "total_bwd_bytes", default=0))
    total_pkts  = in_pkts + out_pkts or 1
    total_bytes = in_bytes + out_bytes

    # ── Packet size ───────────────────────────────────────────
    avg_pkt = total_bytes / total_pkts
    longest  = float(_get(row, "LONGEST_FLOW_PKT",  "max_ip_pkt_len", default=avg_pkt))
    shortest = float(_get(row, "SHORTEST_FLOW_PKT", "min_ip_pkt_len", default=avg_pkt))

    # ── Duration ──────────────────────────────────────────────
    dur_ms = float(_get(row, "FLOW_DURATION_MILLISECONDS", "flow_duration",
                        "duration", default=0))
    # If value looks like it's already in seconds (very small), convert
    dur_sec = dur_ms / 1000.0 if dur_ms > 100 else dur_ms

    # ── Throughput ────────────────────────────────────────────
    s2d_tput = float(_get(row, "SRC_TO_DST_AVG_THROUGHPUT", "src_to_dst_avg_throughput", default=0))
    d2s_tput = float(_get(row, "DST_TO_SRC_AVG_THROUGHPUT", "dst_to_src_avg_throughput", default=0))

    # ── Retransmissions ───────────────────────────────────────
    retrans_pkts = (float(_get(row, "RETRANSMITTED_IN_PKTS",  default=0)) +
                    float(_get(row, "RETRANSMITTED_OUT_PKTS", default=0)))

    # ── IAT ───────────────────────────────────────────────────
    iat_avg = float(_get(row, "SRC_TO_DST_IAT_AVG", "DST_TO_SRC_IAT_AVG",
                         "iat_avg", default=0))

    # ── TCP Flags ─────────────────────────────────────────────
    # Prefer cumulative TCP_FLAGS; fall back to CLIENT+SERVER merge, then individual cols
    tcp_flags_raw = _get(row, "TCP_FLAGS", "tcp_flags", default=None)
    if tcp_flags_raw is None:
        client_f = int(float(_get(row, "CLIENT_TCP_FLAGS", default=0)))
        server_f = int(float(_get(row, "SERVER_TCP_FLAGS", default=0)))
        tcp_flags_raw = client_f | server_f
    flags = parse_tcp_flags(tcp_flags_raw)

    # ── L7 proto ──────────────────────────────────────────────
    l7 = _get(row, "L7_PROTO", "l7_proto", default=0)

    # ── ICMP ──────────────────────────────────────────────────
    icmp_enc = _get(row, "ICMP_TYPE", "icmp_type", default=0)

    return {
        "protocol":          proto,
        "l7_proto":          bin_l7_proto(l7),
        "dst_port":          bin_port(dst_port),
        "pkt_size_bin":      bin_size(avg_pkt),
        "flow_duration_bin": bin_duration(dur_sec),
        "bytes_per_pkt_bin": bin_bytes_per_pkt(avg_pkt),
        "throughput_ratio":  bin_throughput_ratio(s2d_tput, d2s_tput),
        "retransmit_ratio":  bin_retransmit_ratio(retrans_pkts, total_pkts),
        "pkt_size_spread":   bin_pkt_spread(longest, shortest),
        "iat_avg_bin":       bin_iat(iat_avg),
        "icmp_type_bin":     bin_icmp_type(icmp_enc),
        **flags,  # flag_syn, flag_fin, flag_rst, flag_psh, flag_ack
    }

# ─────────────────────────────────────────────
# PERSIST MODEL
# ─────────────────────────────────────────────

def save_model(model: NaiveBayesModel, path: str):
    with open(path, "wb") as f:
        pickle.dump(model, f)
    print(f"[+] Model saved → {path}")

def load_model(path: str) -> NaiveBayesModel:
    if not os.path.exists(path):
        sys.exit(f"[!] Model file not found: {path}\n    Run training mode first.")
    with open(path, "rb") as f:
        return pickle.load(f)

# ─────────────────────────────────────────────
# MODE: TRAIN
# ─────────────────────────────────────────────

def mode_train(args):
    model_path = args.model
    label_col  = args.label_column

    # Load existing model to allow incremental training
    if os.path.exists(model_path) and not args.overwrite:
        print(f"[*] Loading existing model for incremental training: {model_path}")
        model = load_model(model_path)
    else:
        print("[*] Initialising new model.")
        model = NaiveBayesModel()

    for csv_path in args.datasets:
        if not os.path.exists(csv_path):
            print(f"[!] File not found, skipping: {csv_path}")
            continue
        print(f"[*] Processing: {csv_path}")
        count = 0
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            # Normalise headers (strip spaces, lowercase)
            reader.fieldnames = [h.strip().lower().replace(" ", "_")
                                 for h in (reader.fieldnames or [])]
            label_key = label_col.lower().replace(" ", "_")
            if label_key not in reader.fieldnames:
                sys.exit(f"[!] Label column '{label_col}' not found.\n"
                         f"    Available columns: {reader.fieldnames}")
            for row in reader:
                row = {k.strip().lower().replace(" ", "_"): v.strip()
                       for k, v in row.items()}
                label = row.get(label_key, "").strip()
                if not label:
                    continue
                features = extract_features_from_row(row)
                model.train(features, label)
                count += 1
        print(f"    → {count} flows ingested.")

    print(model.summary())
    save_model(model, model_path)

# ─────────────────────────────────────────────
# MODE: RUN (batch classification)
# ─────────────────────────────────────────────

def mode_run(args):
    model = load_model(args.model)
    print(model.summary())
    print()

    out_rows = []
    for csv_path in args.inputs:
        if not os.path.exists(csv_path):
            print(f"[!] File not found, skipping: {csv_path}")
            continue
        print(f"[*] Classifying: {csv_path}")
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            reader.fieldnames = [h.strip().lower().replace(" ", "_")
                                 for h in (reader.fieldnames or [])]
            for i, row in enumerate(reader, 1):
                row = {k.strip().lower().replace(" ", "_"): v.strip()
                       for k, v in row.items()}
                features  = extract_features_from_row(row)
                label, probs = model.predict(features)
                conf = probs.get(label, 0)
                flag = " ⚠ THREAT" if label.lower() not in ("benign", "normal", "safe") else ""
                print(f"  Flow {i:>5} → {label:<20} (conf: {conf:.2%}){flag}")
                row["predicted_class"]       = label
                row["prediction_confidence"] = f"{conf:.4f}"
                row["all_probabilities"]     = json.dumps(probs)
                out_rows.append(row)

    if args.output and out_rows:
        fieldnames = list(out_rows[0].keys())
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(out_rows)
        print(f"\n[+] Results saved → {args.output}")

# ─────────────────────────────────────────────
# LIVE CAPTURE — FLOW TRACKER
# ─────────────────────────────────────────────

@dataclass
class FlowRecord:
    protocol:    str
    dst_port:    int
    start_time:  float
    pkt_count:   int = 0
    total_bytes: int = 0
    syn:         int = 0
    fin:         int = 0
    rst:         int = 0

    def to_feature_dict(self) -> dict:
        duration  = time.time() - self.start_time
        bytes_pp  = (self.total_bytes / self.pkt_count) if self.pkt_count else 0
        return {
            "protocol":          self.protocol,
            "dst_port":          bin_port(self.dst_port),
            "pkt_size_bin":      bin_size(self.total_bytes),
            "flow_duration_bin": bin_duration(duration),
            "bytes_per_pkt_bin": bin_bytes_per_pkt(bytes_pp),
            "flag_syn":          str(int(self.syn > 0)),
            "flag_fin":          str(int(self.fin > 0)),
            "flag_rst":          str(int(self.rst > 0)),
        }

# ─────────────────────────────────────────────
# MODE: LIVE
# ─────────────────────────────────────────────

def mode_live(args):
    if not SCAPY_AVAILABLE:
        sys.exit(
            "[!] Scapy is required for live capture.\n"
            "    Install with: pip install scapy\n"
            "    Note: root/admin privileges are required."
        )

    model = load_model(args.model)
    print(model.summary())
    print(f"\n[*] Starting live capture on interface: {args.iface or 'default'}")
    print(f"    Flow timeout  : {args.flow_timeout}s")
    print(f"    Press Ctrl+C  to stop.\n")

    flows: dict[tuple, FlowRecord] = {}
    classified = 0

    def get_flow_key(pkt) -> Optional[tuple]:
        if IP not in pkt:
            return None
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "icmp" if ICMP in pkt else "other"
        sport = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0
        dport = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport if UDP in pkt else 0
        return (pkt[IP].src, pkt[IP].dst, sport, dport, proto)

    def flush_expired():
        now = time.time()
        expired = [k for k, v in flows.items()
                   if (now - v.start_time) > args.flow_timeout]
        for k in expired:
            classify_flow(k, flows.pop(k))

    def classify_flow(key: tuple, rec: FlowRecord):
        nonlocal classified
        features = rec.to_feature_dict()
        label, probs = model.predict(features)
        conf  = probs.get(label, 0)
        src, dst, sport, dport, proto = key
        flag  = "⚠  THREAT" if label.lower() not in ("benign", "normal", "safe") else "   benign"
        classified += 1
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] {flag}  {src}:{sport} → {dst}:{dport} "
              f"({proto.upper()})  class={label}  conf={conf:.2%}  "
              f"pkts={rec.pkt_count}  bytes={rec.total_bytes}")

    def process_pkt(pkt):
        key = get_flow_key(pkt)
        if key is None:
            return
        _, _, _, _, proto = key
        dport = key[3]
        if key not in flows:
            flows[key] = FlowRecord(
                protocol=proto, dst_port=dport, start_time=time.time()
            )
        rec = flows[key]
        rec.pkt_count   += 1
        rec.total_bytes += len(pkt)
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags & 0x02: rec.syn += 1
            if flags & 0x01: rec.fin += 1
            if flags & 0x04: rec.rst += 1
        # Classify immediately on FIN/RST (flow ended)
        if TCP in pkt and (pkt[TCP].flags & 0x01 or pkt[TCP].flags & 0x04):
            classify_flow(key, flows.pop(key))
        else:
            flush_expired()

    try:
        sniff(
            iface=args.iface or None,
            prn=process_pkt,
            store=False,
            filter="ip",
        )
    except KeyboardInterrupt:
        print(f"\n[*] Capture stopped. Flushing {len(flows)} active flows…")
        for k, v in flows.items():
            classify_flow(k, v)
        print(f"[+] Total flows classified: {classified}")
    except PermissionError:
        sys.exit("[!] Permission denied. Run with sudo / administrator privileges.")

# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Bayesian Network Traffic Threat Classifier",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("--model", default=MODEL_PATH,
                   help=f"Path to model file (default: {MODEL_PATH})")
    sub = p.add_subparsers(dest="mode", required=True)

    # ── train ──
    t = sub.add_parser("train", help="Train the model on labelled CSV datasets")
    t.add_argument("datasets", nargs="+", metavar="CSV",
                   help="One or more labelled CSV files")
    t.add_argument("--label-column", default="label",
                   help="Column name that contains the traffic class (default: label)")
    t.add_argument("--overwrite", action="store_true",
                   help="Overwrite existing model (default: incremental)")

    # ── run ──
    r = sub.add_parser("run", help="Classify flows in CSV file(s)")
    r.add_argument("inputs", nargs="+", metavar="CSV",
                   help="One or more unlabelled CSV files")
    r.add_argument("--output", "-o", metavar="FILE",
                   help="Write results to this CSV file")

    # ── live ──
    l = sub.add_parser("live", help="Capture and classify live network traffic")
    l.add_argument("--iface", "-i", default=None,
                   help="Network interface to sniff on (default: system default)")
    l.add_argument("--flow-timeout", type=float, default=30.0,
                   help="Seconds before an idle flow is classified (default: 30)")

    return p

def main():
    parser = build_parser()
    args   = parser.parse_args()

    if args.mode == "train":
        mode_train(args)
    elif args.mode == "run":
        mode_run(args)
    elif args.mode == "live":
        mode_live(args)

if __name__ == "__main__":
    main()
