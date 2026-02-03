# -*- coding: utf-8 -*-
"""
Modbus RTU Sniffer/Decoder for LoRa-concatenated serial stream.

- Reads from COM port
- Extracts Modbus RTU frames by CRC scanning (robust against concatenation/fragmentation/garbage)
- Writes raw_frames.csv (all CRC-OK frames)
- Pairs request->response per slave and writes measurements.csv (decoded values when mapping exists)

Usage:
  py modbus_lora_sniffer.py --port COM3 --baud 9600

Tip:
  If you see no data, verify COM port and that no other program holds it (PermissionError).
"""

import argparse
import csv
import os
import time
from datetime import datetime
from typing import Dict, Optional, Tuple, List

import serial


# -----------------------------
# Helpers
# -----------------------------
def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def hexdump(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


def crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF


def crc_ok(frame: bytes) -> Tuple[bool, str, str]:
    if len(frame) < 4:
        return False, "", ""
    expected = int.from_bytes(frame[-2:], "little", signed=False)
    calc = crc16_modbus(frame[:-2])
    return (expected == calc), f"0x{expected:04X}", f"0x{calc:04X}"


# -----------------------------
# Stream frame extraction
# -----------------------------
def extract_modbus_frames(buf: bytearray, allowed_fc={3, 4, 16}) -> List[bytes]:
    """
    Extract Modbus RTU frames from a continuous byte stream by CRC scanning.

    Supports:
      - Requests FC03/04 fixed length 8 bytes
      - Responses FC03/04 variable length = 3 + byte_count + 2
      - (Optionally FC16 can be added; for now included in allowed_fc but not fully parsed)
    """
    frames: List[bytes] = []

    while len(buf) >= 5:
        slave = buf[0]
        fc = buf[1]

        # Quick plausibility
        if not (1 <= slave <= 247):
            del buf[0]
            continue
        if fc not in allowed_fc and not (fc & 0x80):  # allow exceptions later if needed
            del buf[0]
            continue

        candidates = []

        # Exception response (fc | 0x80): 5 bytes (optional)
        if (fc & 0x80) and len(buf) >= 5:
            candidates.append(5)

        # FC03/04 response: 3 + bc + 2
        if fc in (3, 4) and len(buf) >= 5:
            bc = buf[2]
            if bc <= 250:
                exp_len = 3 + bc + 2
                if exp_len >= 5:
                    candidates.append(exp_len)

        # FC03/04 request: 8 bytes
        if fc in (3, 4) and len(buf) >= 8:
            candidates.append(8)

        found = False
        for L in sorted(set(candidates)):
            if len(buf) < L:
                continue
            cand = bytes(buf[:L])
            ok, _, _ = crc_ok(cand)
            if ok:
                frames.append(cand)
                del buf[:L]
                found = True
                break

        if not found:
            # resync: drop one byte
            del buf[0]

    return frames


# -----------------------------
# Modbus parsing (minimal)
# -----------------------------
def parse_frame(frame: bytes) -> Dict:
    """
    Parse minimal Modbus RTU fields for FC03/04 request/response.
    """
    slave = frame[0]
    fc = frame[1]

    out = {
        "slave": slave,
        "fc": fc,
        "type": "unknown",
        "start_addr": None,
        "qty": None,
        "byte_count": None,
        "data": b"",
        "exception_code": None,
    }

    # Exception: [slave][fc|0x80][exc][crc][crc]
    if (fc & 0x80) and len(frame) == 5:
        out["type"] = "exception"
        out["exception_code"] = frame[2]
        return out

    # Request FC03/04: 8 bytes
    if fc in (3, 4) and len(frame) == 8:
        addr = int.from_bytes(frame[2:4], "big", signed=False)
        qty = int.from_bytes(frame[4:6], "big", signed=False)
        out["type"] = "request"
        out["start_addr"] = addr
        out["qty"] = qty
        return out

    # Response FC03/04: [slave][fc][bc][data...][crc][crc]
    if fc in (3, 4) and len(frame) >= 5:
        bc = frame[2]
        data = frame[3:-2]
        out["type"] = "response"
        out["byte_count"] = bc
        out["data"] = data
        return out

    return out


# -----------------------------
# Decoding values (mapping)
# -----------------------------
def u16(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=False)


def i16(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=True)


def u32_be(b: bytes) -> int:
    # b = 4 bytes AB CD
    return int.from_bytes(b, "big", signed=False)


def i32_be(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=True)


def u32_word_swap(b: bytes) -> int:
    # b = 4 bytes AB CD -> swap words => CD AB (i.e., [C D A B] ???)
    # Word swap: [A B][C D] -> [C D][A B]
    return int.from_bytes(b[2:4] + b[0:2], "big", signed=False)


def i32_word_swap(b: bytes) -> int:
    return int.from_bytes(b[2:4] + b[0:2], "big", signed=True)


def f32_be(b: bytes) -> float:
    import struct
    return struct.unpack(">f", b)[0]


def f32_word_swap(b: bytes) -> float:
    import struct
    return struct.unpack(">f", b[2:4] + b[0:2])[0]


# Minimal example mappings.
# You should extend this with your real maps per model.
# Address in MAPs is often "base-1" in docs; your captured addr is base-0.
# We'll store BASE-0 (what Modbus request uses).
REGISTER_MAPS = {
    # Example: DZS320: many values listed as decimal addresses like 5398 etc.
    # If your doc says 5398, your Modbus addr may be 5398 (base-0) OR 5397 (base-1).
    # We'll handle both by trying addr and addr+1 when looking up.
    "DZS320": {
        5398: {"name": "IC_phase_current", "type": "u32", "scale": 0.01, "unit": "A"},
        5396: {"name": "IB_phase_current", "type": "u32", "scale": 0.01, "unit": "A"},
        5394: {"name": "IA_phase_current", "type": "u32", "scale": 0.01, "unit": "A"},
    },
    # Example placeholders:
    "DZS900": {
        # 0x4000 == 16384 decimal
        0x4000: {"name": "some_metric_4000", "type": "u32", "scale": 1.0, "unit": ""},
        0x4006: {"name": "some_metric_4006", "type": "u32", "scale": 1.0, "unit": ""},
    },
    "ME631": {
        # Example: voltage floats
        0x0FA6: {"name": "Vab", "type": "f32", "endian": "BE", "unit": "V"},
        0x0FBE: {"name": "Vbc", "type": "f32", "endian": "BE", "unit": "V"},
    },
    "PM5100": {
        # Fill from your XLS mapping later
    }
}

# Slave -> model (fill from your Excel)
# You MUST set this to get meaningful decoded values.
SLAVE_MODEL = {
    # examples; replace with your real mapping
    # 0x2E: "DZS320",
    # 0x2F: "DZS320",
    # 0x30: "DZS320",
    # 0x21: "ME631",
    # 0x1D: "ME631",
}


def lookup_register(model: str, addr: int) -> Optional[dict]:
    m = REGISTER_MAPS.get(model, {})
    if addr in m:
        return m[addr]
    # common vendor docs are base-1; try +-1 heuristics
    if (addr + 1) in m:
        return m[addr + 1]
    if (addr - 1) in m:
        return m[addr - 1]
    return None


def decode_value(spec: dict, data: bytes):
    """
    Decode based on spec. data is raw bytes from response (big-endian as received).
    """
    dtype = spec.get("type", "u32")
    scale = float(spec.get("scale", 1.0))
    endian = spec.get("endian", "BE")  # for floats mainly

    if dtype in ("u16", "i16"):
        if len(data) < 2:
            return None
        val = u16(data[:2]) if dtype == "u16" else i16(data[:2])
        return val * scale

    # Most of your current captures are 4 bytes (qty=2 => bc=4)
    if len(data) < 4:
        return None
    b4 = data[:4]

    if dtype == "u32":
        # Try big-endian first
        val = u32_be(b4)
        return val * scale
    if dtype == "i32":
        val = i32_be(b4)
        return val * scale
    if dtype == "u32_ws":
        val = u32_word_swap(b4)
        return val * scale
    if dtype == "i32_ws":
        val = i32_word_swap(b4)
        return val * scale
    if dtype == "f32":
        # endian is about word swap here
        if endian.upper() in ("BE", "ABCD"):
            val = f32_be(b4)
        elif endian.upper() in ("WS", "CDAB", "WORDSWAP"):
            val = f32_word_swap(b4)
        else:
            val = f32_be(b4)
        return val * scale

    # fallback
    return None


# -----------------------------
# Main capture loop
# -----------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="COM5")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--timeout", type=float, default=0.05)
    ap.add_argument("--outdir", default="output")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    raw_path = os.path.join(args.outdir, "raw_frames.csv")
    meas_path = os.path.join(args.outdir, "measurements.csv")

    print(f"[{now_iso()}] Abriendo {args.port} @ {args.baud}...")

    ser = serial.Serial(args.port, args.baud, timeout=args.timeout)

    # CSV writers
    raw_fields = ["ts", "len", "crc_ok", "crc_expected", "crc_calc", "slave", "fc", "type",
                  "start_addr_hex", "start_addr_dec", "qty", "byte_count", "data_hex", "frame_hex"]
    meas_fields = ["ts", "slave_hex", "model", "addr_hex", "addr_dec", "name", "value", "unit", "raw_data_hex", "note"]

    raw_file_exists = os.path.exists(raw_path)
    meas_file_exists = os.path.exists(meas_path)

    last_req_by_slave: Dict[int, Dict] = {}

    try:
        with open(raw_path, "a", newline="", encoding="utf-8") as raw_f, \
             open(meas_path, "a", newline="", encoding="utf-8") as meas_f:

            raw_w = csv.DictWriter(raw_f, fieldnames=raw_fields)
            meas_w = csv.DictWriter(meas_f, fieldnames=meas_fields)

            if not raw_file_exists or os.stat(raw_path).st_size == 0:
                raw_w.writeheader()
            if not meas_file_exists or os.stat(meas_path).st_size == 0:
                meas_w.writeheader()

            buf = bytearray()
            while True:
                chunk = ser.read(512)
                if not chunk:
                    continue

                buf.extend(chunk)
                frames = extract_modbus_frames(buf)

                for frame in frames:
                    ok, exp, calc = crc_ok(frame)
                    p = parse_frame(frame)

                    slave = p["slave"]
                    fc = p["fc"]

                    start_addr = p["start_addr"]
                    qty = p["qty"]
                    bc = p["byte_count"]
                    data = p["data"]

                    raw_w.writerow({
                        "ts": now_iso(),
                        "len": len(frame),
                        "crc_ok": ok,
                        "crc_expected": exp,
                        "crc_calc": calc,
                        "slave": f"{slave}",
                        "fc": f"{fc}",
                        "type": p["type"],
                        "start_addr_hex": (f"0x{start_addr:04X}" if start_addr is not None else ""),
                        "start_addr_dec": (f"{start_addr}" if start_addr is not None else ""),
                        "qty": (f"{qty}" if qty is not None else ""),
                        "byte_count": (f"{bc}" if bc is not None else ""),
                        "data_hex": (hexdump(data) if data else ""),
                        "frame_hex": hexdump(frame),
                    })
                    raw_f.flush()

                    # Pairing logic for decoding
                    if p["type"] == "request" and start_addr is not None and qty is not None:
                        last_req_by_slave[slave] = {
                            "ts": time.time(),
                            "addr": start_addr,
                            "qty": qty,
                            "fc": fc
                        }
                        print(f"[REQ] slave=0x{slave:02X} fc={fc} addr=0x{start_addr:04X} qty={qty}")

                    elif p["type"] == "response":
                        req = last_req_by_slave.get(slave)
                        if not req:
                            # orphan response
                            meas_w.writerow({
                                "ts": now_iso(),
                                "slave_hex": f"0x{slave:02X}",
                                "model": "",
                                "addr_hex": "",
                                "addr_dec": "",
                                "name": "",
                                "value": "",
                                "unit": "",
                                "raw_data_hex": hexdump(data),
                                "note": "orphan_response_no_recent_request"
                            })
                            meas_f.flush()
                            print(f"[RSP] slave=0x{slave:02X} orphan bc={bc} data={hexdump(data)}")
                            continue

                        # verify expected bytecount if qty known
                        addr = req["addr"]
                        qty = req["qty"]
                        expected_bc = qty * 2
                        note = ""
                        if bc is not None and bc != expected_bc:
                            note = f"byte_count_mismatch expected={expected_bc} got={bc}"

                        model = SLAVE_MODEL.get(slave, "")
                        spec = lookup_register(model, addr) if model else None

                        if spec:
                            val = decode_value(spec, data)
                            name = spec.get("name", "")
                            unit = spec.get("unit", "")
                            if val is None:
                                note = (note + " " if note else "") + "decode_failed"
                            else:
                                meas_w.writerow({
                                    "ts": now_iso(),
                                    "slave_hex": f"0x{slave:02X}",
                                    "model": model,
                                    "addr_hex": f"0x{addr:04X}",
                                    "addr_dec": f"{addr}",
                                    "name": name,
                                    "value": f"{val}",
                                    "unit": unit,
                                    "raw_data_hex": hexdump(data),
                                    "note": note
                                })
                                meas_f.flush()
                                print(f"[RSP] slave=0x{slave:02X} {model} {name} @0x{addr:04X} = {val} {unit}".strip())
                        else:
                            # Unknown mapping (still valuable)
                            meas_w.writerow({
                                "ts": now_iso(),
                                "slave_hex": f"0x{slave:02X}",
                                "model": model,
                                "addr_hex": f"0x{addr:04X}",
                                "addr_dec": f"{addr}",
                                "name": "",
                                "value": "",
                                "unit": "",
                                "raw_data_hex": hexdump(data),
                                "note": (note + " " if note else "") + "no_register_map"
                            })
                            meas_f.flush()
                            print(f"[RSP] slave=0x{slave:02X} addr=0x{addr:04X} data={hexdump(data)} (no map)")

    except serial.SerialException as e:
        print(f"[{now_iso()}] ERROR Serial: {e}")
        print("Tip: 'Access denied' usually means another program holds COM port. Close it and retry.")
    except KeyboardInterrupt:
        print(f"\n[{now_iso()}] Stop por teclado.")
    finally:
        try:
            ser.close()
        except Exception:
            pass
        print(f"[{now_iso()}] Puerto cerrado.")


if __name__ == "__main__":
    main()
