# main.py
from __future__ import annotations
import argparse
import csv
import os
import time
from datetime import datetime
import serial

from modbus import extract_frames, parse_frame, crc16_modbus, crc_ok
from mapping import SLAVE_MODEL, normalize_addr, translate

def now_iso():
    return datetime.now().isoformat(timespec="milliseconds")

def hexdump(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="COM5")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--timeout", type=float, default=0.05)
    ap.add_argument("--outdir", default="output")
    ap.add_argument("--chunk", type=int, default=512)
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    raw_csv = os.path.join(args.outdir, "raw_frames.csv")
    tele_csv = os.path.join(args.outdir, "telemetry.csv")

    raw_fields = [
        "ts","slave_dec","slave_hex","fc","kind","addr_hex","addr_dec","qty",
        "byte_count","data_hex","frame_hex","crc_exp","crc_calc"
    ]
    tele_fields = [
        "ts","slave_dec","slave_hex","model","addr_raw_hex","addr_raw_dec",
        "addr_norm_hex","addr_norm_dec","tag","value","unit","quality","raw_data_hex"
    ]

    raw_exists = os.path.exists(raw_csv) and os.stat(raw_csv).st_size > 0
    tele_exists = os.path.exists(tele_csv) and os.stat(tele_csv).st_size > 0

    print(f"[{now_iso()}] Abriendo {args.port} @ {args.baud}...")
    ser = serial.Serial(args.port, args.baud, timeout=args.timeout)

    last_req = {}  # slave -> dict(addr,qty,ts)

    try:
        with open(raw_csv, "a", newline="", encoding="utf-8") as rf, \
             open(tele_csv, "a", newline="", encoding="utf-8") as tf:

            rw = csv.DictWriter(rf, fieldnames=raw_fields)
            tw = csv.DictWriter(tf, fieldnames=tele_fields)

            if not raw_exists:
                rw.writeheader()
            if not tele_exists:
                tw.writeheader()

            buf = bytearray()

            while True:
                chunk = ser.read(args.chunk)
                if not chunk:
                    continue
                buf.extend(chunk)

                frames = extract_frames(buf)

                for fr in frames:
                    # CRC numbers for audit
                    exp = int.from_bytes(fr[-2:], "little")
                    calc = crc16_modbus(fr[:-2])

                    mf = parse_frame(fr)
                    slave = mf.slave
                    fc = mf.fc

                    # raw log
                    rw.writerow({
                        "ts": now_iso(),
                        "slave_dec": slave,
                        "slave_hex": f"0x{slave:02X}",
                        "fc": fc,
                        "kind": mf.kind,
                        "addr_hex": (f"0x{mf.addr:04X}" if mf.addr is not None else ""),
                        "addr_dec": (mf.addr if mf.addr is not None else ""),
                        "qty": (mf.qty if mf.qty is not None else ""),
                        "byte_count": (mf.byte_count if mf.byte_count is not None else ""),
                        "data_hex": (hexdump(mf.data) if mf.data else ""),
                        "frame_hex": hexdump(fr),
                        "crc_exp": f"0x{exp:04X}",
                        "crc_calc": f"0x{calc:04X}",
                    })
                    rf.flush()

                    # pairing
                    if mf.kind == "request" and mf.addr is not None and mf.qty is not None:
                        last_req[slave] = {"addr": mf.addr, "qty": mf.qty, "ts": time.time(), "fc": fc}
                        print(f"[REQ] slave=0x{slave:02X} fc={fc} addr=0x{mf.addr:04X} qty={mf.qty}")
                        continue

                    if mf.kind == "response":
                        req = last_req.get(slave)
                        if not req:
                            # orphan response
                            tw.writerow({
                                "ts": now_iso(),
                                "slave_dec": slave,
                                "slave_hex": f"0x{slave:02X}",
                                "model": "",
                                "addr_raw_hex": "",
                                "addr_raw_dec": "",
                                "addr_norm_hex": "",
                                "addr_norm_dec": "",
                                "tag": "",
                                "value": "",
                                "unit": "",
                                "quality": "ORPHAN_RSP",
                                "raw_data_hex": hexdump(mf.data),
                            })
                            tf.flush()
                            print(f"[RSP] slave=0x{slave:02X} orphan data={hexdump(mf.data)}")
                            continue

                        addr_raw = req["addr"]
                        model = SLAVE_MODEL.get(slave, "")
                        addr_norm = normalize_addr(model, addr_raw) if model else addr_raw

                        tag, val, unit = translate(model, addr_norm, mf.data)

                        # quality flags
                        quality = "OK_MAP" if (tag and val is not None) else ("NO_MAP" if not tag else "DECODE_FAIL")

                        tw.writerow({
                            "ts": now_iso(),
                            "slave_dec": slave,
                            "slave_hex": f"0x{slave:02X}",
                            "model": model,
                            "addr_raw_hex": f"0x{addr_raw:04X}",
                            "addr_raw_dec": addr_raw,
                            "addr_norm_hex": f"0x{addr_norm:04X}",
                            "addr_norm_dec": addr_norm,
                            "tag": tag,
                            "value": (val if val is not None else ""),
                            "unit": unit,
                            "quality": quality,
                            "raw_data_hex": hexdump(mf.data),
                        })
                        tf.flush()

                        if quality == "OK_MAP":
                            print(f"[RSP] slave=0x{slave:02X} {model} {tag}={val} {unit}".strip())
                        else:
                            print(f"[RSP] slave=0x{slave:02X} addr=0x{addr_raw:04X} data={hexdump(mf.data)} ({quality})")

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
