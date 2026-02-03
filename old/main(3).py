from __future__ import annotations

import argparse
import csv
import os
import time
from datetime import datetime
import serial

from modbus import extract_frames, parse_frame, crc16_modbus
from mapping import resolve_model, translate, translate_pm8600_sequence


# ============================================================
# 1) Utilidades
# ============================================================

def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def hexdump(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


# ============================================================
# 2) Output: directorios y writers
# ============================================================

def ensure_outdir(outdir: str) -> tuple[str, str]:
    os.makedirs(outdir, exist_ok=True)
    raw_csv = os.path.join(outdir, "raw_frames.csv")
    tele_csv = os.path.join(outdir, "telemetry.csv")
    return raw_csv, tele_csv


def init_writers(raw_csv: str, tele_csv: str):
    raw_fields = [
        "ts","slave_dec","slave_hex","fc","kind","addr_hex","addr_dec","qty",
        "byte_count","data_hex","frame_hex","crc_exp","crc_calc"
    ]

    tele_fields = [
        "ts","slave_dec","slave_hex","model",
        "addr_raw_hex","addr_raw_dec",
        "addr_norm_hex","addr_norm_dec",
        "tag","value","unit","quality","raw_data_hex"
    ]

    raw_exists = os.path.exists(raw_csv) and os.stat(raw_csv).st_size > 0
    tele_exists = os.path.exists(tele_csv) and os.stat(tele_csv).st_size > 0

    rf = open(raw_csv, "a", newline="", encoding="utf-8")
    tf = open(tele_csv, "a", newline="", encoding="utf-8")

    rw = csv.DictWriter(rf, fieldnames=raw_fields)
    tw = csv.DictWriter(tf, fieldnames=tele_fields)

    if not raw_exists:
        rw.writeheader()
        rf.flush()

    if not tele_exists:
        tw.writeheader()
        tf.flush()

    return rf, tf, rw, tw


# ============================================================
# 3) Logging
# ============================================================

def log_raw_frame(rw, rf, mf, fr: bytes):
    exp = int.from_bytes(fr[-2:], "little")
    calc = crc16_modbus(fr[:-2])

    rw.writerow({
        "ts": now_iso(),
        "slave_dec": mf.slave,
        "slave_hex": f"0x{mf.slave:02X}",
        "fc": mf.fc,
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


def log_orphan_response(tw, tf, slave: int, data: bytes, model: str = ""):
    tw.writerow({
        "ts": now_iso(),
        "slave_dec": slave,
        "slave_hex": f"0x{slave:02X}",
        "model": model,
        "addr_raw_hex": "",
        "addr_raw_dec": "",
        "addr_norm_hex": "",
        "addr_norm_dec": "",
        "tag": "",
        "value": "",
        "unit": "",
        "quality": "ORPHAN_RSP",
        "raw_data_hex": hexdump(data),
    })
    tf.flush()


def log_telemetry(tw, tf, slave: int, model: str, addr_raw: int, data: bytes, tag: str, val, unit: str, quality: str):
    addr_norm = addr_raw  # normalización vive en mapping, por ahora dejamos igual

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
        "raw_data_hex": hexdump(data),
    })
    tf.flush()


def compute_quality(model: str, tag: str, val) -> str:
    if not model or model == "UNKNOWN":
        return "NO_MODEL"
    if not tag:
        return "NO_MAP"
    if val is None:
        return "DECODE_FAIL"
    return "OK_MAP"


# ============================================================
# 4) PM8600: Collector robusto (acepta request o arranque “en frío”)
# ============================================================

PM8600_TRIGGER_ADDR = 0x00E5
PM8600_EXPECTED_FRAMES = 10
PM8600_TIMEOUT_S = 2.0


def flush_pm8600_cycle(tw, tf, *, slave: int, addr_raw: int, frames: list[bytes], quality: str):
    """
    Una fila por variable traducida.
    """
    items = translate_pm8600_sequence(frames)  # [(tag,val,unit), ...]
    for tag, val, unit in items:
        q = "OK_MAP" if quality == "OK_SEQ" else quality
        log_telemetry(tw, tf, slave, "PM8600", addr_raw, b"", tag, val, unit, q)


# ============================================================
# 5) Loop principal
# ============================================================

def run_loop(ser, rf, tf, rw, tw, chunk_size: int):
    buf = bytearray()

    last_req: dict[int, dict] = {}  # slave -> {addr, qty, ts, fc}

    # PM8600 state por slave:
    # {"addr": int, "deadline": float, "frames": [bytes,...]}
    pm8600_pending: dict[int, dict] = {}

    while True:
        # 5.1) Timeout PM8600 (no bloquear jamás)
        now = time.time()
        expired = [s for s, st in pm8600_pending.items() if now >= st["deadline"]]
        for slave in expired:
            st = pm8600_pending.pop(slave, None)
            if st:
                flush_pm8600_cycle(
                    tw, tf,
                    slave=slave,
                    addr_raw=st["addr"],
                    frames=st["frames"],
                    quality=f"PARTIAL_SEQ_TIMEOUT_{len(st['frames'])}/{PM8600_EXPECTED_FRAMES}",
                )
                print(f"[PM8600] slave=0x{slave:02X} flush PARTIAL timeout ({len(st['frames'])}/{PM8600_EXPECTED_FRAMES})")

        # 5.2) Lectura serial
        chunk = ser.read(chunk_size)
        if not chunk:
            continue

        buf.extend(chunk)
        frames = extract_frames(buf)

        for fr in frames:
            mf = parse_frame(fr)

            # RAW audit
            log_raw_frame(rw, rf, mf, fr)

            # 5.3) Requests -> guardar pairing
            if mf.kind == "request" and mf.addr is not None and mf.qty is not None:
                last_req[mf.slave] = {"addr": mf.addr, "qty": mf.qty, "ts": time.time(), "fc": mf.fc}
                print(f"[REQ] slave=0x{mf.slave:02X} fc={mf.fc} addr=0x{mf.addr:04X} qty={mf.qty}")

                # Si es PM8600 trigger, abre ciclo
                model = resolve_model(mf.slave)
                if model == "PM8600" and mf.fc == 3 and mf.addr == PM8600_TRIGGER_ADDR:
                    # si había algo viejo, flush parcial por evitar mezcla
                    if mf.slave in pm8600_pending:
                        st = pm8600_pending.pop(mf.slave)
                        flush_pm8600_cycle(
                            tw, tf,
                            slave=mf.slave,
                            addr_raw=st["addr"],
                            frames=st["frames"],
                            quality=f"PARTIAL_SEQ_NEW_TRIGGER_{len(st['frames'])}/{PM8600_EXPECTED_FRAMES}",
                        )
                        print(f"[PM8600] slave=0x{mf.slave:02X} flush PARTIAL new trigger ({len(st['frames'])}/{PM8600_EXPECTED_FRAMES})")

                    pm8600_pending[mf.slave] = {
                        "addr": mf.addr,
                        "deadline": time.time() + PM8600_TIMEOUT_S,
                        "frames": [],
                    }
                continue

            # 5.4) Responses
            if mf.kind == "response":
                model = resolve_model(mf.slave)

                # 5.4.a) PM8600: si hay ciclo abierto, acumula SIEMPRE
                if model == "PM8600":
                    # si no hay ciclo abierto (arrancaste en frío), abre “ciclo huérfano” igual
                    if mf.slave not in pm8600_pending:
                        pm8600_pending[mf.slave] = {
                            "addr": PM8600_TRIGGER_ADDR,
                            "deadline": time.time() + PM8600_TIMEOUT_S,
                            "frames": [],
                        }

                    st = pm8600_pending[mf.slave]
                    st["frames"].append(mf.data)

                    if len(st["frames"]) >= PM8600_EXPECTED_FRAMES:
                        pm8600_pending.pop(mf.slave, None)
                        flush_pm8600_cycle(
                            tw, tf,
                            slave=mf.slave,
                            addr_raw=st["addr"],
                            frames=st["frames"][:PM8600_EXPECTED_FRAMES],
                            quality="OK_SEQ",
                        )
                        print(f"[PM8600] slave=0x{mf.slave:02X} flush OK ({PM8600_EXPECTED_FRAMES}/{PM8600_EXPECTED_FRAMES})")
                    continue

                # 5.4.b) Modelos normales: pairing por last_req
                req = last_req.get(mf.slave)
                if not req:
                    # Esto pasa MUCHO cuando partes escuchando a mitad del bus.
                    log_orphan_response(tw, tf, mf.slave, mf.data, model=model)
                    print(f"[RSP] slave=0x{mf.slave:02X} orphan ({model}) data={hexdump(mf.data)}")
                    continue

                addr_raw = req["addr"]
                tag, val, unit = translate(model, addr_raw, mf.data)
                quality = compute_quality(model, tag, val)

                log_telemetry(tw, tf, mf.slave, model, addr_raw, mf.data, tag, val, unit, quality)

                if quality == "OK_MAP":
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} {tag}={val} {unit}".strip())
                else:
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} addr=0x{addr_raw:04X} data={hexdump(mf.data)} ({quality})")

            elif mf.kind == "exception":
                print(f"[EXC] slave=0x{mf.slave:02X} fc=0x{mf.fc:02X} code={mf.exception_code}")


# ============================================================
# 6) CLI / Entrypoint
# ============================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="COM5")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--timeout", type=float, default=0.05)
    ap.add_argument("--outdir", default="output")
    ap.add_argument("--chunk", type=int, default=512)
    args = ap.parse_args()

    raw_csv, tele_csv = ensure_outdir(args.outdir)

    print(f"[{now_iso()}] Abriendo {args.port} @ {args.baud}...")
    ser = serial.Serial(args.port, args.baud, timeout=args.timeout)

    rf = tf = None
    try:
        rf, tf, rw, tw = init_writers(raw_csv, tele_csv)
        run_loop(ser, rf, tf, rw, tw, args.chunk)

    except KeyboardInterrupt:
        print(f"\n[{now_iso()}] Stop por teclado.")
    finally:
        try:
            if rf: rf.close()
            if tf: tf.close()
        except Exception:
            pass
        try:
            ser.close()
        except Exception:
            pass
        print(f"[{now_iso()}] Puerto cerrado.")


if __name__ == "__main__":
    main()
