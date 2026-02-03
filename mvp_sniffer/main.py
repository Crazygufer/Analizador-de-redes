from __future__ import annotations

import argparse
import time
from datetime import datetime
import serial

from modbus import extract_frames, parse_frame, crc16_modbus
from mapping import resolve_model, translate, translate_pm8600_sequence

from writers import CsvWriters, TelemetryRow
from collector_tcp import collect_cycle, TCPPollConfig


# ============================================================
# Utilidades
# ============================================================

def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def hexdump(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


def compute_quality(model: str, tag: str, val) -> str:
    if not model or model == "UNKNOWN":
        return "NO_MODEL"
    if not tag:
        return "NO_MAP"
    if val is None:
        return "DECODE_FAIL"
    return "OK_MAP"


# ============================================================
# PM8600 robusto
# ============================================================

PM8600_TRIGGER_ADDR = 0x00E5
PM8600_EXPECTED_FRAMES = 10
PM8600_TIMEOUT_S = 2.0


def flush_pm8600_cycle(writer: CsvWriters, *, ts: str, slave: int, frames: list[bytes], quality: str):
    items = translate_pm8600_sequence(frames)  # [(tag,val,unit), ...]
    device_id = writer.assets.resolve_device_id("serial", str(slave))
    for tag, val, unit in items:
        q = "OK_MAP" if quality == "OK_SEQ" else quality
        writer.log_telemetry(TelemetryRow(
            ts=ts,
            transport="serial",
            source_id=str(slave),
            source_ip="",
            device_id=device_id,
            model="PM8600",
            addr_raw=PM8600_TRIGGER_ADDR,
            tag=tag,
            value=val,
            unit=unit,
            quality=q,
            raw_data_hex="",
        ))


# ============================================================
# Loop SERIAL (sniffer)
# ============================================================

def run_serial_loop(ser, writer: CsvWriters, chunk_size: int):
    buf = bytearray()
    last_req: dict[int, dict] = {}  # slave -> {addr, qty, ts, fc}
    pm8600_pending: dict[int, dict] = {}

    while True:
        # Timeout PM8600
        now = time.time()
        expired = [s for s, st in pm8600_pending.items() if now >= st["deadline"]]
        for slave in expired:
            st = pm8600_pending.pop(slave, None)
            if st:
                flush_pm8600_cycle(
                    writer,
                    ts=now_iso(),
                    slave=slave,
                    frames=st["frames"],
                    quality=f"PARTIAL_SEQ_TIMEOUT_{len(st['frames'])}/{PM8600_EXPECTED_FRAMES}",
                )
                print(f"[PM8600] slave=0x{slave:02X} flush PARTIAL timeout ({len(st['frames'])}/{PM8600_EXPECTED_FRAMES})")

        # lectura serial
        chunk = ser.read(chunk_size)
        if not chunk:
            continue

        buf.extend(chunk)
        frames = extract_frames(buf)

        for fr in frames:
            mf = parse_frame(fr)

            # RAW audit frame
            exp = int.from_bytes(fr[-2:], "little")
            calc = crc16_modbus(fr[:-2])
            writer.log_raw_frame(
                ts=now_iso(),
                mf=mf,
                fr=fr,
                crc_exp=exp,
                crc_calc=calc,
                hexdump_fn=hexdump
            )

            # Requests: pairing
            if mf.kind == "request" and mf.addr is not None and mf.qty is not None:
                last_req[mf.slave] = {"addr": mf.addr, "qty": mf.qty, "ts": time.time(), "fc": mf.fc}
                print(f"[REQ] slave=0x{mf.slave:02X} fc={mf.fc} addr=0x{mf.addr:04X} qty={mf.qty}")

                # PM8600 trigger abre ciclo
                model = resolve_model(mf.slave)
                if model == "PM8600" and mf.fc == 3 and mf.addr == PM8600_TRIGGER_ADDR:
                    if mf.slave in pm8600_pending:
                        st = pm8600_pending.pop(mf.slave)
                        flush_pm8600_cycle(
                            writer,
                            ts=now_iso(),
                            slave=mf.slave,
                            frames=st["frames"],
                            quality=f"PARTIAL_SEQ_NEW_TRIGGER_{len(st['frames'])}/{PM8600_EXPECTED_FRAMES}",
                        )
                        print(f"[PM8600] slave=0x{mf.slave:02X} flush PARTIAL new trigger ({len(st['frames'])}/{PM8600_EXPECTED_FRAMES})")

                    pm8600_pending[mf.slave] = {
                        "deadline": time.time() + PM8600_TIMEOUT_S,
                        "frames": [],
                    }
                continue

            # Responses
            if mf.kind == "response":
                model = resolve_model(mf.slave)

                # PM8600: acumula frames
                if model == "PM8600":
                    if mf.slave not in pm8600_pending:
                        pm8600_pending[mf.slave] = {
                            "deadline": time.time() + PM8600_TIMEOUT_S,
                            "frames": [],
                        }

                    st = pm8600_pending[mf.slave]
                    st["frames"].append(mf.data)

                    if len(st["frames"]) >= PM8600_EXPECTED_FRAMES:
                        pm8600_pending.pop(mf.slave, None)
                        flush_pm8600_cycle(
                            writer,
                            ts=now_iso(),
                            slave=mf.slave,
                            frames=st["frames"][:PM8600_EXPECTED_FRAMES],
                            quality="OK_SEQ",
                        )
                        print(f"[PM8600] slave=0x{mf.slave:02X} flush OK ({PM8600_EXPECTED_FRAMES}/{PM8600_EXPECTED_FRAMES})")
                    continue

                # otros modelos: pairing
                req = last_req.get(mf.slave)
                if not req:
                    writer.log_orphan_response(
                        ts=now_iso(),
                        slave_dec=mf.slave,
                        data_hex=hexdump(mf.data),
                        model=model
                    )
                    print(f"[RSP] slave=0x{mf.slave:02X} orphan ({model}) data={hexdump(mf.data)}")
                    continue

                addr_raw = req["addr"]
                tag, val, unit = translate(model, addr_raw, mf.data)
                quality = compute_quality(model, tag, val)

                device_id = writer.assets.resolve_device_id("serial", str(mf.slave))
                writer.log_telemetry(TelemetryRow(
                    ts=now_iso(),
                    transport="serial",
                    source_id=str(mf.slave),
                    source_ip="",
                    device_id=device_id,
                    model=model,
                    addr_raw=addr_raw,
                    tag=tag,
                    value=val,
                    unit=unit,
                    quality=quality,
                    raw_data_hex=hexdump(mf.data),
                ))

                if quality == "OK_MAP":
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} {tag}={val} {unit}".strip())
                else:
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} addr=0x{addr_raw:04X} data={hexdump(mf.data)} ({quality})")

            elif mf.kind == "exception":
                print(f"[EXC] slave=0x{mf.slave:02X} fc=0x{mf.fc:02X} code={mf.exception_code}")


# ============================================================
# Loop TCP polling
# ============================================================

def run_tcp_poll(writer: CsvWriters, *, interval_s: float, cfg: TCPPollConfig):
    while True:
        for model, ip, addr_raw, tag, val, unit in collect_cycle(cfg):
            quality = compute_quality(model, tag, val)
            device_id = writer.assets.resolve_device_id("tcp", ip)

            writer.log_telemetry(TelemetryRow(
                ts=now_iso(),
                transport="tcp",
                source_id=ip,          # clave real: IP completa
                source_ip=ip,
                device_id=device_id,
                model=model,
                addr_raw=addr_raw,
                tag=tag,
                value=val,
                unit=unit,
                quality=quality,
                raw_data_hex="",       # TCP no guarda trama cruda
            ))

            if quality == "OK_MAP":
                print(f"[TCP] {ip} {tag}={val} {unit}".strip())
            else:
                print(f"[TCP] {ip} {tag} ({quality})")

        time.sleep(interval_s)


# ============================================================
# Entrypoint
# ============================================================

def main():
    ap = argparse.ArgumentParser()

    ap.add_argument("--mode", choices=["serial", "tcp"], default="serial")
    ap.add_argument("--outdir", default="output")

    # SERIAL
    ap.add_argument("--port", default="COM5")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--timeout", type=float, default=0.05)
    ap.add_argument("--chunk", type=int, default=512)

    # TCP
    ap.add_argument("--tcp_interval", type=float, default=2.0)
    ap.add_argument("--tcp_unit", type=int, default=255)
    ap.add_argument("--tcp_timeout", type=float, default=2.0)
    ap.add_argument("--tcp_retries", type=int, default=2)

    # Assets
    ap.add_argument("--assets", default="assets.csv")

    args = ap.parse_args()

    writer = CsvWriters(args.outdir, assets_csv=args.assets)

    ser = None
    try:
        if args.mode == "serial":
            print(f"[{now_iso()}] Modo SERIAL. Abriendo {args.port} @ {args.baud}...")
            ser = serial.Serial(args.port, args.baud, timeout=args.timeout)
            run_serial_loop(ser, writer, args.chunk)
        else:
            print(f"[{now_iso()}] Modo TCP. interval={args.tcp_interval}s unit={args.tcp_unit} timeout={args.tcp_timeout}s retries={args.tcp_retries}")
            cfg = TCPPollConfig(
                unit_id=args.tcp_unit,
                timeout_s=args.tcp_timeout,
                retries=args.tcp_retries,
            )
            run_tcp_poll(writer, interval_s=args.tcp_interval, cfg=cfg)

    except KeyboardInterrupt:
        print(f"\n[{now_iso()}] Stop por teclado.")
    finally:
        try:
            if ser:
                ser.close()
        except Exception:
            pass
        writer.close()
        print(f"[{now_iso()}] Cerrado.")


if __name__ == "__main__":
    main()
