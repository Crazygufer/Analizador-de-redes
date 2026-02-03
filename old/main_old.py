from __future__ import annotations

import argparse
import csv
import os
import time
from datetime import datetime
import serial

from modbus import extract_frames, parse_frame, crc16_modbus
from mvp_sniffer.mapping_old import resolve_model, translate


# ============================================================
# 1) Utilidades base (timestamp, hexdump, paths)
# ============================================================

def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def hexdump(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


def ensure_outdir(outdir: str) -> tuple[str, str]:
    """
    Crea carpeta de salida y define rutas de CSV.
    """
    os.makedirs(outdir, exist_ok=True)
    raw_csv = os.path.join(outdir, "raw_frames.csv")
    tele_csv = os.path.join(outdir, "telemetry.csv")
    return raw_csv, tele_csv


# ============================================================
# 2) CSV Writers (headers + flush)
# ============================================================

def init_writers(raw_csv: str, tele_csv: str):
    """
    Inicializa CSV de auditoría RAW y CSV de telemetría.
    """
    raw_fields = [
        "ts","slave_dec","slave_hex","fc","kind","addr_hex","addr_dec","qty",
        "byte_count","data_hex","frame_hex","crc_exp","crc_calc"
    ]

    # Nota: addr_norm se deja igual a addr_raw porque la normalización vive en mapping.
    # Si luego quieres auditar addr_norm real, se puede exponer desde mapping sin ensuciar main.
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
# 3) Logging (RAW / Telemetry)
# ============================================================

def log_raw_frame(rw, rf, mf, fr: bytes):
    """
    Auditoría forense: loguea cada frame CRC-OK parseado.
    """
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


def log_orphan_response(tw, tf, slave: int, data: bytes):
    """
    Response sin request previo (pérdida de request, desincronización o tráfico fuera de scope).
    """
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
        "raw_data_hex": hexdump(data),
    })
    tf.flush()


def log_telemetry(tw, tf, slave: int, model: str, addr_raw: int, data: bytes,
                  tag: str, val, unit: str, quality: str):
    """
    Telemetría (modelo, dirección, tag, valor, unidad, calidad).
    """
    addr_norm = addr_raw  # contrato Opción 1: main no normaliza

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


# ============================================================
# 4) Calidad (flags de negocio)
# ============================================================

def compute_quality(model: str, tag: str, val) -> str:
    """
    Normaliza el estado de la medición.
    """
    if not model or model == "UNKNOWN":
        return "NO_MODEL"
    if not tag:
        return "NO_MAP"
    if val is None:
        return "DECODE_FAIL"
    return "OK_MAP"


# ============================================================
# 5) Loop principal (Serial -> Frames -> Pairing -> Mapping)
# ============================================================

def run_loop(ser, rf, tf, rw, tw, chunk_size: int):
    """
    Orquestador:
      - lee bytes del puerto
      - extrae frames CRC-OK
      - registra auditoría RAW
      - pareo request/response por slave
      - delega la interpretación a mapping.translate()
    """
    buf = bytearray()
    last_req: dict[int, dict] = {}  # slave -> {addr, qty, ts, fc}

    while True:
        chunk = ser.read(chunk_size)
        if not chunk:
            continue

        buf.extend(chunk)
        frames = extract_frames(buf)

        for fr in frames:
            mf = parse_frame(fr)

            # 1) Auditoría RAW (siempre)
            log_raw_frame(rw, rf, mf, fr)

            # 2) Guardar último request por slave
            if mf.kind == "request" and mf.addr is not None and mf.qty is not None:
                last_req[mf.slave] = {"addr": mf.addr, "qty": mf.qty, "ts": time.time(), "fc": mf.fc}
                print(f"[REQ] slave=0x{mf.slave:02X} fc={mf.fc} addr=0x{mf.addr:04X} qty={mf.qty}")
                continue

            # 3) Response -> mapping (AHORA devuelve LISTA de mediciones)
            if mf.kind == "response":
                req = last_req.get(mf.slave)
                if not req:
                    log_orphan_response(tw, tf, mf.slave, mf.data)
                    print(f"[RSP] slave=0x{mf.slave:02X} orphan data={hexdump(mf.data)}")
                    continue

                addr_raw = req["addr"]

                # Contrato limpio: el modelo se resuelve por slave; mapping se encarga del "cómo decodificar"
                model = resolve_model(mf.slave)

                # 🔑 CAMBIO: translate ahora devuelve List[(tag,val,unit)]
                results = translate(model, addr_raw, mf.data)

                # Si no hay resultados, dejamos un NO_MAP "agregado" para la respuesta completa
                if not results:
                    quality = compute_quality(model, "", None)
                    log_telemetry(
                        tw, tf,
                        mf.slave, model,
                        addr_raw, mf.data,
                        "", None, "", quality
                    )
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} addr=0x{addr_raw:04X} data={hexdump(mf.data)} ({quality})")
                    continue

                # Si hay múltiples (PM8600), escribimos 1 fila por variable
                ok_any = False
                for tag, val, unit in results:
                    quality = compute_quality(model, tag, val)
                    log_telemetry(tw, tf, mf.slave, model, addr_raw, mf.data, tag, val, unit, quality)
                    ok_any = ok_any or (quality == "OK_MAP")

                if ok_any:
                    # Mensaje compacto: si son muchos tags, no spameamos toda la consola
                    if len(results) == 1:
                        tag, val, unit = results[0]
                        print(f"[RSP] slave=0x{mf.slave:02X} {model} {tag}={val} {unit}".strip())
                    else:
                        print(f"[RSP] slave=0x{mf.slave:02X} {model} block@0x{addr_raw:04X} decoded={len(results)} tags")
                else:
                    print(f"[RSP] slave=0x{mf.slave:02X} {model} addr=0x{addr_raw:04X} data={hexdump(mf.data)} (DECODE_FAIL)")

            elif mf.kind == "exception":
                print(f"[EXC] slave=0x{mf.slave:02X} fc=0x{mf.fc:02X} code={mf.exception_code}")


# ============================================================
# 6) Entry point (CLI + recursos)
# ============================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="COM6")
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
            if rf:
                rf.close()
            if tf:
                tf.close()
        except Exception:
            pass
        try:
            ser.close()
        except Exception:
            pass
        print(f"[{now_iso()}] Puerto cerrado.")


if __name__ == "__main__":
    main()
