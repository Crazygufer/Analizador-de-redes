# merge_telemetry_db.py
from __future__ import annotations

import argparse
import csv
import json
import os
import time
from typing import Dict, Tuple, Iterable, Optional

DB_FIELDS = ["ts", "device_id", "tag", "value", "unit", "quality", "transport"]

Key = Tuple[str, str, str, str]  # (ts, device_id, tag, transport)


def load_state(path: str) -> dict:
    if not os.path.exists(path):
        return {"files": {}}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_state(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def ensure_header(csv_path: str, fieldnames: list[str]) -> None:
    exists = os.path.exists(csv_path) and os.stat(csv_path).st_size > 0
    if exists:
        return
    os.makedirs(os.path.dirname(csv_path) or ".", exist_ok=True)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        f.flush()


def tail_keys_from_merged(merged_path: str, max_keys: int = 20000) -> set[Key]:
    """
    Carga un set de claves recientes para deduplicar. No es infinito (por memoria),
    pero es suficiente si tus fuentes no se "rebobinan" y sólo crecen.
    """
    keys: set[Key] = set()
    if not os.path.exists(merged_path) or os.stat(merged_path).st_size == 0:
        return keys

    # lectura simple: toma las últimas N líneas
    # estrategia: leer completo puede ser pesado; aquí hacemos aproximación: lee desde el final por bytes.
    with open(merged_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        block = 1024 * 64
        data = b""
        pos = size

        while pos > 0 and data.count(b"\n") < (max_keys + 1):
            pos = max(0, pos - block)
            f.seek(pos)
            chunk = f.read(min(block, size - pos))
            data = chunk + data

        lines = data.splitlines()
        # primera línea puede ser header; ignoramos si coincide
        for line in lines[-max_keys:]:
            try:
                s = line.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if not s or s.startswith("ts,device_id,tag"):
                continue
            parts = s.split(",")
            if len(parts) < 7:
                continue
            ts, device_id, tag, *_ = parts
            transport = parts[-1]
            keys.add((ts, device_id, tag, transport))

    return keys


def iter_new_rows(csv_path: str, start_offset: int) -> tuple[int, Iterable[dict]]:
    """
    Devuelve (nuevo_offset, iterador_de_filas_dict).
    Lee desde offset byte en archivo. Se asume archivo UTF-8 y CSV con header.
    """
    if not os.path.exists(csv_path) or os.stat(csv_path).st_size == 0:
        return start_offset, []

    f = open(csv_path, "r", encoding="utf-8", newline="")
    try:
        # Si offset es 0, partimos al inicio (leerá header)
        # Si offset > 0, continuamos desde ahí
        f.seek(start_offset)
        reader = csv.DictReader(f)
        # DictReader necesita header. Si partimos desde un offset intermedio,
        # el header no estará en esa posición. Solución:
        # - si offset > 0: leemos el header desde el inicio y luego reposicionamos.
        if start_offset > 0:
            f.seek(0)
            header_line = f.readline()
            header = [h.strip() for h in header_line.strip().split(",")]
            f.seek(start_offset)
            reader = csv.DictReader(f, fieldnames=header)
            # primera línea desde offset podría caer a mitad de línea. Evitamos basura:
            # si offset no está en inicio de línea, descartamos hasta el próximo newline.
            if start_offset != 0:
                _ = f.readline()

        def gen():
            for row in reader:
                yield row

        # nuevo offset al final del archivo (en bytes)
        f.seek(0, os.SEEK_END)
        new_off = f.tell()
        return new_off, gen()
    finally:
        # IMPORTANTE: el generador usa el file handle; no podemos cerrarlo aquí.
        # Alternativa: materializar filas en memoria. Lo hacemos para estabilidad.
        pass


def read_new_rows_materialized(csv_path: str, start_offset: int) -> tuple[int, list[dict]]:
    if not os.path.exists(csv_path) or os.stat(csv_path).st_size == 0:
        return start_offset, []

    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        if start_offset > 0:
            f.seek(0)
            header_line = f.readline()
            header = [h.strip() for h in header_line.strip().split(",")]
            f.seek(start_offset)
            if start_offset != 0:
                _ = f.readline()
            reader = csv.DictReader(f, fieldnames=header)
        else:
            reader = csv.DictReader(f)

        rows = [r for r in reader]

        f.seek(0, os.SEEK_END)
        new_off = f.tell()

    return new_off, rows


def normalize_row(row: dict) -> Optional[dict]:
    """
    Normaliza y filtra filas incompletas.
    """
    if not row:
        return None
    ts = (row.get("ts") or "").strip()
    device_id = (row.get("device_id") or "").strip()
    tag = (row.get("tag") or "").strip()
    transport = (row.get("transport") or "").strip()
    if not ts or not device_id or not tag or not transport:
        return None

    out = {
        "ts": ts,
        "device_id": device_id,
        "tag": tag,
        "value": (row.get("value") or "").strip(),
        "unit": (row.get("unit") or "").strip(),
        "quality": (row.get("quality") or "").strip(),
        "transport": transport,
    }
    return out


def row_key(r: dict) -> Key:
    return (r["ts"], r["device_id"], r["tag"], r["transport"])


def merge_once(serial_db: str, tcp_db: str, merged_out: str, state_path: str, dedup_window_keys: int = 20000) -> int:
    """
    Retorna cantidad de filas agregadas.
    """
    ensure_header(merged_out, DB_FIELDS)
    state = load_state(state_path)
    files = state.setdefault("files", {})

    off_serial = int(files.get(serial_db, 0))
    off_tcp = int(files.get(tcp_db, 0))

    # carga set de claves recientes para dedup
    recent_keys = tail_keys_from_merged(merged_out, max_keys=dedup_window_keys)

    new_off_serial, rows_serial = read_new_rows_materialized(serial_db, off_serial)
    new_off_tcp, rows_tcp = read_new_rows_materialized(tcp_db, off_tcp)

    cleaned: list[dict] = []
    for r in rows_serial + rows_tcp:
        nr = normalize_row(r)
        if nr is None:
            continue
        k = row_key(nr)
        if k in recent_keys:
            continue
        recent_keys.add(k)
        cleaned.append(nr)

    if not cleaned:
        # igual actualizamos offsets
        files[serial_db] = new_off_serial
        files[tcp_db] = new_off_tcp
        save_state(state_path, state)
        return 0

    # append atómico: escribimos al final
    with open(merged_out, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=DB_FIELDS)
        for r in cleaned:
            w.writerow(r)
        f.flush()

    files[serial_db] = new_off_serial
    files[tcp_db] = new_off_tcp
    save_state(state_path, state)
    return len(cleaned)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="output_serial/telemetry_db.csv")
    ap.add_argument("--tcp", default="output_tcp/telemetry_db.csv")
    ap.add_argument("--out", default="output/telemetry_db_merged.csv")
    ap.add_argument("--state", default="output/merge_state.json")
    ap.add_argument("--interval", type=float, default=2.0, help="segundos entre merges (0 = una vez)")
    ap.add_argument("--dedup_window", type=int, default=20000, help="cuántas filas recientes usa para dedup")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.state) or ".", exist_ok=True)

    if args.interval <= 0:
        n = merge_once(args.serial, args.tcp, args.out, args.state, args.dedup_window)
        print(f"[MERGE] appended={n} -> {args.out}")
        return

    print(f"[MERGE] watching serial={args.serial} tcp={args.tcp}")
    print(f"[MERGE] out={args.out} state={args.state} interval={args.interval}s")
    while True:
        try:
            n = merge_once(args.serial, args.tcp, args.out, args.state, args.dedup_window)
            if n:
                print(f"[MERGE] appended={n}")
            time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n[MERGE] stop by keyboard")
            break


if __name__ == "__main__":
    main()
