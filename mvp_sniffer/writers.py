from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
import csv
import os

from assets import AssetRegistry


@dataclass
class TelemetryRow:
    ts: str
    transport: str                 # "serial" | "tcp"
    source_id: str                 # serial: "28" ; tcp: "192.168.0.120"
    source_ip: str                 # tcp: "192.168.0.120" ; serial: ""
    device_id: str                 # ID corporativo (assets.csv)
    model: str
    addr_raw: Optional[int]
    tag: str
    value: object
    unit: str
    quality: str
    raw_data_hex: str = ""         # serial: data hex; tcp: ""


class CsvWriters:
    """
    Writer único responsable del output.
    - raw_frames.csv: auditoría serial
    - telemetry_raw.csv: telemetría con trazabilidad completa (incluye columnas legacy + extras)
    - telemetry_db.csv: dataset curado para DB
    """

    def __init__(self, outdir: str, assets_csv: str = "assets.csv"):
        self.outdir = outdir
        os.makedirs(outdir, exist_ok=True)

        self.assets = AssetRegistry(assets_csv)

        self.raw_frames_path = os.path.join(outdir, "raw_frames.csv")
        self.tele_raw_path   = os.path.join(outdir, "telemetry_raw.csv")
        self.tele_db_path    = os.path.join(outdir, "telemetry_db.csv")

        self._open_files()

    def _open_files(self):
        # --- RAW FRAMES (serial audit) ---
        raw_fields = [
            "ts","slave_dec","slave_hex","fc","kind","addr_hex","addr_dec","qty",
            "byte_count","data_hex","frame_hex","crc_exp","crc_calc"
        ]

        # --- TELEMETRY RAW (compatible + extras al final) ---
        # Mantengo tu esquema original, y agrego columnas al final para no romper análisis antiguos.
        tele_raw_fields = [
            "ts","slave_dec","slave_hex","model",
            "addr_raw_hex","addr_raw_dec",
            "addr_norm_hex","addr_norm_dec",
            "tag","value","unit","quality","raw_data_hex",
            # NUEVO (extras)
            "transport","source_id","source_ip","device_id"
        ]

        # --- TELEMETRY DB (curado) ---
        tele_db_fields = [
            "ts","device_id","tag","value","unit","quality","transport"
        ]

        self._rf = open(self.raw_frames_path, "a", newline="", encoding="utf-8")
        self._tf_raw = open(self.tele_raw_path, "a", newline="", encoding="utf-8")
        self._tf_db = open(self.tele_db_path, "a", newline="", encoding="utf-8")

        self._rw = csv.DictWriter(self._rf, fieldnames=raw_fields)
        self._tw_raw = csv.DictWriter(self._tf_raw, fieldnames=tele_raw_fields)
        self._tw_db = csv.DictWriter(self._tf_db, fieldnames=tele_db_fields)

        if os.stat(self.raw_frames_path).st_size == 0:
            self._rw.writeheader()
            self._rf.flush()

        if os.stat(self.tele_raw_path).st_size == 0:
            self._tw_raw.writeheader()
            self._tf_raw.flush()

        if os.stat(self.tele_db_path).st_size == 0:
            self._tw_db.writeheader()
            self._tf_db.flush()

    def close(self):
        for f in [self._rf, self._tf_raw, self._tf_db]:
            try:
                f.close()
            except Exception:
                pass

    # --------------------------
    # RAW audit (serial)
    # --------------------------
    def log_raw_frame(self, *, ts: str, mf, fr: bytes, crc_exp: int, crc_calc: int, hexdump_fn):
        self._rw.writerow({
            "ts": ts,
            "slave_dec": mf.slave,
            "slave_hex": f"0x{mf.slave:02X}",
            "fc": mf.fc,
            "kind": mf.kind,
            "addr_hex": (f"0x{mf.addr:04X}" if mf.addr is not None else ""),
            "addr_dec": (mf.addr if mf.addr is not None else ""),
            "qty": (mf.qty if mf.qty is not None else ""),
            "byte_count": (mf.byte_count if mf.byte_count is not None else ""),
            "data_hex": (hexdump_fn(mf.data) if mf.data else ""),
            "frame_hex": hexdump_fn(fr),
            "crc_exp": f"0x{crc_exp:04X}",
            "crc_calc": f"0x{crc_calc:04X}",
        })
        self._rf.flush()

    # --------------------------
    # Telemetry (raw + db)
    # --------------------------
    def _resolve_device_id(self, transport: str, source_id: str) -> str:
        return self.assets.resolve_device_id(transport, source_id)

    def log_orphan_response(self, *, ts: str, slave_dec: int, data_hex: str, model: str = ""):
        # Orphan solo aplica serial, lo mantengo raw-only
        self._tw_raw.writerow({
            "ts": ts,
            "slave_dec": slave_dec,
            "slave_hex": f"0x{slave_dec:02X}",
            "model": model,
            "addr_raw_hex": "",
            "addr_raw_dec": "",
            "addr_norm_hex": "",
            "addr_norm_dec": "",
            "tag": "",
            "value": "",
            "unit": "",
            "quality": "ORPHAN_RSP",
            "raw_data_hex": data_hex,
            "transport": "serial",
            "source_id": str(slave_dec),
            "source_ip": "",
            "device_id": self._resolve_device_id("serial", str(slave_dec)),
        })
        self._tf_raw.flush()

    def log_telemetry(self, row: TelemetryRow):
        # Legacy/compat fields:
        # - slave_dec: en TCP no hay slave; aquí se usa un "numero estable" solo por compatibilidad.
        #   Recomendación: para TCP slave_dec = último octeto de la IP.
        addr_norm = row.addr_raw if row.addr_raw is not None else None

        slave_dec = 0
        try:
            # serial: source_id es "28"
            if row.transport == "serial":
                slave_dec = int(row.source_id)
            else:
                # tcp: para compat, último octeto de IP
                slave_dec = int(row.source_ip.split(".")[-1]) if row.source_ip else 0
        except Exception:
            slave_dec = 0

        addr_raw_hex = f"0x{row.addr_raw:04X}" if row.addr_raw is not None else ""
        addr_norm_hex = f"0x{addr_norm:04X}" if addr_norm is not None else ""

        # Raw telemetry row
        self._tw_raw.writerow({
            "ts": row.ts,
            "slave_dec": slave_dec,
            "slave_hex": f"0x{slave_dec:02X}",
            "model": row.model,
            "addr_raw_hex": addr_raw_hex,
            "addr_raw_dec": (row.addr_raw if row.addr_raw is not None else ""),
            "addr_norm_hex": addr_norm_hex,
            "addr_norm_dec": (addr_norm if addr_norm is not None else ""),
            "tag": row.tag,
            "value": (row.value if row.value is not None else ""),
            "unit": row.unit,
            "quality": row.quality,
            "raw_data_hex": row.raw_data_hex,
            "transport": row.transport,
            "source_id": row.source_id,
            "source_ip": row.source_ip,
            "device_id": row.device_id,
        })
        self._tf_raw.flush()

        # DB-ready row
        self._tw_db.writerow({
            "ts": row.ts,
            "device_id": row.device_id,
            "tag": row.tag,
            "value": (row.value if row.value is not None else ""),
            "unit": row.unit,
            "quality": row.quality,
            "transport": row.transport,
        })
        self._tf_db.flush()
