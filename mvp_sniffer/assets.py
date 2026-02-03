from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Optional, Tuple
import csv
import os


@dataclass
class AssetKey:
    transport: str          # "serial" | "tcp"
    source_id: str          # serial: "28" ; tcp: "192.168.0.120" (recomendado)


class AssetRegistry:
    """
    Resuelve device_id a partir de (transport, source_id).
    - source_id para TCP: IP completa (mejor gobernanza).
    - source_id para Serial: slave_dec como string.
    """
    def __init__(self, assets_csv_path: str = "assets.csv"):
        self.assets_csv_path = assets_csv_path
        self.map: Dict[Tuple[str, str], str] = {}
        self._loaded = False

    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True

        if not os.path.exists(self.assets_csv_path):
            return

        with open(self.assets_csv_path, "r", encoding="utf-8", newline="") as f:
            r = csv.DictReader(f)
            for row in r:
                transport = (row.get("transport") or "").strip().lower()
                source_id = (row.get("source_id") or "").strip()
                device_id = (row.get("device_id") or "").strip()
                if transport and source_id and device_id:
                    self.map[(transport, source_id)] = device_id

    def resolve_device_id(self, transport: str, source_id: str) -> str:
        self.load()
        key = (transport.lower().strip(), str(source_id).strip())
        if key in self.map:
            return self.map[key]

        # Fallbacks (no ideales, pero operativos)
        if transport.lower() == "tcp":
            # si source_id es IP, crea algo estable
            return f"TCP_{source_id}"
        if transport.lower() == "serial":
            return f"SERIAL_{source_id}"
        return f"UNKNOWN_{transport}_{source_id}"
