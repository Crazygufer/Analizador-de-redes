# mapping.py
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Protocol, List, Any

# ============================================================
# 1) SLAVE -> MODELO (TU LEVANTAMIENTO REAL)
#    "direccion" = Modbus Unit ID (slave). Esto es decimal.
# ============================================================

SLAVE_MODEL: Dict[int, str] = {
    28: "PM8600",

    29: "ME631SD",
    33: "ME631SD",
    34: "ME631SD",

    30: "DZS310",
    31: "DZS310",
    32: "DZS310",
    35: "DZS310",
    36: "DZS310",
    37: "DZS310",
    38: "DZS310",
    39: "DZS310",

    44: "DZS320",
    45: "DZS320",
    46: "DZS320",
    47: "DZS320",
    48: "DZS320",
    49: "DZS320",

    40: "DZ81-DZS900",
    41: "DZ81-DZS900",

    42: "PM5100",
    43: "PM5100",
}


# ============================================================
# 2) Tipos de dato + metadata de registro
# ============================================================

@dataclass(frozen=True)
class RegisterDef:
    tag: str
    dtype: str            # "uint16" | "int16" | "uint32" | "int32" | "float32"
    scale: float = 1.0
    unit: str = ""
    endian: str = "BE"    # "BE" o "LE" (para float32 u32/i32 si aplica)

@dataclass(frozen=True)
class BlockField:
    tag: str
    dtype: str          # "uint16" | "int16" | "uint32" | "int32" | "float32"
    scale: float = 1.0
    unit: str = ""

@dataclass(frozen=True)
class BlockDef:
    start_addr: int
    fields: List[BlockField]

# ============================================================
# 3) Interface de Driver por modelo (Strategy)
# ============================================================

class ModelDriver(Protocol):
    model: str
    registers: Dict[int, RegisterDef]

    def normalize_addr(self, addr: int) -> int: ...
    def decode(self, reg: RegisterDef, data: bytes) -> Optional[float]: ...
    def translate(self, addr: int, data: bytes) -> List[Tuple[str, Optional[float], str]]: ...


# ============================================================
# 4) Base driver: comportamiento estándar
# ============================================================

@dataclass
class BaseDriver:
    model: str
    registers: Dict[int, RegisterDef]

    def normalize_addr(self, addr: int) -> int:
        return addr

    def _need_bytes(self, dtype: str) -> int:
        if dtype in ("uint16", "int16"):
            return 2
        if dtype in ("uint32", "int32", "float32"):
            return 4
        return 0

    def decode(self, reg: RegisterDef, data: bytes) -> Optional[float]:
        n = self._need_bytes(reg.dtype)
        if n == 0 or len(data) < n:
            return None

        b = data[:n]

        # Para ints/uints Modbus típicamente BE.
        if reg.dtype == "uint16":
            raw = int.from_bytes(b, "big", signed=False)
            return raw * reg.scale

        if reg.dtype == "int16":
            raw = int.from_bytes(b, "big", signed=True)
            return raw * reg.scale

        if reg.dtype == "uint32":
            raw = int.from_bytes(b, "big" if reg.endian == "BE" else "little", signed=False)
            return raw * reg.scale

        if reg.dtype == "int32":
            raw = int.from_bytes(b, "big" if reg.endian == "BE" else "little", signed=True)
            return raw * reg.scale

        if reg.dtype == "float32":
            fmt = ">f" if reg.endian == "BE" else "<f"
            raw = struct.unpack(fmt, b)[0]
            return raw * reg.scale

        return None

    def translate(self, addr: int, data: bytes) -> List[Tuple[str, Optional[float], str]]:
        a = self.normalize_addr(addr)
        reg = self.registers.get(a)
        if not reg:
            return []
        val = self.decode(reg, data)
        return [(reg.tag, val, reg.unit)]


# ============================================================
# 5) Drivers concretos
# ============================================================

class DZ81_DZS900_Driver(BaseDriver):
    """
    En tu captura, el equipo se lee con direcciones tipo 0x4000, 0x4006...
    y el mapping que estás usando está indexado como offsets: 0, 6, 12...
    Por eso normalizamos addr - 0x4000.
    """
    def normalize_addr(self, addr: int) -> int:
        if addr >= 0x4000:
            return addr - 0x4000
        return addr


class DZS310_320_Driver(BaseDriver):
    """
    Para DZS310/DZS320: tú estás leyendo directamente 0x1500/0x1512/etc.
    No hacemos offset. Mantiene direcciones absolutas.
    """
    pass

class PM8600Driver(BaseDriver):
    """
    Docstring for PM8600Driver
    """
    def __init__(self, model: str, blocks: List[BlockDef]):
        super().__init__(model, registers={})
        self.blocks = {b.start_addr: b for b in blocks}

    def translate(self, addr: int, data: bytes) -> List[Tuple[str, Optional[float], str]]:
        block = self.blocks.get(addr)
        if not block:
            return []

        results: List[Tuple[str, Optional[float], str]] = []
        offset = 0

        for f in block.fields:
            need = self._need_bytes(f.dtype)
            chunk = data[offset: offset + need]
            if len(chunk) < need:
                break

            # Reutilizamos decode del BaseDriver
            reg = RegisterDef(tag=f.tag, dtype=f.dtype, scale=f.scale, unit=f.unit)
            val = self.decode(reg, chunk)
            results.append((f.tag, val, f.unit))
            offset += need

        return results


class PlaceholderDriver(BaseDriver):
    """
    Driver temporal para que el sistema no crashee en PM/ME mientras
    terminas los mapas. Devuelve NO_MAP en translate() (vacío).
    """
    def translate(self, addr: int, data: bytes) -> List[Tuple[str, Optional[float], str]]:
        return []



# ============================================================
# 6) Register maps por modelo
# ============================================================

REGISTER_MAPS: Dict[str, Dict[int, RegisterDef]] = {
    # ---------------- DZ81 / DZS900 ----------------
    # Nota: acá mantengo TU mapping (offsets 0,6,12...) y dtype uint32
    "DZ81-DZS900": {
        0:   RegisterDef("T1_Inyectora",   "uint32", scale=0.001, unit="kWh"),
        6:   RegisterDef("T2_Parcial",     "uint32", scale=0.001, unit="kWh"),
        12:  RegisterDef("T3_Real",        "uint32", scale=0.001, unit="kWh"),
        18:  RegisterDef("T4_kWh",         "uint32", scale=0.001, unit="kWh"),
        24:  RegisterDef("T5_Hypet",       "uint32", scale=0.001, unit="kWh"),
        30:  RegisterDef("T6_Parcial",     "uint32", scale=0.001, unit="kWh"),
        36:  RegisterDef("T7_500",         "uint32", scale=0.001, unit="kWh"),
        42:  RegisterDef("T8_Parcial",     "uint32", scale=0.001, unit="kWh"),
        48:  RegisterDef("T9_2",           "uint32", scale=0.001, unit="kWh"),
        54:  RegisterDef("T103_Inyeccion", "uint32", scale=0.001, unit="kWh"),
        60:  RegisterDef("T10",            "uint32", scale=0.001, unit="kWh"),
        66:  RegisterDef("T11",            "uint32", scale=0.001, unit="kWh"),
        72:  RegisterDef("T12",            "uint32", scale=0.001, unit="kWh"),
        78:  RegisterDef("T13",            "uint32", scale=0.001, unit="kWh"),
    },

    # ---------------- DZS310 / DZS320 ----------------
    # MVP: direcciones absolutas + tipos (u32/i32) + escala tentativas.
    # Ajustas scale cuando calibres con valores reales.
    "DZS310": {
        0x1500: RegisterDef("VA", "uint32", scale=0.01, unit="V"),
        0x1502: RegisterDef("VB", "uint32", scale=0.01, unit="V"),
        0x1504: RegisterDef("VC", "uint32", scale=0.01, unit="V"),

        0x1512: RegisterDef("IA", "uint32", scale=0.01, unit="A"),
        0x1514: RegisterDef("IB", "uint32", scale=0.01, unit="A"),
        0x1516: RegisterDef("IC", "uint32", scale=0.01, unit="A"),

        0x151C: RegisterDef("PA", "int32",  scale=0.001, unit="kW"),
        0x151E: RegisterDef("PB", "int32",  scale=0.001, unit="kW"),
        0x1520: RegisterDef("PC", "int32",  scale=0.001, unit="kW"),

        0x4000: RegisterDef("E_Active_Total",   "uint32", scale=0.01, unit="kWh"),
        0x4006: RegisterDef("E_Reactive_Total", "uint32", scale=0.01, unit="kVArh"),
        0x450A: RegisterDef("E_Import_Active_Total",  "uint32", scale=0.01, unit="kWh"),
    },
    "DZS320": {  # mismo mapping
        0x1500: RegisterDef("VA", "uint32", scale=0.01, unit="V"),
        0x1502: RegisterDef("VB", "uint32", scale=0.01, unit="V"),
        0x1504: RegisterDef("VC", "uint32", scale=0.01, unit="V"),

        0x1512: RegisterDef("IA", "uint32", scale=0.01, unit="A"),
        0x1514: RegisterDef("IB", "uint32", scale=0.01, unit="A"),
        0x1516: RegisterDef("IC", "uint32", scale=0.01, unit="A"),

        0x151C: RegisterDef("PA", "int32",  scale=0.001, unit="kW"),
        0x151E: RegisterDef("PB", "int32",  scale=0.001, unit="kW"),
        0x1520: RegisterDef("PC", "int32",  scale=0.001, unit="kW"),

        0x4000: RegisterDef("E_Active_Total",   "uint32", scale=0.01, unit="kWh"),
        0x4006: RegisterDef("E_Reactive_Total", "uint32", scale=0.01, unit="kVArh"),
        0x450A: RegisterDef("E_Import_Active_Total",  "uint32", scale=0.01, unit="kWh"),
    },
    

    # ---------------- Placeholders (hasta que metas mapa real) ----------------
    #"PM8600": {},   # TODO: cargar desde XLS/Manual
    "PM5100": {},   # TODO: cargar desde XLS/Manual
    "ME631SD": {},  # TODO: cargar desde PDF/Manual
}

PM8600_GENERAL_BLOCK = BlockDef(
    start_addr=0x00E5,
    fields=[
        BlockField("Ea",        "uint32", 0.01, "kWh"),
        BlockField("Erin",      "uint32", 0.01, "kWh"),
        BlockField("Erout",     "uint32", 0.01, "kWh"),
        BlockField("Frequency", "uint16", 0.01, "Hz"),
        BlockField("Vab",       "uint16", 0.1,  "V"),
        BlockField("Vbc",       "uint16", 0.1,  "V"),
        BlockField("Vca",       "uint16", 0.1,  "V"),
        BlockField("Vunb",      "uint16", 0.1,  "%"),
        BlockField("Pinst",     "int32",  0.1,  "kW"),
        BlockField("PinstMax",  "int32",  0.1,  "kW"),
    ]
)


# ============================================================
# 7) Factory / Registry de drivers
# ============================================================

DRIVERS: Dict[str, BaseDriver] = {
    "DZ81-DZS900": DZ81_DZS900_Driver("DZ81-DZS900", REGISTER_MAPS["DZ81-DZS900"]),
    "DZS310":      DZS310_320_Driver("DZS310", REGISTER_MAPS["DZS310"]),
    "DZS320":      DZS310_320_Driver("DZS320", REGISTER_MAPS["DZS320"]),
    "PM8600": PM8600Driver("PM8600", blocks=[PM8600_GENERAL_BLOCK]),

    # ---------------- Placeholders (hasta que metas mapa real) ----------------

    #"PM8600":      PlaceholderDriver("PM8600", REGISTER_MAPS["PM8600"]),
    "PM5100":      PlaceholderDriver("PM5100", REGISTER_MAPS["PM5100"]),
    "ME631SD":     PlaceholderDriver("ME631SD", REGISTER_MAPS["ME631SD"]),
}

# ============================================================
# 8) API pública simple (para que el resto del proyecto no piense)
# ============================================================

def resolve_model(slave_id: int) -> str:
    """Devuelve el modelo según Unit ID; si no existe, 'UNKNOWN'."""
    return SLAVE_MODEL.get(slave_id, "UNKNOWN")


def translate(model: str, addr: int, data: bytes) -> List[Tuple[str, Optional[float], str]]:
    """
    Traduce (addr,data) según driver del modelo.
    Retorna (tag, value, unit). Si no hay mapping -> ("", None, "").
    """
    drv = DRIVERS.get(model)
    if not drv:
        return []
    return drv.translate(addr, data)
