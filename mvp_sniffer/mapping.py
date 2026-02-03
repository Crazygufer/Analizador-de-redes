from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Protocol, List

# ============================================================
# 1) SLAVE -> MODELO (TU LEVANTAMIENTO REAL)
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


# ============================================================
# 3) Interface de Driver por modelo (Strategy)
# ============================================================

class ModelDriver(Protocol):
    model: str
    registers: Dict[int, RegisterDef]

    def normalize_addr(self, addr: int) -> int: ...
    def decode(self, reg: RegisterDef, data: bytes) -> Optional[float]: ...
    def translate(self, addr: int, data: bytes) -> Tuple[str, Optional[float], str]: ...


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

    def translate(self, addr: int, data: bytes) -> Tuple[str, Optional[float], str]:
        a = self.normalize_addr(addr)
        reg = self.registers.get(a)
        if not reg:
            return "", None, ""
        val = self.decode(reg, data)
        return reg.tag, val, reg.unit


# ============================================================
# 5) Drivers concretos (modelos “normales”)
# ============================================================

class DZ81_DZS900_Driver(BaseDriver):
    def normalize_addr(self, addr: int) -> int:
        if addr >= 0x4000:
            return addr - 0x4000
        return addr

class DZS310_320_Driver(BaseDriver):
    pass

class PlaceholderDriver(BaseDriver):
    def translate(self, addr: int, data: bytes) -> Tuple[str, Optional[float], str]:
        return "", None, ""


# ============================================================
# 5.2) Driver especial PM8600 por SECUENCIA (no por addr)
# ============================================================

@dataclass(frozen=True)
class SeqField:
    tag: str
    dtype: str
    scale: float = 1.0
    unit: str = ""
    endian: str = "BE"

class PM8600_SequenceDriver:
    """
    El PM8600 (en tu captura) funciona como:
      - Un request gatillo (addr=0x00E5 qty=2)
      - El equipo responde con una secuencia fija de N mensajes (bc 4/2) en orden.
    Por tanto, NO podemos mapear por addr; mapeamos por índice.
    """
    model: str = "PM8600"

    def __init__(self, sequence: List[SeqField]):
        self.sequence = sequence
        self._base = BaseDriver(model="PM8600", registers={})  # reutilizamos decode()

    def decode_item(self, field: SeqField, data: bytes) -> Optional[float]:
        reg = RegisterDef(tag=field.tag, dtype=field.dtype, scale=field.scale, unit=field.unit, endian=field.endian)
        return self._base.decode(reg, data)

    def translate_sequence(self, frames: List[bytes]) -> List[Tuple[str, Optional[float], str]]:
        out: List[Tuple[str, Optional[float], str]] = []
        n = min(len(frames), len(self.sequence))
        for i in range(n):
            f = self.sequence[i]
            val = self.decode_item(f, frames[i])
            out.append((f.tag, val, f.unit))
        return out


# ============================================================
# 6) Register maps por modelo (normales)
# ============================================================

REGISTER_MAPS: Dict[str, Dict[int, RegisterDef]] = {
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
        0x450A: RegisterDef("E_Import_Active_Total", "uint32", scale=0.01, unit="kWh"),
    },

    "DZS320": {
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
        0x450A: RegisterDef("E_Import_Active_Total", "uint32", scale=0.01, unit="kWh"),
    },


    "PM5100": {
        0x0C85: RegisterDef("E_Active_Delivered", "uint32", scale=0.01, unit="kWh"),
        0x0C95: RegisterDef("E_Active_Received",  "uint32", scale=0.01, unit="kWh"),
        0x0BD3: RegisterDef("VL1_N", "float32", unit="V"),
        0x0BD5: RegisterDef("VL2_N", "float32", unit="V"),
        0x0BD7: RegisterDef("VL3_N", "float32", unit="V"),
        0x0C25: RegisterDef("Frequency", "float32", unit="Hz"),

    },
    "ME631SD": {        # Energías (tus logs: 0x0FA6 y 0x0FBE con 4 bytes)
        0x0FA6: RegisterDef("E_Active_Import_Total",   "uint32", scale=0.01, unit="kWh"),
        0x0FBE: RegisterDef("E_Reactive_Import_Total", "uint32", scale=0.01, unit="kVArh"),

        # Calidad / Frecuencia (tus logs: 0x07E6, 0x0809, 0x0841 con float32)
        0x07E6: RegisterDef("Frequency", "float32", unit="Hz"),
        0x0809: RegisterDef("I_THD_Avg", "float32", unit="%"),
        0x0841: RegisterDef("U_THD_Avg", "float32", unit="%"),

        # Tensiones fase (tus logs: 0x0863/65/67 con float32 ~220-230V)
        0x0863: RegisterDef("U1", "float32", unit="V"),
        0x0865: RegisterDef("U2", "float32", unit="V"),
        0x0867: RegisterDef("U3", "float32", unit="V"),
        },
}

# ============================================================
# 6.2) Definición de secuencia PM8600 (según evidencia del bus)
# ============================================================

PM8600_SEQUENCE: List[SeqField] = [
    SeqField("Ea",       "uint32", 0.01, "kWh"),   # 1) bc=4
    SeqField("Er_in",    "uint32", 0.01, "kWh"),   # 2) bc=4
    SeqField("Er_out",   "uint32", 0.01, "kWh"),   # 3) bc=4 (constante 00 1B D4 7E en tus logs)
    SeqField("F_code",   "uint16", 1.0,  ""),      # 4) bc=2 (01 F1/F3/F4...) -> pendiente de mapear como frecuencia real
    SeqField("V1",       "uint32", 0.001, "Kv"),      # 5) bc=4 (00 00 2E xx)
    SeqField("V2",       "uint32", 0.001, "Kv"),      # 6) bc=4
    SeqField("V3",       "uint32", 0.001, "Kv"),      # 7) bc=4
    SeqField("K_code",   "uint16", 1.0,  ""),      # 8) bc=2 (00 04 constante)
    SeqField("P_inst",   "uint32", 0.01, ""),      # 9) bc=4 (00 4A .. / 00 4C .. / 00 49 ..)
    SeqField("Ea_tot",   "uint32", 0.01, "kWh"),   # 10) bc=4 (00 66 1D 05 constante)
]

PM8600_SEQ_DRIVER = PM8600_SequenceDriver(PM8600_SEQUENCE)

# ============================================================
# 7) Factory / Registry de drivers (normales)
# ============================================================

DRIVERS: Dict[str, BaseDriver] = {
    "DZ81-DZS900": DZ81_DZS900_Driver("DZ81-DZS900", REGISTER_MAPS["DZ81-DZS900"]),
    "DZS310":      DZS310_320_Driver("DZS310", REGISTER_MAPS["DZS310"]),
    "DZS320":      DZS310_320_Driver("DZS320", REGISTER_MAPS["DZS320"]),
    "PM5100":      BaseDriver("PM5100", REGISTER_MAPS["PM5100"]),
    "ME631SD":     BaseDriver("ME631SD", REGISTER_MAPS["ME631SD"]),
}

# ============================================================
# 8) API pública simple
# ============================================================

def resolve_model(slave_id: int) -> str:
    return SLAVE_MODEL.get(slave_id, "UNKNOWN")


def translate(model: str, addr: int, data: bytes) -> Tuple[str, Optional[float], str]:
    """
    Traduce modelos normales por addr.
    PM8600 NO usa este camino (usa translate_pm8600_sequence).
    """
    drv = DRIVERS.get(model)
    if not drv:
        return "", None, ""
    return drv.translate(addr, data)


def translate_pm8600_sequence(frames: List[bytes]) -> List[Tuple[str, Optional[float], str]]:
    """
    Traduce la secuencia PM8600 (frames = mf.data en orden).
    Retorna lista de (tag, value, unit) por cada frame recibido.
    """
    return PM8600_SEQ_DRIVER.translate_sequence(frames)
