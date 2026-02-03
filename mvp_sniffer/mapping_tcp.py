# mapping_tcp.py
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List, Tuple, Iterable

@dataclass(frozen=True)
class Block:
    name: str
    start: int
    count: int

def u16(regs: List[int], addr: int, base: int) -> int:
    i = addr - base
    if i < 0 or i >= len(regs):
        raise IndexError
    return regs[i]

def u32(regs: List[int], addr: int, base: int) -> int:
    i = addr - base
    if i < 0 or i + 1 >= len(regs):
        raise IndexError
    return (regs[i] << 16) | regs[i + 1]

class SocomecDirisA40TCPMap:
    """
    Map mínimo basado en el script de tu practicante.
    Nota: unit_id por defecto 255 (tú lo vienes usando).
    """

    MODEL = "SOCOMEC_DIRIS_A40_TCP"

    BLOCKS: Tuple[Block, ...] = (
        Block("main", 0x0300, 20),
        Block("ener", 0x0358, 4),
        Block("thd",  0x0900, 30),
    )

    @classmethod
    def decode(cls, blocks: Dict[str, List[int]]) -> Iterable[tuple[int, str, float | int | None, str]]:
        """
        Devuelve iterable de (addr_raw, tag, value, unit)
        addr_raw: puedes usar la addr del primer registro relacionado al tag (para trazabilidad).
        """

        out: List[tuple[int, str, float | int | None, str]] = []

        # helpers seguros
        def safe(getter, regs, addr, base, scale=1.0):
            try:
                return getter(regs, addr, base) * scale
            except Exception:
                return None

        r_main = blocks.get("main")
        r_ener = blocks.get("ener")
        r_thd  = blocks.get("thd")

        # MAIN
        if r_main:
            out += [
                (0x0300, "I1",  safe(u32, r_main, 0x0300, 0x0300, 1/1000), "A"),
                (0x0302, "I2",  safe(u32, r_main, 0x0302, 0x0300, 1/1000), "A"),
                (0x0304, "I3",  safe(u32, r_main, 0x0304, 0x0300, 1/1000), "A"),
                (0x0308, "U12", safe(u32, r_main, 0x0308, 0x0300, 1/100),  "V"),
                (0x030A, "U23", safe(u32, r_main, 0x030A, 0x0300, 1/100),  "V"),
                (0x030C, "U31", safe(u32, r_main, 0x030C, 0x0300, 1/100),  "V"),
            ]

        # ENERG
        if r_ener:
            out += [
                (0x0358, "kWh",   safe(u32, r_ener, 0x0358, 0x0358, 1.0), "kWh"),
                (0x035A, "kVARh", safe(u32, r_ener, 0x035A, 0x0358, 1.0), "kVARh"),
            ]

        # THD
        if r_thd:
            thdv1 = safe(u16, r_thd, 0x090A, 0x0900, 1/10)
            thdv2 = safe(u16, r_thd, 0x090B, 0x0900, 1/10)
            thdv3 = safe(u16, r_thd, 0x090C, 0x0900, 1/10)

            # tu regla: si viene 10x
            if isinstance(thdv1, (int, float)) and thdv1 is not None and thdv1 > 15.0:
                thdv1 = thdv1 / 10.0
                thdv2 = (thdv2 / 10.0) if thdv2 is not None else None
                thdv3 = (thdv3 / 10.0) if thdv3 is not None else None

            out += [
                (0x0900, "THDI1", safe(u16, r_thd, 0x0900, 0x0900, 1/10), "%"),
                (0x0901, "THDI2", safe(u16, r_thd, 0x0901, 0x0900, 1/10), "%"),
                (0x0902, "THDI3", safe(u16, r_thd, 0x0902, 0x0900, 1/10), "%"),
                (0x090A, "THDV1", thdv1, "%"),
                (0x090B, "THDV2", thdv2, "%"),
                (0x090C, "THDV3", thdv3, "%"),
            ]

        return out
