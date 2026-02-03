# modbus.py
from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional, Tuple, Dict

def crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF

def crc_ok(frame: bytes) -> bool:
    if len(frame) < 4:
        return False
    exp = int.from_bytes(frame[-2:], "little")
    calc = crc16_modbus(frame[:-2])
    return exp == calc

@dataclass
class ModbusFrame:
    raw: bytes
    slave: int
    fc: int
    kind: str              # request/response/exception/unknown
    addr: Optional[int] = None
    qty: Optional[int] = None
    byte_count: Optional[int] = None
    data: bytes = b""
    exception_code: Optional[int] = None

def parse_frame(frame: bytes) -> ModbusFrame:
    slave = frame[0]
    fc = frame[1]

    # Exception: [slave][fc|0x80][code][crc][crc]
    if (fc & 0x80) and len(frame) == 5:
        return ModbusFrame(raw=frame, slave=slave, fc=fc, kind="exception", exception_code=frame[2])

    # FC03/04 request (8 bytes)
    if fc in (3, 4) and len(frame) == 8:
        addr = int.from_bytes(frame[2:4], "big")
        qty = int.from_bytes(frame[4:6], "big")
        return ModbusFrame(raw=frame, slave=slave, fc=fc, kind="request", addr=addr, qty=qty)

    # FC03/04 response
    if fc in (3, 4) and len(frame) >= 5:
        bc = frame[2]
        data = frame[3:-2]
        return ModbusFrame(raw=frame, slave=slave, fc=fc, kind="response", byte_count=bc, data=data)

    return ModbusFrame(raw=frame, slave=slave, fc=fc, kind="unknown")

def extract_frames(buf: bytearray, allowed_fc={3,4}) -> List[bytes]:
    """
    Stream -> list of CRC-OK frames. Resync byte by byte.
    Supports:
      - req: 8 bytes (fc 3/4)
      - rsp: 3+bc+2 (fc 3/4)
      - exc: 5 bytes
    """
    out: List[bytes] = []
    while len(buf) >= 5:
        slave = buf[0]
        fc = buf[1]

        # basic plausibility
        if not (1 <= slave <= 247):
            del buf[0]
            continue

        candidates: List[int] = []

        # exception
        if (fc & 0x80) and len(buf) >= 5:
            candidates.append(5)

        # response
        if fc in allowed_fc and len(buf) >= 5:
            bc = buf[2]
            if bc <= 250:
                L = 3 + bc + 2
                if L >= 5:
                    candidates.append(L)

        # request
        if fc in allowed_fc and len(buf) >= 8:
            candidates.append(8)

        found = False
        for L in sorted(set(candidates)):
            if len(buf) < L:
                continue
            cand = bytes(buf[:L])
            if crc_ok(cand):
                out.append(cand)
                del buf[:L]
                found = True
                break

        if not found:
            del buf[0]

    return out
