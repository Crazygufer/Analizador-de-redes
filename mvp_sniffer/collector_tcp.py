# collector_tcp.py
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List, Iterable

from pyModbusTCP.client import ModbusClient

from mapping_tcp import SocomecDirisA40TCPMap

@dataclass
class TCPPollConfig:
    port: int = 502
    unit_id: int = 255
    timeout_s: float = 2.0
    retries: int = 2

SOCOMEC_IPS: List[str] = [
    "192.168.0.110","192.168.0.111","192.168.0.112","192.168.0.114","192.168.0.115",
    "192.168.0.116","192.168.0.117","192.168.0.118","192.168.0.119","192.168.0.120",
    "192.168.0.121","192.168.0.128","192.168.0.129","192.168.0.130","192.168.0.131",
    "192.168.0.132","192.168.0.133","192.168.0.134","192.168.0.136",
]

def _read_block(c: ModbusClient, start: int, count: int, retries: int) -> List[int] | None:
    for _ in range(retries + 1):
        regs = c.read_holding_registers(start, count)
        if regs is not None:
            return regs
    return None

def poll_socomec(ip: str, cfg: TCPPollConfig) -> tuple[str, str, Dict[str, List[int]]]:
    """
    Retorna (model, ip, blocks_ok)
    """
    c = ModbusClient(host=ip, port=cfg.port, unit_id=cfg.unit_id, auto_open=True, auto_close=True, timeout=cfg.timeout_s)

    blocks_ok: Dict[str, List[int]] = {}
    for b in SocomecDirisA40TCPMap.BLOCKS:
        regs = _read_block(c, b.start, b.count, cfg.retries)
        if regs is not None:
            blocks_ok[b.name] = regs

    return (SocomecDirisA40TCPMap.MODEL, ip, blocks_ok)

def collect_cycle(cfg: TCPPollConfig) -> Iterable[tuple[str, str, int, str, float | int | None, str]]:
    """
    Itera por todas las IPs y devuelve items listos para log_telemetry:
    (model, ip, addr_raw, tag, value, unit)
    """
    for ip in SOCOMEC_IPS:
        model, _, blocks = poll_socomec(ip, cfg)
        for addr_raw, tag, val, unit in SocomecDirisA40TCPMap.decode(blocks):
            yield (model, ip, addr_raw, tag, val, unit)
