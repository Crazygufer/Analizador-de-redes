from pyModbusTCP.client import ModbusClient

# Configuración
IP_DIRIS = "192.168.0.120"
c = ModbusClient(host=IP_DIRIS, port=502, unit_id=255, auto_open=True)

def leer_u32(regs, pos_hex, base_hex):
    """Une dos registros de 16 bits para formar un U32 (Para I, V y Energías)."""
    try:
        idx = pos_hex - base_hex
        return (regs[idx] << 16) + regs[idx + 1]
    except:
        return 0

def monitor_diris_a40_final_v2():
    if not c.open():
        print("❌ Error: No hay conexión física.")
        return

    # 1. Bloque Principal: Corrientes y Voltajes (0x0300 - 0x0313)
    r_main = c.read_holding_registers(0x0300, 20)
    
    # 2. Bloque Energías: Activa y Reactiva (0x0358 - 0x035B)
    r_ener = c.read_holding_registers(0x0358, 4)
    
    # 3. Bloque Calidad: THD (0x0900 en adelante)
    r_thd = c.read_holding_registers(0x0900, 30)

    if r_main and r_ener and r_thd:
        # --- CORRIENTES (mA -> A) ---
        i1 = leer_u32(r_main, 0x0300, 0x0300) / 1000.0
        i2 = leer_u32(r_main, 0x0302, 0x0300) / 1000.0
        i3 = leer_u32(r_main, 0x0304, 0x0300) / 1000.0

        # --- VOLTAJES L-L (380V) ---
        u12 = leer_u32(r_main, 0x0308, 0x0300) / 100.0
        u23 = leer_u32(r_main, 0x030A, 0x0300) / 100.0
        u31 = leer_u32(r_main, 0x030C, 0x0300) / 100.0

        # --- ENERGÍAS (Recuperadas) ---
        kwh   = leer_u32(r_ener, 0x0358, 0x0358)
        kvarh = leer_u32(r_ener, 0x035A, 0x0358)

        # --- CALIDAD THD (Corrección de Índices) ---
        # THD Corrientes
        thdi1 = r_thd[0] / 10.0
        thdi2 = r_thd[1] / 10.0
        thdi3 = r_thd[2] / 10.0

        # THD Voltajes: 
        # Si antes daban ~8% (Armónica 3), los THD Totales suelen estar 
        # desplazados hacia atrás en el mapa de memoria.
        # Probamos los índices 10, 11 y 12 del bloque 0x0900.
        thdv1 = r_thd[10] / 10.0
        thdv2 = r_thd[11] / 10.0
        thdv3 = r_thd[12] / 10.0
        
        # Corrección de escala automática: si el valor es p.ej. 20.0 y debe ser 2.0
        if thdv1 > 15.0: 
            thdv1 /= 10.0
            thdv2 /= 10.0
            thdv3 /= 10.0

        print("\n" + "═"*65)
        print(f"{'📊 MONITOREO COMPLETO DIRIS A40':^65}")
        print("═"*65)
        print(f"Voltajes (L-L): U12:{u12:>6.1f}V | U23:{u23:>6.1f}V | U31:{u31:>6.1f}V")
        print(f"Corrientes:     I1:{i1:>6.1f}A | I2:{i2:>6.1f}A | I3:{i3:>6.1f}A")
        print("-" * 65)
        print(f"⚡ Energía Activa:     {kwh:>15,} kWh")
        print(f"🌀 Energía Reactiva:   {kvarh:>15,} kVARh")
        print("-" * 65)
        print(f"📉 THD Voltaje:     V1:{thdv1:>5.1f}% | V2:{thdv2:>5.1f}% | V3:{thdv3:>5.1f}%")
        print(f"📉 THD Corriente:   I1:{thdi1:>5.1f}% | I2:{thdi2:>5.1f}% | I3:{thdi3:>5.1f}%")
        print("═"*65)
    else:
        print("⚠️ Error: No se pudo obtener respuesta de los registros.")

    c.close()

if __name__ == "__main__":
    monitor_diris_a40_final_v2()