import pandas as pd

# Ruta de archivos
#csv_file = "raw_frames.csv"
csv_file = "telemetry.csv"
excel_file = "salida.xlsx"

# Cargar CSV
df = pd.read_csv(csv_file)

# Exportar a Excel con filtros
with pd.ExcelWriter(excel_file, engine="openpyxl") as writer:
    df.to_excel(writer, index=False, sheet_name="Datos")
    ws = writer.sheets["Datos"]
    ws.auto_filter.ref = ws.dimensions  # Activa filtros en todas las columnas

print("Conversión completada:", excel_file)
