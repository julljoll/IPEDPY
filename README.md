# IPEDPY — análisis forense de imágenes Android

IPEDPY analiza imágenes y extracciones de teléfonos Android en modo de solo lectura. La interfaz incluye únicamente el análisis de evidencia y la búsqueda en casos procesados. No conecta con teléfonos ni realiza adquisición en vivo.

## Instalación en Windows

Ejecuta `install_windows.bat`. El instalador prepara Python 3.11+, instala las dependencias y verifica la CLI. No instala ADB ni monta unidades virtuales.

## Analizar evidencia Android

```powershell
.\ipedpy.bat analyze "D:\evidencia\userdata.img" "D:\casos\CASO-001" `
    --case-number "CASO-001" `
    --examiner "Perito Forense"
```

La frase de paso de la cadena de custodia se solicita de forma oculta. La fuente se abre en modo de solo lectura. Se admiten:

| Fuente | Extensiones | Análisis |
| --- | --- | --- |
| Imagen RAW o partición Android | `.img`, `.dd`, `.raw` | Hashes SHA-256/SHA-1/MD5 y carving de JPEG, PNG y PDF |
| Extracción Android en directorio | Directorio | Hashes, parsers Android, carving e indexación |
| Contenedor o backup Android | `.tar`, `.tgz`, `.gz`, `.zip`, `.ufdr`, `.ab` | Análisis de miembros, parsers Android, carving e indexación |

Para backups `.ab` cifrados, proporciona `--ab-password "..."`. Los informes y el índice se guardan en la carpeta de salida:

- `report.html` — informe interactivo.
- `items.json` y `items.csv` — resultados estructurados.
- `index.sqlite` — índice FTS5 de búsqueda.
- `custody.jsonl` — cadena de custodia autenticada.

## Buscar en un caso

```powershell
.\ipedpy.bat search "D:\casos\CASO-001" "whatsapp AND transferencia"
```

Admite las consultas de texto completo de SQLite FTS5.

## Alcance y limitaciones

Las imágenes RAW se conservan intactas y se analizan como flujo de bytes: IPEDPY calcula su hash y recupera archivos que coincidan con las firmas de carving disponibles. **No interpreta sistemas de archivos ext4 ni descifra particiones FBE**; por tanto, el carving no sustituye el análisis de una imagen Android montada o descifrada. Para extraer bases de datos y otros artefactos Android, analiza una extracción lógica o un contenedor compatible.

El pipeline de la aplicación ejecuta parsers Android (sistema, WhatsApp, Telegram y reportes UFED) y no ejecuta parsers de escritorio. Los módulos de otras plataformas que existan en el repositorio se conservan, pero no se exponen ni se invocan desde la CLI del producto.

## Desarrollo

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy --strict src tests
```
