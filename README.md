<div align="center">

# 🛡️ IPEDPY v0.2.0
### Suite Forense Digital & Móvil de Próxima Generación en Python
**Argon2id (RFC 9106) • NIST SHA-256 Primario • Especialización Universal Android (4.0 a 16+) • Detección Spyware MVT**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Windows 10/11 Auto-Installer](https://img.shields.io/badge/Windows_10%2F11-One--Click_Ready-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#-1-guía-rápida-de-instalación-en-windows-10--11)
[![Crypto Argon2id](https://img.shields.io/badge/KDF-Argon2id_%2B_AES--256--GCM-10B981?style=for-the-badge&logo=letsencrypt&logoColor=white)](#-6-criptografía-argon2id-y-cadena-de-custodia-isoiec-27037)
[![Android API 14-36+](https://img.shields.io/badge/Android-4.0_a_16%2B_(API_14--36)-3DDC84?style=for-the-badge&logo=android&logoColor=white)](#-5-matriz-universal-de-android-api-14-a-api-36)
[![Tests & Mypy](https://img.shields.io/badge/Tests-39_Passed_%7C_Mypy_Strict-6366F1?style=for-the-badge&logo=pytest&logoColor=white)](#-8-arquitectura-y-verificación-de-calidad-para-desarrolladores)

</div>

---

## 🧭 Navegación Rápida del Manual (UX/UI)

| Módulo del Manual | ¿Qué aprenderás aquí? | Nivel |
| :--- | :--- | :---: |
| [🚀 **1. Instalación One-Click en Windows**](#-1-guía-rápida-de-instalación-en-windows-10--11) | Instalar todo en 1 clic sin errores de Smart App Control / WDAC (`os error 4551`). | 🟢 Básico |
| [🗺️ **2. Flujo de Trabajo Forense Visual**](#️-2-flujo-de-trabajo-forense-visual-de-la-evidencia-al-dictamen) | Entender cómo viaja la evidencia desde el teléfono hasta el dictamen judicial HTML5. | 🟢 Básico |
| [🎓 **3. Tutorial Práctico Paso a Paso**](#-3-tutorial-práctico-paso-a-paso-casos-reales) | **6 Escenarios Reales** listos para copiar y pegar (Procesar caso, Buscar, `.ab`, Bóveda). | 🟡 Intermedio |
| [📊 **4. Anatomía de los Entregables**](#-4-anatomía-de-los-entregables-del-caso-output) | Qué archivos genera IPEDPY (`report.html`, `index.sqlite`, `custody.jsonl`, `items.json`). | 🟡 Intermedio |
| [🤖 **5. Matriz Universal Android (4.0 a 16+)**](#-5-matriz-universal-de-android-api-14-a-api-36) | Cómo extrae y analiza WhatsApp, Telegram, UFED, Notificaciones borradas y Spyware. | 🟠 Avanzado |
| [🔐 **6. Criptografía Argon2id e Integridad**](#-6-criptografía-argon2id-y-cadena-de-custodia-isoiec-27037) | Cómo funcionan la bóveda `.ipedv` (AES-256-GCM) y el registro encadenado HMAC-SHA256. | 🔴 Experto |
| [🛠️ **7. Solución de Problemas (FAQ)**](#️-7-solución-rápida-de-problemas-troubleshooting-en-windows) | Respuestas directas a bloqueos de Windows, drivers ADB y contraseñas de backups. | 🟢 Soporte |

---

## 🚀 1. Guía Rápida de Instalación en Windows 10 / 11

> [!TIP]
> **Cero Configuración Manual**: No necesitas instalar Java, ni configurar variables de entorno `PATH`, ni descargar `adb.exe` por separado. El instalador lo hace todo automáticamente y es 100% compatible con **Smart App Control / Windows Defender Application Control (WDAC)**.

### Paso 1: Obtener o Actualizar el Repositorio
Abre **PowerShell** o **CMD** y ejecuta:
```powershell
git clone https://github.com/julljoll/IPEDPY.git C:\IPEDPY
cd C:\IPEDPY
```
*(Si ya lo habías clonado antes, simplemente ejecuta `git pull origin main` dentro de `C:\IPEDPY`).*

### Paso 2: Ejecutar el Instalador Automático
Haz **doble clic** en `install_windows.bat` desde el Explorador de Windows, o ejecútalo en la terminal:
```powershell
.\install_windows.bat
```

### ¿Qué hace el instalador detrás de escena en 4 etapas?
```text
[1/4] Motor Python (uv)       ──► Instala uv.exe y configura caché local segura (.uv_cache)
[2/4] Android Platform-Tools  ──► Descarga adb.exe oficial de Google y verifica su SHA-256
[3/4] Entorno Forense (.venv) ──► Instala Argon2id, Cryptography y Suite Móvil (--no-build-isolation)
[4/4] Autodiagnóstico         ──► Ejecuta la matriz Android (API 14 a 36+) y certifica la instalación
```

### Paso 3: Iniciar la Unidad Virtual Forense `Z:\` (`.VHDX`) y la Consola Interactiva
Una vez instalado (o descargado el contenedor `.vhdx` desde GitHub Releases), simplemente haz **doble clic** en **`Iniciar_Unidad_Z.bat`** (o **`cli.bat`**):

```powershell
.\Iniciar_Unidad_Z.bat
```

Esto monta automáticamente la **Unidad Virtual Forense `Z:\`** con la estructura canónica de **`SHA256.US / Forensic Chief Compliance Officer`** y abre el menú interactivo guiado por las **Fases F0 a F5**:

```text
📂 Z:\ (Disco Virtual Forense .VHDX / SHA256_US_LAB)
 ├── 📁 bin\iped\            ──► Motor IPEDPY y entorno Python aislado
 ├── 📁 bin\platform-tools\  ──► Binarios oficiales adb.exe y fastboot.exe
 ├── 📁 evidencias_f1_f2\    ──► Recepción de evidencias y validación de Hash Génesis (PRCC)
 ├── 📁 casos_f3\            ──► Copias de trabajo pericial e índices SQLite FTS5
 ├── 📁 dictamenes_f4\       ──► Dictámenes HTML5 interactivos y exportaciones JSON ISO 27050
 └── 📁 sanitizacion_f5\     ──► Actas y certificados de borrado seguro NIST SP 800-88 Rev. 1
```

> [!NOTE]
> **¿Quieres generar tu propio archivo `.vhdx` portable para llevar en USB o subir a Releases?**  
> Ejecuta en PowerShell como Administrador:
> ```powershell
> .\scripts\windows\build_forensic_vhdx.ps1 -SizeMB 4096 -DriveLetter "Z"
> ```
> Esto creará `dist\IPEDPY_Forensic_Lab.vhdx` junto con su certificado `IPEDPY_Forensic_Lab.vhdx.sha256`.

---

## 🗺️ 2. Flujo de Trabajo Forense Visual (Ciclo ISO F0 a F5 en `Z:\`)

El siguiente diagrama muestra cómo **IPEDPY** procesa cualquier fuente de evidencia digital garantizando preservación estricta de solo lectura e integración con el ciclo pericial **F0–F5**:

```mermaid
flowchart LR
    subgraph Ingesta["F1 / F2: Ingesta & PRCC"]
        A1["📱 IMEI Luhn (15 dígitos)"]
        A2["🔢 Hash Génesis SHA-256\n(Bloqueo si difiere)"]
        A3["💿 Montaje .VHDX Read-Only\n(Write-Blocker Lógico)"]
    end

    subgraph Motor["F3: Pipeline Forense en Z:\casos_f3"]
        B1["💬 Parsers Móviles\nWhatsApp • Telegram • UFED • Android 4-16+"]
        B2["🔪 SignatureCarver\nRecupera JPG • PNG • PDF borrados"]
        B3["🕵️ Escáner MVT\nDetecta Pegasus / Stalkerware"]
        B4["🔍 Índice FTS5\nindex.sqlite"]
    end

    subgraph Salida["F4 / F5: Dictamen & Sanitización"]
        C1["🌐 Z:\dictamenes_f4\nreport.html + items.json"]
        C2["⛓️ custody.jsonl\nArgon2id + HMAC-SHA256"]
        C3["🧹 Z:\sanitizacion_f5\nZeroization NIST SP 800-88"]
    end

    Ingesta --> B1 --> B2 --> B3 --> B4 --> Salida
```

---

## 🎓 3. Tutorial Práctico Paso a Paso (Casos Reales)

Puedes operar **IPEDPY** de dos formas en Windows:
- **Modo Menú Interactivo Guiado (F0 a F5)**: Ejecutando **`.\Iniciar_Unidad_Z.bat`** (o **`.\cli.bat`**) y eligiendo las opciones `[1]` a `[7]`.
- **Modo Línea de Comandos Directa**: Ejecutando **`.\ipedpy.bat <comando>`** como se muestra en los siguientes escenarios:

### 🧪 Escenario 1: Verificar las Capacidades para un Teléfono Android
Antes de intervenir un teléfono, consulta qué estrategia de extracción, esquema de cifrado y rutas de bases de datos utiliza su versión de Android:

```powershell
# Ver la tabla completa desde Android 4.0 (API 14) hasta Android 16 (API 36)
.\ipedpy.bat android-matrix

# Consultar específicamente un dispositivo con Android 14 (SDK 34)
.\ipedpy.bat android-matrix --sdk 34
```

---

### 📂 Escenario 2: Procesar una Extracción Móvil Completa (Comando `process`)
Este es el **comando principal**. Puede recibir como entrada una **carpeta**, un archivo **`.tar`**, un **`.zip`**, un reporte **`.ufdr` de Cellebrite** o un backup **`.ab` de Android**.

```powershell
.\ipedpy.bat process "C:\Evidencias\Volcado_Samsung_S24" "C:\Casos\EXP-2026-001" `
    --case-number "EXP-2026-001" `
    --examiner "Perito Jull" `
    --passphrase "Clave-Judicial-Secreta-2026"
```

**¿Qué ocurre al ejecutar este comando?**
1. Calcula el **SHA-256**, **SHA-1** y **MD5** de cada archivo en una sola pasada.
2. Extrae automáticamente chats y mensajes de **WhatsApp** (`msgstore.db`, `ChatStorage.sqlite`) y **Telegram** (`cache4.db`).
3. Extrae cuentas de usuario (`accounts_ce.db`), registros de llamadas, SMS, redes Wi-Fi, estadísticas de uso (`usagestats`) y **mensajes efímeros o eliminados** desde el historial de notificaciones (`dumpsys notification`).
4. Ejecuta **Data Carving** (`SignatureCarver`) recuperando fotos JPEG, PNG y documentos PDF ocultos o borrados en bloques binarios.
5. Analiza todos los mensajes y enlaces contra indicadores de **Spyware (Pegasus / Predator / Stalkerware)**.
6. Crea la carpeta `C:\Casos\EXP-2026-001` con el dictamen interactivo **`report.html`**, la base de búsqueda **`index.sqlite`** y la cadena de custodia firmada **`custody.jsonl`**.

---

### 🔍 Escenario 3: Buscar Palabras Clave, Contactos o Cuentas en el Caso (Comando `search`)
Una vez procesado el caso, utiliza el motor de búsqueda instantánea **SQLite FTS5** (con soporte para operadores booleanos `AND`, `OR`, `NOT` y prefijos `*`):

```powershell
# Buscar mensajes o documentos que contengan ambas palabras
.\ipedpy.bat search "C:\Casos\EXP-2026-001" "transferencia AND offshore"

# Buscar todas las apariciones de un número telefónico o cuenta de WhatsApp
.\ipedpy.bat search "C:\Casos\EXP-2026-001" "573109998877"

# Buscar cualquier archivo o mensaje marcado por alerta de amenaza
.\ipedpy.bat search "C:\Casos\EXP-2026-001" "infonewsalerts"
```

---

### 📦 Escenario 4: Desempaquetar un Backup `.ab` de Android sin usar Java (Comando `unpack-ab`)
Olvídate de errores con `abe.jar` o máquinas virtuales Java. Convierte cualquier respaldo `backup.ab` (cifrado o sin cifrar) directamente a un contenedor `.tar` certificado con SHA-256:

```powershell
# Si el archivo .ab NO tiene contraseña:
.\ipedpy.bat unpack-ab "C:\Evidencias\backup_xiaomi.ab" "C:\Evidencias\backup_xiaomi.tar"

# Si el archivo .ab fue cifrado con contraseña AES-256 en el teléfono:
.\ipedpy.bat unpack-ab "C:\Evidencias\backup_cifrado.ab" "C:\Evidencias\backup_descifrado.tar" --password "MiPassword123"
```

---

### #️⃣ Escenario 5: Certificar el Hash SHA-256 / SHA-1 / MD5 de una Evidencia (Comando `hash`)
Para plasmar en el acta de incautación los tres hashes criptográficos simultáneamente sin leer el disco tres veces:

```powershell
.\ipedpy.bat hash "C:\Evidencias\userdata_partition.img"
```
**Salida visual en consola:**
```text
           Certificación Criptográfica: userdata_partition.img
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Propiedad / Algoritmo      ┃ Valor Forense                                                    ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Tamaño (Bytes)             │ 104857600                                                        │
│ SHA-256 (Primario US/NIST) │ e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 │
│ SHA-1                      │ da39a3ee5e6b4b0d3255bfef95601890afd80709                         │
│ MD5 (Legado)               │ d41d8cd98f00b204e9800998ecf8427e                                 │
└────────────────────────────┴──────────────────────────────────────────────────────────────────┘
```

---

### 🔒 Escenario 6: Sellar Evidencia en una Bóveda Criptográfica `.ipedv` (Comando `seal-vault`)
Cuando necesitas transportar o resguardar una evidencia crítica protegida contra ataques de GPU/ASIC mediante **Argon2id (64 MiB RAM)** + **AES-256-GCM** vinculada al número de expediente:

```powershell
.\ipedpy.bat seal-vault "C:\Evidencias\msgstore.db" "C:\Custodia\msgstore_sellado.ipedv" `
    --case-id "EXP-2026-001" `
    --passphrase "Frase-Secreta-Perito-Forense"
```

---

### ⚖️ Escenario 7: Cumplimiento Pericial `SHA256.US / FCCO` (IMEI Luhn, Verificación PRCC y Sanitización F5)
Comandos diseñados específicamente para cumplir las reglas de bloqueo de etapa del ciclo pericial ISO/MUCC-2017 (`F1`, `F2` y `F5`):

```powershell
# 1. [Fase F1] Validar el IMEI de 15 dígitos mediante el algoritmo matemático de Luhn
.\ipedpy.bat validate-imei "490154203237518"

# 2. [Fase F2] Verificar que el Hash Génesis SHA-256 (64 chars) de la PRCC coincida al 100%
.\ipedpy.bat verify-prcc "Z:\evidencias_f1_f2\backup.tar" "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# 3. [Fase F5] Sanitizar (Zeroization NIST SP 800-88) la copia de trabajo y emitir Acta JSON firmada
.\ipedpy.bat sanitize-f5 "Z:\casos_f3\EXP-2026-001" "Z:\sanitizacion_f5\Acta_EXP-2026-001.json" -c "EXP-2026-001" -e "Perito Jull"
```

---

## 📊 4. Anatomía de los Entregables del Caso (`Output`)

Cuando ejecutas `.\ipedpy.bat process <origen> <carpeta_salida>`, **IPEDPY** estructura automáticamente el directorio del expediente con los siguientes archivos listos para auditoría judicial:

```text
📂 C:\Casos\EXP-2026-001\
 ├── 🌐 report.html      ──► Dictamen Forense Interactivo (HTML5 oscuro autocontenido, buscador en vivo, alertas MVT)
 ├── 🔍 index.sqlite     ──► Base de datos de búsqueda instantánea FTS5 (Texto completo + facetas + índice SHA-256)
 ├── ⛓️ custody.jsonl    ──► Cadena de Custodia Inalterable firmada eslabón por eslabón con HMAC-SHA256 (Argon2id)
 ├── 📄 items.json       ──► Exportación estructurada compatible con el estándar internacional ISO/IEC 27050
 └── 📊 items.csv        ──► Matriz tabular para análisis en Excel, PowerBI o herramientas de inteligencia
```

> [!IMPORTANT]
> **Doble Sello en `custody.jsonl`**: El último eslabón (`REPORTS_SEALED`) de `custody.jsonl` guarda el hash **SHA-256 exacto de `report.html` y `items.json`**. Si alguien modifica una sola letra del dictamen HTML después de generado, la verificación criptográfica detectará la alteración de inmediato.

---

## 🤖 5. Matriz Universal de Android (API 14 a API 36+)

**IPEDPY** incorpora el motor [`AndroidVersionMatrix`](src/ipedpy/android/version_matrix.py) que ajusta las rutas y técnicas forenses a través de las 4 grandes eras de seguridad de Android:

| Era Forense | Versiones de Android | Nivel API | Cifrado Nativo | Artefactos Clave y Estrategia Automática en IPEDPY |
| :--- | :--- | :---: | :---: | :--- |
| **Era 1: Legado** | Android 4.0 a 5.1 *(ICS, JellyBean, KitKat, Lollipop)* | `14 – 22` | Sin cifrado / FDE opcional | Extracción completa vía `adb backup` (`.ab`), `wpa_supplicant.conf`, `/data/system/users/0/accounts.db`, SMS/CallLogs. |
| **Era 2: Transición** | Android 6.0 a 9.0 *(Marshmallow, Nougat, Oreo, Pie)* | `23 – 28` | FDE ➔ **FBE v1** *(Nougat+)* | División Credential/Device Encrypted (`accounts_ce.db` y `accounts_de.db`), `usagestats` en XML, `WifiConfigStore.xml`. |
| **Era 3: Scoped Storage** | Android 10 a 11 *(Q, Red Velvet Cake)* | `29 – 30` | **FBE v2** + Scoped Storage | Telemetría profunda `bugreportz`, `dumpsys usagestats` Protobuf/texto, extracción de bases de mensajería y media. |
| **Era 4: Blindaje Moderno** | Android 12, 12L, 13, 14, 15 y **16+** *(Baklava)* | `31 – 36+` | **FBE v2** + Bloqueo `.ab` SDK 31+ | Empaquetado en vuelo **POSIX PAX TAR** con `SHA256SUMS`, recuperación de mensajes borrados desde `dumpsys notification`, Wi-Fi APEX (`/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml`). |

---

## 🔐 6. Criptografía Argon2id y Cadena de Custodia (ISO/IEC 27037)

A diferencia de las herramientas tradicionales que dependen únicamente de MD5/SHA-1 o derivación débil PBKDF2, **IPEDPY** implementa defensa criptográfica en profundidad:

1. **Argon2id (RFC 9106)** ([`src/ipedpy/integrity/argon_kdf.py`](src/ipedpy/integrity/argon_kdf.py)):
   - Costo de memoria por defecto de **64 MiB (`65536 KiB`)**, `time_cost=3`, `parallelism=4` y sal aleatoria de 128 bits.
   - Limpieza activa de llaves en memoria RAM (`wipe_memory`) tras cada operación de sellado o apertura.
2. **Cifrado Autenticado AES-256-GCM**:
   - Los contenedores `.ipedv` autentican en su cabecera JSON (`AAD`) el `case_id`, los parámetros Argon2id y el nonce de 96 bits.
3. **Bitácora Encadenada `ChainedCustodyLog` + Ed25519** ([`src/ipedpy/integrity/chained_log.py`](src/ipedpy/integrity/chained_log.py)):
   - Cada evento calcula $\text{HMAC-SHA256}_{K}(\text{seq} \parallel \text{timestamp} \parallel \text{actor} \parallel \text{details} \parallel \text{prev\_hmac})$, haciendo matemáticamente imposible borrar o alterar un registro intermedio sin romper toda la cadena.

---

## 🛠️ 7. Solución Rápida de Problemas (Troubleshooting en Windows)

<details>
<summary><b>❓ 1. Windows muestra: "Una directiva de Control de aplicaciones bloqueó este archivo (os error 4551)"</b></summary>

<br>

**Causa:** Windows 11 Smart App Control o WDAC bloqueaba los ejecutables temporales que `uv` creaba en `AppData\Local\uv\cache\builds-v0\.tmp*`.  
**Solución:** Este problema **ya está resuelto en la última versión de `main`**. Asegúrate de actualizar el repositorio ejecutando:
```powershell
cd C:\IPEDPY
git pull origin main
.\install_windows.bat
```
El nuevo instalador usa `--no-build-isolation`, desbloquea los archivos con `Unblock-File` y ejecuta a través del intérprete oficial firmado `python.exe -m ipedpy.cli.main`.
</details>

<details>
<summary><b>❓ 2. PowerShell dice que "la ejecución de scripts está deshabilitada en este sistema"</b></summary>

<br>

**Solución:** Ejecuta siempre **`.\install_windows.bat`** en lugar de invocar `.ps1` directamente. El archivo `.bat` incluye automáticamente la bandera `-ExecutionPolicy Bypass` para la sesión actual sin alterar la seguridad global de tu Windows.
</details>

<details>
<summary><b>❓ 3. ¿Dónde queda instalado el motor ADB (`adb.exe`) en Windows?</b></summary>

<br>

El instalador descarga y verifica el paquete oficial de Google en:
`%LOCALAPPDATA%\IPEDPY\platform-tools\adb.exe` (por ejemplo: `C:\Users\TuUsuario\AppData\Local\IPEDPY\platform-tools\adb.exe`).  
El lanzador `ipedpy.bat` detecta e inyecta esa ruta automáticamente en la variable `IPEDPY_ADB_PATH`.
</details>

---

## 🧪 8. Arquitectura y Verificación de Calidad (Para Desarrolladores)

```text
src/ipedpy/
 ├── android/       ──► Matriz SDK 14-36+, Motor ADB seguro (sin shell=True), Unpacker .ab y PAX TAR
 ├── carvers/       ──► SignatureCarver para recuperación de JPEG, PNG y PDF eliminados
 ├── cli/           ──► Interfaz de línea de comandos con Typer y tablas Rich
 ├── core/          ──► Modelos forenses Item, CaseInfo, CaseData, DataSource y ExtraProperties
 ├── datasource/    ──► Conectores FolderDataSource y ArchiveDataSource (.tar, .zip, .ufdr, .ab)
 ├── engine/        ──► Orquestador extremo a extremo ForensicPipeline
 ├── hashing/       ──► MultiHasher (SHA-256/SHA-1/MD5 en 1 pase) y KnownHashDatabase (NSRL/VIC)
 ├── index/         ──► Motor de búsqueda de texto completo SQLite FTS5 (ForensicSearchIndex)
 ├── integrity/     ──► Argon2id KDF, ArgonVault (AES-256-GCM) y ChainedCustodyLog (HMAC + Ed25519)
 ├── io/            ──► Sanitización anti-Tar-Slip/Zip-Slip (CWE-22) y protección ZipBomb
 ├── parsers/       ──► Suite Móvil: WhatsApp, Telegram, Cellebrite UFED, Android System, iOS y MVT
 └── reporting/     ──► Generador de dictámenes HTML5 interactivos y exportadores JSON / CSV
```

Para ejecutar la suite completa de validación técnica:
```powershell
# Ejecutar las 39 pruebas unitarias y de integración con reporte de cobertura
.\.venv\Scripts\python.exe -m pytest -v --cov=ipedpy tests/

# Auditoría estricta de tipos con Mypy (100% tipado estático, 0 errores)
.\.venv\Scripts\python.exe -m mypy src tests

# Auditoría de estilo y seguridad con Ruff
.\.venv\Scripts\python.exe -m ruff check src tests
```
