<div align="center">

# IPEDPY v0.3.0
### Suite Forense Digital y Movil en Python
**Argon2id (RFC 9106) | NIST SHA-256 Primario | Android Universal (4.0 a 16+) | Unidad Virtual .VHDX (Z:\) | Deteccion Spyware MVT**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)](https://www.python.org/downloads/)
[![Windows 10/11 VHDX](https://img.shields.io/badge/Windows_10%2F11-VHDX_Drive_Z-0078D6?style=flat-square)](#1-instalacion-y-despliegue-en-windows-10--11)
[![Crypto Argon2id](https://img.shields.io/badge/KDF-Argon2id_%2B_AES--256--GCM-10B981?style=flat-square)](#6-criptografia-argon2id-y-cadena-de-custodia-isoiec-27037)
[![Android API 14-36+](https://img.shields.io/badge/Android-4.0_a_16%2B_(API_14--36)-3DDC84?style=flat-square)](#5-matriz-universal-de-android-api-14-a-api-36)
[![Tests & Mypy](https://img.shields.io/badge/Tests-46_Passed_%7C_Mypy_Strict-6366F1?style=flat-square)](#8-arquitectura-del-proyecto-y-verificacion-tecnica)

</div>

---

## Indice del Manual Operativo

| Seccion | Contenido Tecnico | Nivel |
| :--- | :--- | :---: |
| [**1. Instalacion y Unidad Virtual Z:\ en Windows**](#1-instalacion-y-despliegue-en-windows-10--11) | Instalacion automatizada compatible con Smart App Control / WDAC y montaje `.vhdx`. | Basico |
| [**2. Flujo de Trabajo Forense (Ciclo ISO F0 a F5)**](#2-flujo-de-trabajo-forense-ciclo-iso-f0-a-f5-en-z) | Arquitectura de preservacion desde la ingesta USB hasta el dictamen HTML5 y sanitizacion. | Basico |
| [**3. Manual Practico de Operaciones (Paso a Paso)**](#3-manual-practico-de-operaciones-casos-reales) | 8 procedimientos operativos reales: extraccion USB en vivo, Modo Avion, procesamiento y busqueda. | Intermedio |
| [**4. Estructura de Entregables Periciales**](#4-estructura-de-entregables-del-caso-output) | Especificacion de `report.html`, `index.sqlite`, `custody.jsonl`, `items.json` e `items.csv`. | Intermedio |
| [**5. Matriz Universal Android (4.0 a 16+)**](#5-matriz-universal-de-android-api-14-a-api-36) | Estrategias de adquisicion por nivel de API, Content Providers, notificaciones y spyware. | Avanzado |
| [**6. Criptografia Argon2id y Cadena de Custodia**](#6-criptografia-argon2id-y-cadena-de-custodia-isoiec-27037) | Implementacion de bovedas `.ipedv` (AES-256-GCM) y bitacora encadenada HMAC-SHA256. | Avanzado |
| [**7. Resolucion de Problemas en Windows**](#7-resolucion-de-problemas-en-windows-troubleshooting) | Respuestas tecnicas a bloqueos WDAC (`os error 4551`), politicas PowerShell y rutas ADB. | Soporte |
| [**8. Arquitectura y Verificacion de Calidad**](#8-arquitectura-del-proyecto-y-verificacion-tecnica) | Estructura modular del codigo fuente y ejecucion de pruebas unitarias e integracion. | Desarrollo |

---

## 1. Instalacion y Despliegue en Windows 10 / 11

> [!TIP]
> **Sin Configuracion Manual**: No requiere instalar Java, ni configurar variables de entorno `PATH`, ni descargar `adb.exe` por separado. El instalador aprovisiona todos los componentes automaticamente y es compatible con **Smart App Control / Windows Defender Application Control (WDAC)**.

### Paso 1: Clonar o Actualizar el Repositorio
Abrir **PowerShell** o **CMD** y ejecutar:
```powershell
git clone https://github.com/julljoll/IPEDPY.git C:\IPEDPY
cd C:\IPEDPY
```
*(En instalaciones existentes, ejecutar `git pull origin main` dentro de `C:\IPEDPY`).*

### Paso 2: Ejecutar el Instalador Automatico
Ejecutar `install_windows.bat` desde el Explorador de Windows o desde la terminal:
```powershell
.\install_windows.bat
```

### Etapas del Instalador Automatico
```text
[1/4] Motor Python (uv)       --> Instala uv.exe y configura cache local segura (.uv_cache)
[2/4] Android Platform-Tools  --> Descarga adb.exe oficial de Google y verifica su SHA-256
[3/4] Entorno Forense (.venv) --> Instala Argon2id, Cryptography y Suite Movil (--no-build-isolation)
[4/4] Autodiagnostico         --> Ejecuta la matriz Android (API 14 a 36+) y valida la instalacion
```

### Paso 3: Iniciar la Unidad Virtual Forense `Z:\` (`.VHDX`) y la Consola Guiada
Una vez finalizada la instalacion (o descargado el contenedor `IPEDPY_Forensic_Lab.vhdx` desde GitHub Releases), ejecutar **`Iniciar_Unidad_Z.bat`** (o **`cli.bat`**):

```powershell
.\Iniciar_Unidad_Z.bat
```

Este comando monta la **Unidad Virtual Forense `Z:\`** con la estructura estandarizada del laboratorio y abre la consola interactiva guiada por las **Fases F0 a F5**:

```text
Z:\ (Disco Virtual Forense .VHDX / SHA256_US_LAB)
 +-- bin\iped\            --> Motor IPEDPY y entorno Python aislado
 +-- bin\platform-tools\  --> Binarios oficiales adb.exe y fastboot.exe
 +-- evidencias_f1_f2\    --> Recepcion de evidencias, pruebas de Modo Avion y Hash Genesis (PRCC)
 +-- casos_f3\            --> Copias de trabajo pericial e indices SQLite FTS5
 +-- dictamenes_f4\       --> Dictamenes HTML5 interactivos y exportaciones JSON ISO 27050
 +-- sanitizacion_f5\     --> Actas y certificados de borrado seguro NIST SP 800-88 Rev. 1
```

> [!NOTE]
> **Generacion local de un contenedor `.vhdx` portable**:  
> Para construir un disco virtual `.vhdx` desde cero en una estacion Windows (requiere PowerShell como Administrador):
> ```powershell
> .\scripts\windows\build_forensic_vhdx.ps1 -SizeMB 4096 -DriveLetter "Z"
> ```
> El script genera `dist\IPEDPY_Forensic_Lab.vhdx` junto con su archivo de verificacion `IPEDPY_Forensic_Lab.vhdx.sha256`.

---

## 2. Flujo de Trabajo Forense (Ciclo ISO F0 a F5 en `Z:\`)

El siguiente diagrama describe el ciclo de procesamiento de evidencia digital garantizando preservacion en modo de solo lectura y trazabilidad criptografica:

```mermaid
flowchart LR
    subgraph Ingesta["F1 / F2: Adquisicion y PRCC"]
        A1["Modo Avion Automatico\n+ Screenshot SHA-256 en RAM"]
        A2["IMEI Dual-SIM (Luhn)\n+ Extraccion USB a .TAR"]
        A3["Hash Genesis SHA-256\n(Bloqueo si difiere)"]
    end

    subgraph Motor["F3: Pipeline Forense en Z:\casos_f3"]
        B1["Parsers Moviles\nWhatsApp | Telegram | UFED | Android 4-16+"]
        B2["SignatureCarver\nRecupera JPG | PNG | PDF borrados"]
        B3["Escaner MVT\nDetecta Pegasus / Stalkerware"]
        B4["Indice FTS5\nindex.sqlite"]
    end

    subgraph Salida["F4 / F5: Dictamen y Sanitizacion"]
        C1["Z:\dictamenes_f4\nreport.html + items.json"]
        C2["custody.jsonl\nArgon2id + HMAC-SHA256"]
        C3["Z:\sanitizacion_f5\nZeroization NIST SP 800-88"]
    end

    Ingesta --> B1 --> B2 --> B3 --> B4 --> Salida
```

---

## 3. Manual Practico de Operaciones (Casos Reales)

El sistema puede operarse mediante dos modalidades en Windows:
- **Consola Interactiva Guiada (F0 a F5)**: Ejecutando **`.\Iniciar_Unidad_Z.bat`** (o **`.\cli.bat`**) y seleccionando las opciones `[1]` a `[9]`.
- **Linea de Comandos Directa**: Ejecutando **`.\ipedpy.bat <comando>`** segun los procedimientos detallados a continuacion:

### Procedimiento 1: Aislamiento Radioelectrico Automatico (Modo Avion) + Captura de Prueba en RAM (`enforce-airplane`)
Al conectar un dispositivo Android por USB en la **Fase F1**, este comando verifica si el Modo Avion esta activo; si esta desactivado, lo activa automaticamente (`cmd connectivity airplane-mode enable` + apagado de Wi-Fi y Datos Moviles), despliega la barra de estado y toma una captura de pantalla PNG y un volcado XML de interfaz **directamente en memoria RAM** (`adb exec-out`), sin escribir archivos temporales en `/sdcard/`:

```powershell
.\ipedpy.bat enforce-airplane "Z:\evidencias_f1_f2" --expand-settings
```
Genera en `Z:\evidencias_f1_f2`:
- `F1_AirplaneMode_Proof_<serial>.png` (Evidencia visual del Modo Avion activo).
- `F1_UIHierarchy_Proof_<serial>.xml` (Arbol XML de la interfaz capturado en RAM).
- `F1_RF_Isolation_Audit_<serial>.json` (Acta auditable con el hash SHA-256 de la captura y los comandos ejecutados).

---

### Procedimiento 2: Extraccion USB en Vivo Todo-en-Uno con Auto-Scroll en RAM (`extract-usb`)
Realiza la adquisicion logica y visual completa de un telefono conectado por USB directamente hacia un contenedor `.tar` (formato POSIX PAX) sellado con SHA-256, sin instalar APKs de terceros en la particion `/data`:

```powershell
# Extraccion USB completa + 10 capturas secuenciales con Auto-Scroll en RAM
.\ipedpy.bat extract-usb "Z:\evidencias_f1_f2\Extraccion_MP2026.tar" `
    --case-number "MP-2026-001" `
    --scroll-frames 10
```

**Acciones ejecutadas automaticamente dentro del contenedor `.tar`:**
1. **Aislamiento RF**: Verifica/activa el Modo Avion y empaqueta la captura PNG y el acta JSON en `f1_isolation/`.
2. **Identidad e IMEI Dual-SIM**: Extrae `getprop`, obtiene **IMEI 1 e IMEI 2** mediante `service call iphonesubinfo`, valida ambos con el algoritmo de Luhn y guarda `device_info/device_identity.json`.
3. **Content Providers en RAM**: Extrae `content://sms/`, `content://call_log/calls` y `content://com.android.contacts/data/phones/` en `content_providers/`.
4. **Volcado de Subsistemas (`dumpsys`)**: Captura notificaciones (`dumpsys notification --noredact`), estadisticas de uso (`usagestats`), redes Wi-Fi, cuentas y paquetes en `dumpsys/`.
5. **Auto-Scroll en RAM**: Si `--scroll-frames` es mayor a `0`, desplaza la pantalla (`input swipe`) tomando capturas PNG y XML en RAM, deteniendose automaticamente al detectar el final de la conversacion (dos cuadros consecutivos con el mismo hash SHA-256).
6. **Hash Genesis PRCC**: Emite el contenedor `.tar`, su archivo `.tar.sha256` y el **Hash Genesis SHA-256 de 64 caracteres**.

---

### Procedimiento 3: Procesar una Extraccion Movil Completa (`process`)
Procesa cualquier carpeta, contenedor **`.tar`** (incluyendo el generado por `extract-usb`), archivo **`.zip`**, reporte **`.ufdr` de Cellebrite** o respaldo **`.ab` de Android**:

```powershell
.\ipedpy.bat process "Z:\evidencias_f1_f2\Extraccion_MP2026.tar" "Z:\casos_f3\MP-2026-001" `
    --case-number "MP-2026-001" `
    --examiner "Perito Forense" `
    --passphrase "Clave-Custodia-2026"
```

**Operaciones del Pipeline Forense:**
1. Calcula **SHA-256**, **SHA-1** y **MD5** de cada archivo en una sola pasada de lectura.
2. Parsea bases de datos de **WhatsApp** (`msgstore.db`, `ChatStorage.sqlite`), **Telegram** (`cache4.db`) y reportes **UFED**.
3. Parsea bases SQLite de Android (`accounts_ce.db`, `mmssms.db`, `calllog.db`, `contacts2.db`), volcados de **Content Providers** (`content_sms.txt`, `content_call_log.txt`, `content_contacts.txt`), redes Wi-Fi, `usagestats` y notificaciones eliminadas (`dumpsys_notification.txt`).
4. Ejecuta **Data Carving** (`SignatureCarver`) para recuperar imagenes JPEG, PNG y documentos PDF en bloques binarios.
5. Audita todos los artefactos contra indicadores de compromiso de **Spyware (Pegasus / Predator / Stalkerware)**.
6. Genera el dictamen interactivo **`report.html`**, el indice **`index.sqlite`** y la bitacora firmada **`custody.jsonl`**.

---

### Procedimiento 4: Busqueda de Texto Completo en el Caso (`search`)
Consulta el indice **SQLite FTS5** del caso procesado utilizando operadores booleanos (`AND`, `OR`, `NOT`) y prefijos (`*`):

```powershell
# Buscar mensajes o documentos que contengan ambos terminos
.\ipedpy.bat search "Z:\casos_f3\MP-2026-001" "transferencia AND offshore"

# Buscar apariciones de un numero telefonico o identificador
.\ipedpy.bat search "Z:\casos_f3\MP-2026-001" "584129998877"
```

---

### Procedimiento 5: Desempaquetar un Backup `.ab` de Android sin Java (`unpack-ab`)
Convierte respaldos `backup.ab` (sin cifrar o cifrados con AES-256) directamente a un contenedor `.tar` certificado con SHA-256 de forma nativa en Python:

```powershell
# Respaldo .ab sin contrasena:
.\ipedpy.bat unpack-ab "Z:\evidencias_f1_f2\backup.ab" "Z:\evidencias_f1_f2\backup.tar"

# Respaldo .ab cifrado con contrasena AES-256:
.\ipedpy.bat unpack-ab "Z:\evidencias_f1_f2\backup_cifrado.ab" "Z:\evidencias_f1_f2\backup.tar" --password "MiPassword123"
```

---

### Procedimiento 6: Certificar el Hash SHA-256 / SHA-1 / MD5 de una Evidencia (`hash`)
Calcula los tres algoritmos criptograficos simultaneamente en un unico pase de lectura:

```powershell
.\ipedpy.bat hash "Z:\evidencias_f1_f2\userdata_partition.img"
```
```text
           Certificacion Criptografica: userdata_partition.img
+----------------------------+------------------------------------------------------------------+
| Propiedad / Algoritmo      | Valor Forense                                                    |
+----------------------------+------------------------------------------------------------------+
| Tamano (Bytes)             | 104857600                                                        |
| SHA-256 (Primario US/NIST) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |
| SHA-1                      | da39a3ee5e6b4b0d3255bfef95601890afd80709                         |
| MD5 (Legado)               | d41d8cd98f00b204e9800998ecf8427e                                 |
+----------------------------+------------------------------------------------------------------+
```

---

### Procedimiento 7: Sellar Evidencia en una Boveda Criptografica `.ipedv` (`seal-vault`)
Cifra y autentica un archivo de evidencia mediante **Argon2id (64 MiB RAM)** + **AES-256-GCM** vinculado al identificador del expediente:

```powershell
.\ipedpy.bat seal-vault "Z:\evidencias_f1_f2\msgstore.db" "Z:\evidencias_f1_f2\msgstore.ipedv" `
    --case-id "MP-2026-001" `
    --passphrase "Frase-Secreta-Perito-Forense"
```

---

### Procedimiento 8: Cumplimiento Pericial (IMEI Luhn, Verificacion PRCC y Sanitizacion F5)
Comandos de control de calidad y cumplimiento normativo para las fases `F1`, `F2` y `F5`:

```powershell
# 1. [Fase F1] Validar el IMEI de 15 digitos mediante el algoritmo matematico de Luhn
.\ipedpy.bat validate-imei "490154203237518"

# 2. [Fase F2] Verificar concordancia bit a bit del Hash Genesis SHA-256 (64 caracteres) de la PRCC
.\ipedpy.bat verify-prcc "Z:\evidencias_f1_f2\Extraccion_MP2026.tar" "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# 3. [Fase F5] Sanitizar (Zeroization NIST SP 800-88) la copia de trabajo y emitir Acta JSON firmada
.\ipedpy.bat sanitize-f5 "Z:\casos_f3\MP-2026-001" "Z:\sanitizacion_f5\Acta_MP-2026-001.json" -c "MP-2026-001" -e "Perito Forense"
```

---

## 4. Estructura de Entregables del Caso (`Output`)

Al ejecutar `.\ipedpy.bat process <origen> <carpeta_salida>`, el sistema estructura el directorio del expediente con los siguientes archivos:

```text
Z:\casos_f3\MP-2026-001\
 +-- report.html      --> Dictamen Forense Interactivo (HTML5 autocontenido con filtro en vivo y alertas MVT)
 +-- index.sqlite     --> Base de datos de busqueda instantanea FTS5 (Texto completo + facetas + indice SHA-256)
 +-- custody.jsonl    --> Cadena de Custodia firmada eslabon por eslabon con HMAC-SHA256 (derivado con Argon2id)
 +-- items.json       --> Exportacion estructurada compatible con el estandar ISO/IEC 27050
 +-- items.csv        --> Matriz tabular para analisis estadistico o importacion externa
```

> [!IMPORTANT]
> **Sello Criptografico del Dictamen en `custody.jsonl`**: El registro de cierre (`REPORTS_SEALED`) en `custody.jsonl` almacena el hash **SHA-256 de `report.html` e `items.json`**, garantizando la deteccion de cualquier modificacion posterior sobre los informes emitidos.

---

## 5. Matriz Universal de Android (API 14 a API 36+)

El modulo [`AndroidVersionMatrix`](src/ipedpy/android/version_matrix.py) adapta las rutas de artefactos y los metodos de extraccion segun la version del sistema operativo Android:

| Era Forense | Versiones de Android | Nivel API | Cifrado Nativo | Artefactos Clave y Estrategia en IPEDPY |
| :--- | :--- | :---: | :---: | :--- |
| **Era 1: Legado** | Android 4.0 a 5.1 *(ICS, JellyBean, KitKat, Lollipop)* | `14 – 22` | Sin cifrado / FDE opcional | Extraccion vía `adb backup` (`.ab`), `wpa_supplicant.conf`, `/data/system/users/0/accounts.db`, SMS y registros de llamadas. |
| **Era 2: Transicion** | Android 6.0 a 9.0 *(Marshmallow, Nougat, Oreo, Pie)* | `23 – 28` | FDE -> **FBE v1** *(Nougat+)* | Separacion Credential/Device Encrypted (`accounts_ce.db` y `accounts_de.db`), `usagestats` en XML, `WifiConfigStore.xml`. |
| **Era 3: Scoped Storage** | Android 10 a 11 *(Q, Red Velvet Cake)* | `29 – 30` | **FBE v2** + Scoped Storage | Consultas a Content Providers, telemetria `dumpsys usagestats`, bases de datos de mensajeria y media. |
| **Era 4: Blindaje Moderno** | Android 12, 12L, 13, 14, 15 y **16+** *(Baklava)* | `31 – 36+` | **FBE v2** + Bloqueo `.ab` SDK 31+ | Contenedor **POSIX PAX TAR** en vivo (`extract-usb`), Content Providers en RAM, `dumpsys notification`, Auto-Scroll en RAM y Wi-Fi APEX. |

---

## 6. Criptografia Argon2id y Cadena de Custodia (ISO/IEC 27037)

1. **Argon2id (RFC 9106)** ([`src/ipedpy/integrity/argon_kdf.py`](src/ipedpy/integrity/argon_kdf.py)):
   - Costo de memoria por defecto de **64 MiB (`65536 KiB`)**, `time_cost=3`, `parallelism=4` y sal aleatoria de 128 bits.
   - Limpieza de buffers de llaves en memoria RAM (`wipe_memory`) al finalizar cada operacion.
2. **Cifrado Autenticado AES-256-GCM**:
   - Los contenedores `.ipedv` autentican en su cabecera JSON (`AAD`) el `case_id`, los parametros Argon2id y el nonce de 96 bits.
3. **Bitacora Encadenada `ChainedCustodyLog` + Ed25519** ([`src/ipedpy/integrity/chained_log.py`](src/ipedpy/integrity/chained_log.py)):
   - Cada evento calcula $\text{HMAC-SHA256}_{K}(\text{seq} \parallel \text{timestamp} \parallel \text{actor} \parallel \text{details} \parallel \text{prev\_hmac})$, impidiendo la alteracion o supresion de registros intermedios.

---

## 7. Resolucion de Problemas en Windows (Troubleshooting)

<details>
<summary><b>1. Windows muestra: "Una directiva de Control de aplicaciones bloqueo este archivo (os error 4551)"</b></summary>

<br>

**Causa:** Windows 11 Smart App Control o WDAC bloquea ejecutables temporales creados en rutas dinamicas de `AppData\Local\uv\cache\builds-v0\.tmp*`.  
**Solucion:** Resuelto en la rama `main`. Actualizar el repositorio y ejecutar el instalador:
```powershell
cd C:\IPEDPY
git pull origin main
.\install_windows.bat
```
El instalador utiliza `--no-build-isolation`, remueve marcas `Zone.Identifier` con `Unblock-File` e invoca directamente el interprete firmado `python.exe -m ipedpy.cli.main`.
</details>

<details>
<summary><b>2. PowerShell indica que "la ejecucion de scripts esta deshabilitada en este sistema"</b></summary>

<br>

**Solucion:** Ejecutar **`.\install_windows.bat`** o **`.\Iniciar_Unidad_Z.bat`** en lugar de invocar archivos `.ps1` directamente. Los lanzadores `.bat` aplican `-ExecutionPolicy Bypass` unicamente para el proceso en curso.
</details>

<details>
<summary><b>3. Ubicacion del binario ADB (`adb.exe`) en Windows</b></summary>

<br>

El motor [`AdbForensicEngine`](src/ipedpy/android/adb_engine.py) busca `adb.exe` en el siguiente orden de prioridad:
1. Variable de entorno `IPEDPY_ADB_PATH`.
2. Unidad Virtual Forense: `Z:\bin\platform-tools\adb.exe`.
3. Ruta aprovisionada por el instalador: `%LOCALAPPDATA%\IPEDPY\platform-tools\adb.exe`.
</details>

---

## 8. Arquitectura del Proyecto y Verificacion Tecnica

```text
src/ipedpy/
 +-- android/       --> Matriz SDK 14-36+, AdbForensicEngine, LiveAndroidExtractor, Unpacker .ab y PAX TAR
 +-- carvers/       --> SignatureCarver para recuperacion de archivos JPEG, PNG y PDF
 +-- cli/           --> Interfaz de linea de comandos (Typer / Rich)
 +-- core/          --> Modelos base Item, CaseInfo, CaseData, DataSource y ExtraProperties
 +-- datasource/    --> Conectores FolderDataSource y ArchiveDataSource (.tar, .zip, .ufdr, .ab)
 +-- engine/        --> Orquestador principal ForensicPipeline
 +-- hashing/       --> MultiHasher (SHA-256/SHA-1/MD5 en 1 pase) y KnownHashDatabase (NSRL/VIC)
 +-- index/         --> Motor de busqueda de texto completo SQLite FTS5 (ForensicSearchIndex)
 +-- integrity/     --> Argon2id KDF, ArgonVault (AES-256-GCM) y ChainedCustodyLog (HMAC + Ed25519)
 +-- io/            --> Sanitizacion de rutas (CWE-22) y control de compresion (ZipBomb)
 +-- parsers/       --> Suite Movil: WhatsApp, Telegram, UFED, Android System, ContentProviders, iOS y MVT
 +-- reporting/     --> Generador de dictamenes HTML5 interactivos y exportadores JSON / CSV
 +-- windows/       --> Gestor de unidad virtual .VHDX (Z:\), validador Luhn IMEI, PRCC y NIST SP 800-88
```

Comandos de auditoria de codigo y pruebas automatizadas:
```powershell
# Ejecutar las 46 pruebas unitarias y de integracion
.\.venv\Scripts\python.exe -m pytest -v --cov=ipedpy tests/

# Verificacion estricta de tipos con Mypy (0 errores)
.\.venv\Scripts\python.exe -m mypy --strict src tests

# Analisis estatico y de formato con Ruff
.\.venv\Scripts\python.exe -m ruff check src tests
```
