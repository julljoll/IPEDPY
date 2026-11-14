# IPEDPY v0.2.0: Suite Forense Móvil en Python (Argon2id + SHA-256 + Android Universal 4.0 a 16+)

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Windows 10/11 Ready](https://img.shields.io/badge/Windows_10%2F11-Auto_Installer-0078D6.svg)](https://github.com/julljoll/IPEDPY)
[![Crypto: Argon2id + AES-256-GCM](https://img.shields.io/badge/Crypto-Argon2id_%2B_AES256GCM-success.svg)](https://datatracker.ietf.org/doc/html/rfc9106)
[![Type Checked: mypy strict](https://img.shields.io/badge/mypy-strict_100%25-blue.svg)](https://mypy-lang.org/)

**IPEDPY** es la evolución en Python de **IPED** (`sepinf-inc/IPED` / `IPED_SHA256.US`) fusionada con la ingeniería de integridad de **JullForensics**, la modularidad de **ALEAPP** y la inteligencia de amenazas de **MVT**.

Diseñado para situarse al nivel de las principales suites forenses comerciales (**Cellebrite UFED / Physical Analyzer**, **Magnet AXIOM**, **Oxygen Forensic Detective**), está especializado en la **extracción y el análisis profundo de dispositivos Android de todas las versiones (desde Android 4.0 Ice Cream Sandwich / API 14 hasta Android 16+ / API 36)**.

---

## 🪟 Instalación Automática en Windows 10 / 11 (One-Click)

No necesitas configurar Python, Java ni variables de entorno `PATH` manualmente.

### Opción A: Instalador Automático por Doble Clic (Recomendado)
1. Descarga o clona este repositorio en tu estación forense Windows.
2. Haz **doble clic** sobre **`install_windows.bat`** (o ejecuta `.\install_windows.ps1` en PowerShell).
3. El instalador realizará automáticamente:
   - Instalación del gestor ultrarrápido `uv.exe` en espacio de usuario.
   - Descarga y verificación por **SHA-256** del paquete oficial de Google **Android SDK Platform-Tools (`adb.exe`, `fastboot.exe`)** en `%LOCALAPPDATA%\IPEDPY\platform-tools`.
   - Creación del entorno virtual aislado `.venv` con Python 3.11+ y binarios nativos de `argon2-cffi` y `cryptography`.
   - Ejecución del autodiagnóstico inicial (`ipedpy android-matrix`).

### Opción B: Ejecución Directa en Windows
Tras instalar, usa el lanzador directo:
```cmd
ipedpy.bat android-matrix
ipedpy.bat hash C:\Evidencia\imagen.dd
ipedpy.bat unpack-ab C:\Evidencia\backup.ab C:\Evidencia\backup.tar
ipedpy.bat seal-vault C:\Evidencia\backup.tar C:\Evidencia\backup.ipedv -c "EXP-2026-01" -k "FraseDelPerito"
```

### Opción C: Compilación de Ejecutable Autónomo (`ipedpy.exe`) e Instalador Gráfico (`Inno Setup`)
```powershell
uv run pyinstaller packaging/windows/ipedpy.spec --clean
# El ejecutable autónomo quedará en dist\ipedpy.exe
# Para generar IPEDPY-Setup-v0.2.0-x64.exe abrir packaging\windows\ipedpy_setup.iss en Inno Setup 6
```

---

## 🔐 Criptografía Forense Endurecida con Argon2id (RFC 9106)

- **Derivación de Claves con Argon2id (`ipedpy.integrity.argon_kdf`)**:
  - Ganador de la *Password Hashing Competition* (RFC 9106) y recomendación #1 de OWASP y NIST.
  - Combina resistencia contra ataques acelerados por GPU/ASIC (`Argon2d`) y protección contra ataques de canal lateral en memoria (`Argon2i`).
- **Bóveda de Evidencia Autenticada (`ArgonVault`)**:
  - Cifra contenedores forenses (`.ipedv`) con **AES-256-GCM** vinculando los metadatos del expediente como *Additional Authenticated Data (AAD)*.
- **Cadena de Custodia Inalterable (`ChainedCustodyLog`)**:
  - Bitácora secuencial en formato JSONL donde cada eslabón se firma con **HMAC-SHA256** (llave derivada por Argon2id) encadenado al eslabón previo y sellado con firma elíptica **Ed25519** (cumplimiento ISO/IEC 27037, 27041, 27042 y 27043).
- **Hash Primario SHA-256 en Vuelo (`MultiHasher`)**:
  - Calcula simultáneamente **SHA-256 (estándar obligatorio US/NIST)**, SHA-1 y MD5 en una sola pasada de lectura.

---

## 🤖 Especialización Universal en Android (Todas las Versiones: Android 4.0 a 16+)

El motor `AndroidVersionMatrix` (`src/ipedpy/android/version_matrix.py`) adapta automáticamente los métodos de adquisición y análisis según la generación del sistema operativo:

| Era de Android | Versiones / SDK | Esquema de Cifrado | Capacidades de Extracción y Análisis en IPEDPY |
| :--- | :---: | :---: | :--- |
| **Era 1** | Android 4.0 – 5.1 (API 14–22) | Sin cifrado / FDE opcional | `adb backup` completo, `wpa_supplicant.conf`, `accounts.db`, Content Providers. |
| **Era 2** | Android 6.0 – 9.0 (API 23–28) | FDE ➔ FBE v1 (Android 7+) | Separación Credential/Device (`accounts_ce.db` / `accounts_de.db`), `usagestats` XML, `WifiConfigStore.xml`. |
| **Era 3** | Android 10 – 11 (API 29–30) | FBE v2 + Scoped Storage | Telemetría profunda `bugreportz`, `dumpsys usagestats`, extracción de mensajería y llamadas. |
| **Era 4** | Android 12 – 16+ (API 31–36+) | FBE v2 + Bloqueo `adb backup` | Streaming POSIX PAX TAR en una pasada, recuperación de mensajes borrados desde `dumpsys notification`, extracción de APKs. |

### Artefactos Móviles Soportados
1. **Desempaquetador Nativo `.ab` (`AndroidBackupUnpacker`)**: Convierte y descifra archivos `ANDROID BACKUP` (`.ab` v1 a v5, zlib y `AES-256-CBC`) a `.tar` **100% en Python sin requerir Java ni `abe.jar`**.
2. **WhatsApp (Android e iOS)**: Descifrado `crypt12/14/15`, esquemas modernos (`message`, `chat`, `jid`) y legados (`messages`), `ChatStorage.sqlite`.
3. **Telegram y Cellebrite UFED/UFDR**: `cache4.db`, `telegram.sqlite`, contenedores `.ufdr` y `report.xml`.
4. **Cuentas del Dispositivo (`AndroidAccountsExtractor`)**: `accounts.db`, `accounts_ce.db` y `accounts_de.db`.
5. **Actividad de Aplicaciones (`AndroidUsageStatsParser`)**: Archivos XML diarios y volcados `dumpsys usagestats`.
6. **Recuperación de Mensajes Eliminados (`AndroidNotificationExtractor`)**: Extrae notificaciones históricas de `dumpsys notification`.
7. **Geolocalización Wi-Fi (`AndroidWifiExtractor`)**: `wpa_supplicant.conf` y `WifiConfigStore.xml`.
8. **Inteligencia de Amenazas y Spyware (`ThreatIntelligenceScanner`)**: Detección de indicadores de compromiso (IoCs) de Pegasus, Predator y Stalkerware.

---

## 🧪 Desarrollo y Certificación de Calidad (Linux / Windows)

```bash
# Ejecutar las 32 pruebas unitarias con cobertura
pytest -v --cov=ipedpy tests/

# Verificación de tipos estricta (0 errores)
mypy src tests

# Linter y formato
ruff check src tests
```
