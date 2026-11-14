# IPEDPY: Motor Forense Digital en Python (Port de IPED)

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Type Checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue.svg)](https://mypy-lang.org/)

**IPEDPY** es la reimplementación y evolución en Python de **IPED** (*Indexador e Processador de Evidências Digitais*), la plataforma de análisis forense digital de la Policía Federal de Brasil.

Diseñado bajo el principio de **"Cero Errores" (Zero-Defect Forensics)**, asegura la admisibilidad legal, inmutabilidad de la evidencia, tipado estricto (`mypy --strict`) y paridad funcional frente al motor Java original.

---

## 📱 Prioridad: Suite de Artefactos Móviles (`ipedpy.parsers.mobile`)

En respuesta a las necesidades críticas de investigación criminal y corporativa, esta versión implementa como primera prioridad los parsers de artefactos móviles:

1. **WhatsApp (`ipedpy.parsers.mobile.whatsapp`)**:
   - **Android**: Extractor completo de `msgstore.db` tanto en esquemas modernos (`message`, `chat`, `jid`, `message_media`, `message_location`) como legados (`messages`).
   - **iOS**: Extractor de `ChatStorage.sqlite` (`ZWAMESSAGE`, `ZWACHATSESSION`, `ZWAMEDIAITEM`) con normalización de marcas de tiempo Cocoa Epoch a UTC.
   - **Descifrado Forense**: Soporte para bases de datos protegidas `msgstore.db.crypt12/14/15` con AES-GCM y clave forense.
2. **Telegram (`ipedpy.parsers.mobile.telegram`)**:
   - Extractor de `cache4.db` en Android y `telegram.sqlite` en iOS.
   - Análisis de diálogos, canales, grupos y mensajes de texto y multimedia.
3. **Cellebrite UFED / UFDR (`ipedpy.parsers.mobile.ufed`)**:
   - Parser nativo de contenedores `.ufdr` y reportes estructurados `report.xml`.
   - Extracción de actividades de chat (`ChatActivity`), llamadas telefónicas (`Call`), contactos (`Contact`) y localizaciones GPS (`Location`).
4. **Artefactos Nativos de Sistema Operativo Móvil**:
   - **Android**: Registro de llamadas (`calllog.db`), SMS/MMS (`mmssms.db`, `telephony.db`) y libreta de contactos (`contacts2.db`).
   - **iOS**: Historial de llamadas (`CallHistory.storedata`), SMS/iMessage (`sms.db`) y contactos (`AddressBook.sqlitedb`).

---

## 🏛️ Arquitectura Modular

```
src/ipedpy/
├── core/                       # Contratos fundamentales y modelos inmutables
│   ├── item.py                 # Modelo Item (Pydantic v2) equivalente a IItem
│   ├── properties.py           # BasicProps y ExtraProperties compatibles con IPED Java
│   ├── case.py                 # CaseInfo y CaseData para el ciclo de vida del caso
│   ├── datasource.py           # Abstracción DataSource de evidencia
│   └── exceptions.py           # Excepciones tipadas forenses
├── parsers/                    # Suite de extractores de evidencia
│   ├── base.py                 # BaseParser interfaz común
│   └── mobile/                 # Módulo de artefactos móviles prioritario
│       ├── models.py           # ChatMessage, ChatConversation, CallRecord, ContactRecord
│       ├── whatsapp/           # Extractores Android, iOS y descifrado crypt
│       ├── telegram/           # Extractores Android e iOS
│       ├── ufed/               # Parser Cellebrite UFED/UFDR
│       ├── android/            # Llamadas, SMS y Contactos nativos
│       └── ios/                # Llamadas, SMS y Contactos nativos
```

---

## 🚀 Instalación y Desarrollo

### Requisitos
- Python >= 3.11
- Gestor `uv` (recomendado) o `pip`

### Configuración del Entorno Virtual

```bash
# Crear entorno virtual
uv venv .venv
source .venv/bin/activate

# Instalar dependencias en modo editable
uv pip install -e ".[dev]"
```

### Ejecución de Pruebas y Validación de Calidad

```bash
# Ejecutar suite de pruebas unitarias
pytest -v --cov=ipedpy tests/

# Linter y verificación de formato
ruff check src tests
ruff format --check src tests

# Verificación de tipos estricta (100% libre de errores)
mypy src tests
```

---

## 📜 Licencia

Distribuido bajo licencia GNU General Public License v3 (GPL-3.0-or-later), en conformidad con el proyecto original IPED.
