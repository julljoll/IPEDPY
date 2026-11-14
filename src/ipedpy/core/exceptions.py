"""
Excepciones tipadas para el motor de procesamiento forense IPEDPY.
"""


class IPEDException(Exception):
    """Excepción base para todos los errores internos de IPEDPY."""


class ParseException(IPEDException):
    """Error al parsear o interpretar el formato interno de un archivo de evidencia."""


class CorruptedEvidenceException(IPEDException):
    """Error cuando un archivo de evidencia o contenedor forense está truncado o dañado."""


class UnsupportedFormatException(IPEDException):
    """Error cuando la evidencia tiene un formato no soportado o desconocido."""


class DecryptionException(IPEDException):
    """Error al intentar descifrar una base de datos o contenedor protegido."""


class ZipBombException(IPEDException):
    """Detectado un archivo comprimido malicioso con ratio de descompresión peligroso."""
