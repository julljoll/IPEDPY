"""
Extractor Forense de Redes Wi-Fi y Dispositivos Bluetooth en Android (Android 4.0 a Android 16+).
Soporta tanto 'wpa_supplicant.conf' (Android 4.0 - 7.1) como 'WifiConfigStore.xml' (Android 8.0 - 16+).
Fundamental para geolocalización forense mediante SSID/BSSID (routers y puntos de acceso).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass


@dataclass(frozen=True)
class AndroidWifiNetwork:
    """Red Wi-Fi guardada en el dispositivo Android."""

    ssid: str
    pre_shared_key: str | None = None
    key_mgmt: str = "NONE"
    bssid: str | None = None
    hidden_ssid: bool = False
    source_format: str = "WifiConfigStore.xml"


class AndroidWifiExtractor:
    """
    Analiza configuraciones Wi-Fi de todas las generaciones de Android.
    """

    NETWORK_BLOCK_RE = re.compile(r"network\s*=\s*\{([^}]+)\}", re.IGNORECASE | re.DOTALL)

    @classmethod
    def parse_wpa_supplicant(cls, conf_text: str) -> list[AndroidWifiNetwork]:
        """Interpreta archivos wpa_supplicant.conf de Android 4.0 a 7.1."""
        networks: list[AndroidWifiNetwork] = []
        for match in cls.NETWORK_BLOCK_RE.finditer(conf_text):
            block = match.group(1)
            props: dict[str, str] = {}
            for line in block.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                props[k.strip().lower()] = v.strip().strip('"')

            ssid = props.get("ssid")
            if not ssid:
                continue

            networks.append(
                AndroidWifiNetwork(
                    ssid=ssid,
                    pre_shared_key=props.get("psk"),
                    key_mgmt=props.get("key_mgmt", "WPA-PSK"),
                    bssid=props.get("bssid"),
                    hidden_ssid=props.get("scan_ssid") == "1",
                    source_format="wpa_supplicant.conf",
                )
            )
        return networks

    @classmethod
    def parse_wifi_config_store_xml(cls, xml_text: str) -> list[AndroidWifiNetwork]:
        """Interpreta archivos WifiConfigStore.xml de Android 8.0 Oreo a Android 16+."""
        networks: list[AndroidWifiNetwork] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return networks

        for net_el in root.findall(".//Network"):
            wc_el = net_el.find("./WifiConfiguration")
            if wc_el is None:
                continue

            ssid = cls._get_xml_string(wc_el, "SSID")
            if not ssid:
                continue
            ssid = ssid.strip('"')

            psk = cls._get_xml_string(wc_el, "PreSharedKey")
            if psk:
                psk = psk.strip('"')

            bssid = cls._get_xml_string(wc_el, "BSSID")
            config_key = cls._get_xml_string(wc_el, "ConfigKey") or "WPA_PSK"
            if config_key:
                config_key = config_key.strip('"')

            hidden_el = wc_el.find("./boolean[@name='HiddenSSID']")
            hidden = hidden_el is not None and hidden_el.get("value") == "true"

            networks.append(
                AndroidWifiNetwork(
                    ssid=ssid,
                    pre_shared_key=psk,
                    key_mgmt=config_key,
                    bssid=bssid,
                    hidden_ssid=hidden,
                    source_format="WifiConfigStore.xml",
                )
            )

        return networks

    @staticmethod
    def _get_xml_string(parent: ET.Element, name: str) -> str | None:
        el = parent.find(f"./string[@name='{name}']")
        if el is not None and el.text:
            return el.text.strip()
        return None
