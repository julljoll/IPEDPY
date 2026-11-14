"""
Pruebas unitarias para los extractores avanzados de Android (Android 4.0 a Android 16+):
Cuentas (accounts_ce.db), UsageStats (XML y Dumpsys), Notificaciones y Wi-Fi.
"""

import sqlite3
from pathlib import Path

from ipedpy.parsers.mobile.android.accounts import AndroidAccountsExtractor
from ipedpy.parsers.mobile.android.notifications import AndroidNotificationExtractor
from ipedpy.parsers.mobile.android.usagestats import AndroidUsageStatsParser
from ipedpy.parsers.mobile.android.wifi_bluetooth import AndroidWifiExtractor


def test_android_accounts_ce_extraction(tmp_path: Path) -> None:
    db_path = tmp_path / "accounts_ce.db"
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE accounts (
            _id INTEGER PRIMARY KEY,
            name TEXT,
            type TEXT,
            password TEXT,
            previous_name TEXT,
            last_password_entry_time_millis_epoch INTEGER
        );
    """)
    cur.execute(
        "INSERT INTO accounts VALUES (1, 'sospechoso@gmail.com', 'com.google', NULL, 'antiguo@gmail.com', 1700000000000);"
    )
    cur.execute("INSERT INTO accounts VALUES (2, '+573001112233', 'com.whatsapp', NULL, NULL, 0);")
    conn.commit()
    conn.close()

    extractor = AndroidAccountsExtractor(db_path)
    accounts = extractor.extract()

    assert len(accounts) == 2
    assert accounts[0].name == "sospechoso@gmail.com"
    assert accounts[0].account_type == "com.google"
    assert accounts[0].previous_name == "antiguo@gmail.com"
    assert accounts[0].last_password_entry_time is not None
    assert accounts[1].account_type == "com.whatsapp"


def test_android_usagestats_xml_and_dumpsys() -> None:
    sample_xml = """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
    <usagestats version="1">
        <packages>
            <package lastTimeActive="50000" package="com.whatsapp" timeActive="180000" />
        </packages>
        <event-log>
            <event time="60000" package="org.telegram.messenger" class="org.telegram.ui.LaunchActivity" type="1" />
        </event-log>
    </usagestats>
    """
    events = AndroidUsageStatsParser.parse_xml(sample_xml, base_timestamp_ms=1700000000000)
    assert len(events) == 2
    assert events[0].package_name == "com.whatsapp"
    assert events[0].total_time_ms == 180000
    assert events[1].package_name == "org.telegram.messenger"
    assert events[1].event_type == "MOVE_TO_FOREGROUND"

    sample_dumpsys = """
      package=com.whatsapp totalTimeUsed=02:15:30 lastTimeUsed=2026-10-15 14:22:10
      package=com.zhiliaoapp.musically totalTimeInForeground=45000 lastTimeActive=1700000500000
    """
    dump_events = AndroidUsageStatsParser.parse_dumpsys(sample_dumpsys)
    assert len(dump_events) == 2
    assert dump_events[0].package_name == "com.whatsapp"
    assert dump_events[0].total_time_ms == (2 * 3600 + 15 * 60 + 30) * 1000


def test_android_notification_recovery_of_deleted_messages() -> None:
    sample_dumpsys = """
      NotificationRecord(0x091a8b12: pkg=com.whatsapp user=UserHandle{0} id=1 tag=55119999@s.whatsapp.net
        channel=critical_chat_channel
        postTime=1700000999000
        extras={
          android.title=String (Juan Perez)
          android.text=String (Borra todo antes de que lleguen a la oficina)
        }
        mArchive=true
    """
    records = AndroidNotificationExtractor.parse_dumpsys(sample_dumpsys)
    assert len(records) == 1
    rec = records[0]
    assert rec.package_name == "com.whatsapp"
    assert rec.title == "Juan Perez"
    assert rec.text == "Borra todo antes de que lleguen a la oficina"
    assert rec.is_historical is True
    assert rec.post_time is not None


def test_android_wifi_legacy_and_modern_extraction() -> None:
    wpa_conf = """
    ctrl_interface=wlan0
    network={
        ssid="Oficina_Central_5G"
        psk="ClaveSecreta2026"
        key_mgmt=WPA-PSK
        bssid=aa:bb:cc:dd:ee:ff
        scan_ssid=1
    }
    """
    nets_legacy = AndroidWifiExtractor.parse_wpa_supplicant(wpa_conf)
    assert len(nets_legacy) == 1
    assert nets_legacy[0].ssid == "Oficina_Central_5G"
    assert nets_legacy[0].pre_shared_key == "ClaveSecreta2026"
    assert nets_legacy[0].hidden_ssid is True

    wifi_xml = """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
    <WifiConfigStoreData>
        <NetworkList>
            <Network>
                <WifiConfiguration>
                    <string name="ConfigKey">&quot;Aeropuerto_VIP&quot;WPA_PSK</string>
                    <string name="SSID">&quot;Aeropuerto_VIP&quot;</string>
                    <string name="PreSharedKey">&quot;VipAccess999&quot;</string>
                    <string name="BSSID">11:22:33:44:55:66</string>
                    <boolean name="HiddenSSID" value="false" />
                </WifiConfiguration>
            </Network>
        </NetworkList>
    </WifiConfigStoreData>
    """
    nets_modern = AndroidWifiExtractor.parse_wifi_config_store_xml(wifi_xml)
    assert len(nets_modern) == 1
    assert nets_modern[0].ssid == "Aeropuerto_VIP"
    assert nets_modern[0].pre_shared_key == "VipAccess999"
    assert nets_modern[0].bssid == "11:22:33:44:55:66"
