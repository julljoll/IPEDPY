"""
Suite completa de extractores forenses para Android (Android 4.0 a Android 16+).
"""

from ipedpy.parsers.mobile.android.accounts import (
    AndroidAccountRecord,
    AndroidAccountsExtractor,
)
from ipedpy.parsers.mobile.android.calls import AndroidCallLogExtractor
from ipedpy.parsers.mobile.android.contacts import AndroidContactsExtractor
from ipedpy.parsers.mobile.android.content_provider_parser import (
    AndroidContentProviderParser,
)
from ipedpy.parsers.mobile.android.notifications import (
    AndroidNotificationExtractor,
    AndroidNotificationRecord,
)
from ipedpy.parsers.mobile.android.sms import AndroidSmsExtractor
from ipedpy.parsers.mobile.android.usagestats import (
    AndroidUsageStatsParser,
    AppUsageEvent,
)
from ipedpy.parsers.mobile.android.wifi_bluetooth import (
    AndroidWifiExtractor,
    AndroidWifiNetwork,
)

__all__ = [
    "AndroidAccountRecord",
    "AndroidAccountsExtractor",
    "AndroidCallLogExtractor",
    "AndroidContactsExtractor",
    "AndroidContentProviderParser",
    "AndroidNotificationExtractor",
    "AndroidNotificationRecord",
    "AndroidSmsExtractor",
    "AndroidUsageStatsParser",
    "AndroidWifiExtractor",
    "AndroidWifiNetwork",
    "AppUsageEvent",
]
