"""Modular Android permission intelligence database."""

from __future__ import annotations

import json
from pathlib import Path

from apk_perm_audit.errors import ConfigError
from apk_perm_audit.models import PermissionIntel, RiskLevel

_REF_MANIFEST = "https://developer.android.com/reference/android/Manifest.permission"
_REF_PERMS_OVERVIEW = "https://developer.android.com/guide/topics/permissions/overview"
_REF_PRIVACY_BEST = "https://developer.android.com/training/articles/user-data-ids"


def _p(
    short_name: str,
    human_name: str,
    protection_level: str,
    group: str,
    base_risk: RiskLevel,
    technical_explanation: str,
    misuse_scenarios: tuple[str, ...],
    legitimate_use_cases: tuple[str, ...],
    android_version_notes: str,
    references: tuple[str, ...] = (),
    deprecated_in_api: int | None = None,
    identifier: str | None = None,
) -> PermissionIntel:
    full_id = identifier or f"android.permission.{short_name}"
    refs = references or (f"{_REF_MANIFEST}#{short_name}", _REF_PERMS_OVERVIEW)
    return PermissionIntel(
        identifier=full_id,
        short_name=short_name,
        human_name=human_name,
        protection_level=protection_level,
        group=group,
        base_risk=base_risk,
        technical_explanation=technical_explanation,
        misuse_scenarios=misuse_scenarios,
        legitimate_use_cases=legitimate_use_cases,
        android_version_notes=android_version_notes,
        references=refs,
        deprecated_in_api=deprecated_in_api,
    )


BUILTIN_PERMISSIONS: tuple[PermissionIntel, ...] = (
    # --- SMS & Telephony ---
    _p(
        short_name="READ_SMS",
        human_name="Read SMS Messages",
        protection_level="dangerous",
        group="SMS",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows the application to read SMS messages stored on the device via the Telephony "
            "ContentProvider, including verification codes (OTPs) and private conversations."
        ),
        misuse_scenarios=(
            "Intercepting SMS-based two-factor authentication (2FA/OTP) codes.",
            "Exfiltrating private text communications or banking alerts.",
        ),
        legitimate_use_cases=(
            "Default SMS/MMS messaging apps and carrier-backed voicemail/backup utilities.",
        ),
        android_version_notes=(
            "Runtime permission since Android 6.0 (API 23). Google Play heavily restricts this "
            "permission to default SMS handlers or narrowly approved workflows; modern apps should "
            "prefer the SMS Retriever API or SMS User Consent API instead."
        ),
        references=(
            f"{_REF_MANIFEST}#READ_SMS",
            "https://developer.android.com/identity/sms-verifier",
        ),
    ),
    _p(
        short_name="RECEIVE_SMS",
        human_name="Receive Incoming SMS Messages",
        protection_level="dangerous",
        group="SMS",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows the application to receive and inspect incoming SMS broadcast intents "
            "(SMS_RECEIVED) in real time as messages arrive."
        ),
        misuse_scenarios=(
            "Real-time interception of banking or account-recovery OTP messages.",
            "Silent command-and-control triggers delivered over SMS.",
        ),
        legitimate_use_cases=(
            "Default SMS clients and emergency/carrier alert receivers.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. On Android 4.4 (API 19)+, non-default SMS apps "
            "cannot abort the SMS_RECEIVED broadcast, though they can still read it if granted. "
            "Google Play restricts broad use in favor of the SMS Retriever API."
        ),
        references=(
            f"{_REF_MANIFEST}#RECEIVE_SMS",
            "https://developer.android.com/identity/sms-verifier",
        ),
    ),
    _p(
        short_name="SEND_SMS",
        human_name="Send SMS Messages",
        protection_level="dangerous",
        group="SMS",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows the application to send SMS messages programmatically via SmsManager without "
            "opening the user's default messaging UI."
        ),
        misuse_scenarios=(
            "Sending unauthorized messages to premium-rate numbers (toll fraud).",
            "Spreading phishing links to entries in the user's contact list.",
        ),
        legitimate_use_cases=(
            "Default SMS messaging apps, device-finder/anti-theft tools, or automated SOS apps.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Android includes rate-limiting and premium-SMS "
            "confirmation dialogs in framework telephony services."
        ),
    ),
    _p(
        short_name="READ_CALL_LOG",
        human_name="Read Call Log",
        protection_level="dangerous",
        group="Call Log",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Grants read access to the system call history database, including incoming, outgoing, "
            "and missed phone numbers, timestamps, and call durations."
        ),
        misuse_scenarios=(
            "Mapping social graphs, caller identities, and user behavioral schedules.",
            "Harvesting phone numbers for spam or targeted social engineering.",
        ),
        legitimate_use_cases=(
            "Default phone/dialer apps, caller-ID/spam blockers, and enterprise call-accounting apps.",
        ),
        android_version_notes=(
            "Split into its own CALL_LOG permission group in Android 9 (API 28); prior to API 28 "
            "it shared the PHONE group. Google Play restricts use primarily to default dialer apps."
        ),
    ),
    _p(
        short_name="WRITE_CALL_LOG",
        human_name="Write Call Log",
        protection_level="dangerous",
        group="Call Log",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows inserting, modifying, or deleting entries in the device call log database."
        ),
        misuse_scenarios=(
            "Erasing evidence of unauthorized outgoing calls (e.g., toll-fraud calls).",
            "Injecting spoofed call history records.",
        ),
        legitimate_use_cases=(
            "Default phone dialer applications and authorized call-history restore utilities.",
        ),
        android_version_notes=(
            "Separated into the CALL_LOG permission group in Android 9 (API 28)."
        ),
    ),
    _p(
        short_name="READ_PHONE_STATE",
        human_name="Read Phone State and Identity",
        protection_level="dangerous",
        group="Phone",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows read-only access to telephony state including cellular network info, active "
            "call state, and (on older Android versions) hardware/SIM identifiers."
        ),
        misuse_scenarios=(
            "Device fingerprinting and cross-app tracking on older Android releases.",
            "Monitoring when calls start or end to infer user activity.",
        ),
        legitimate_use_cases=(
            "Pausing media playback during incoming calls or displaying carrier connectivity details.",
        ),
        android_version_notes=(
            "Starting in Android 10 (API 29), non-privileged apps with READ_PHONE_STATE can no "
            "longer read non-resettable identifiers like IMEI/IMSI/serial. In Android 11 (API 30)+, "
            "reading phone numbers requires READ_PHONE_NUMBERS instead."
        ),
        references=(
            f"{_REF_MANIFEST}#READ_PHONE_STATE",
            _REF_PRIVACY_BEST,
        ),
    ),
    _p(
        short_name="READ_PHONE_NUMBERS",
        human_name="Read Phone Numbers",
        protection_level="dangerous",
        group="Phone",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows read access to the device's own phone numbers stored on the SIM or line1 config."
        ),
        misuse_scenarios=(
            "Harvesting the user's phone number silently for profiling or account enumeration.",
        ),
        legitimate_use_cases=(
            "Messaging, VoIP, or banking onboarding flows that pre-fill the user's number.",
        ),
        android_version_notes=(
            "Introduced in Android 8.0 (API 26); required for getLine1Number() on Android 11 (API 30)+."
        ),
    ),
    _p(
        short_name="CALL_PHONE",
        human_name="Directly Call Phone Numbers",
        protection_level="dangerous",
        group="Phone",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows initiating phone calls directly without passing through the system dialer UI."
        ),
        misuse_scenarios=(
            "Placing unauthorized calls or triggering premium-rate voice numbers.",
        ),
        legitimate_use_cases=(
            "Custom dialers, accessibility speed-dial widgets, and emergency assistance apps.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Apps that only need to pre-populate the dialer should "
            "use ACTION_DIAL without requiring CALL_PHONE."
        ),
    ),
    _p(
        short_name="PROCESS_OUTGOING_CALLS",
        human_name="Process Outgoing Calls (Deprecated)",
        protection_level="dangerous",
        group="Call Log",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows monitoring, modifying, or aborting outgoing phone calls via NEW_OUTGOING_CALL broadcasts."
        ),
        misuse_scenarios=(
            "Surveilling dialed numbers or silently redirecting calls.",
        ),
        legitimate_use_cases=(
            "Legacy VoIP routing and enterprise call-prefixing apps.",
        ),
        android_version_notes=(
            "Deprecated in Android 10 (API 29) in favor of CallRedirectionService."
        ),
        deprecated_in_api=29,
    ),
    # --- Contacts & Calendar ---
    _p(
        short_name="READ_CONTACTS",
        human_name="Read Contacts",
        protection_level="dangerous",
        group="Contacts",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Grants read access to the user's address book via ContactsContract, including names, "
            "phone numbers, email addresses, and organization metadata."
        ),
        misuse_scenarios=(
            "Bulk harvesting of personal and professional contact lists for spam or phishing.",
            "Inferring sensitive relationships without explicit per-contact user selection.",
        ),
        legitimate_use_cases=(
            "Messaging, VoIP, email clients, and social apps offering friend discovery.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Apps needing only a single chosen contact should use "
            "the system Contact Picker intent without requesting READ_CONTACTS."
        ),
    ),
    _p(
        short_name="WRITE_CONTACTS",
        human_name="Modify or Delete Contacts",
        protection_level="dangerous",
        group="Contacts",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows creating, updating, or deleting entries in the device ContactsProvider."
        ),
        misuse_scenarios=(
            "Injecting fraudulent support phone numbers or corrupting/deleting the address book.",
        ),
        legitimate_use_cases=(
            "Contact managers, CRM sync adapters, and backup/restore utilities.",
        ),
        android_version_notes=(
            "Runtime permission since API 23."
        ),
    ),
    _p(
        short_name="GET_ACCOUNTS",
        human_name="Find Accounts on Device",
        protection_level="dangerous",
        group="Contacts",
        base_risk=RiskLevel.LOW,
        technical_explanation=(
            "Allows querying the AccountManager for registered accounts (such as Google or email "
            "accounts) present on the device."
        ),
        misuse_scenarios=(
            "Enumerating user email addresses or linked services for profiling.",
        ),
        legitimate_use_cases=(
            "Multi-account login selectors and enterprise MDM/SSO integration.",
        ),
        android_version_notes=(
            "Since Android 8.0 (API 26), AccountManager.getAccounts() is gated by authenticator "
            "signature or user selection rather than GET_ACCOUNTS alone."
        ),
    ),
    _p(
        short_name="READ_CALENDAR",
        human_name="Read Calendar Events",
        protection_level="dangerous",
        group="Calendar",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows reading calendar events, attendee lists, meeting locations, and reminders."
        ),
        misuse_scenarios=(
            "Exfiltrating private schedules, corporate meeting details, and travel plans.",
        ),
        legitimate_use_cases=(
            "Calendar widgets, productivity planners, and travel itinerary apps.",
        ),
        android_version_notes="Runtime permission since API 23.",
    ),
    _p(
        short_name="WRITE_CALENDAR",
        human_name="Add or Modify Calendar Events",
        protection_level="dangerous",
        group="Calendar",
        base_risk=RiskLevel.LOW,
        technical_explanation=(
            "Allows creating, editing, or removing events in the user's CalendarProvider."
        ),
        misuse_scenarios=(
            "Injecting spam/phishing calendar invites or deleting reminders.",
        ),
        legitimate_use_cases=(
            "Booking, event ticketing, and calendar synchronization apps.",
        ),
        android_version_notes="Runtime permission since API 23; CalendarContract intents avoid needing it for single events.",
    ),
    # --- Sensors, Camera, Microphone ---
    _p(
        short_name="RECORD_AUDIO",
        human_name="Record Audio (Microphone)",
        protection_level="dangerous",
        group="Microphone",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows capturing audio from the device microphone via AudioRecord or MediaRecorder."
        ),
        misuse_scenarios=(
            "Covert ambient eavesdropping or recording private phone/room conversations.",
        ),
        legitimate_use_cases=(
            "Voice recorders, VoIP/video conferencing, speech-to-text, and music apps.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Android 11 (API 30)+ restricts background microphone "
            "access unless a microphone foreground service type is active; Android 12 (API 31)+ "
            "displays a status-bar privacy indicator and global mic toggle."
        ),
        references=(
            f"{_REF_MANIFEST}#RECORD_AUDIO",
            "https://developer.android.com/guide/topics/media/mediarecorder",
        ),
    ),
    _p(
        short_name="CAMERA",
        human_name="Access Camera",
        protection_level="dangerous",
        group="Camera",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows capturing photos and video directly using android.hardware.camera2 or CameraX."
        ),
        misuse_scenarios=(
            "Unauthorized photo/video capture or silent visual surveillance when active.",
        ),
        legitimate_use_cases=(
            "Photography, QR/barcode scanning, document capture, video calls, and AR features.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Android 11+ blocks background camera capture for "
            "standard apps; Android 12+ shows a camera privacy indicator and system-wide toggle. "
            "Apps taking single photos can delegate to ACTION_IMAGE_CAPTURE without this permission."
        ),
        references=(
            f"{_REF_MANIFEST}#CAMERA",
            "https://developer.android.com/media/camera/camera-deprecated/photobasics",
        ),
    ),
    _p(
        short_name="BODY_SENSORS",
        human_name="Access Body Sensors",
        protection_level="dangerous",
        group="Sensors",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows access to biometric/health sensors such as heart-rate monitors."
        ),
        misuse_scenarios=(
            "Collecting sensitive physiological health data without clear user disclosure.",
        ),
        legitimate_use_cases=(
            "Fitness trackers, wellness, and medical monitoring companion apps.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Android 13 (API 33) introduced BODY_SENSORS_BACKGROUND "
            "for background sensor access."
        ),
    ),
    _p(
        short_name="ACTIVITY_RECOGNITION",
        human_name="Recognize Physical Activity",
        protection_level="dangerous",
        group="Activity Recognition",
        base_risk=RiskLevel.LOW,
        technical_explanation=(
            "Allows receiving inferred physical activity states (walking, cycling, driving, still)."
        ),
        misuse_scenarios=(
            "Behavioral profiling of daily movement patterns and commute habits.",
        ),
        legitimate_use_cases=(
            "Step counters, fitness apps, and driver-mode safety triggers.",
        ),
        android_version_notes="Introduced as a runtime permission in Android 10 (API 29).",
    ),
    # --- Location ---
    _p(
        short_name="ACCESS_FINE_LOCATION",
        human_name="Access Precise Location",
        protection_level="dangerous",
        group="Location",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Grants access to precise device coordinates derived from GPS, Wi-Fi, and cell towers."
        ),
        misuse_scenarios=(
            "Continuous user movement tracking, home/work address inference, or ad-SDK profiling.",
        ),
        legitimate_use_cases=(
            "Turn-by-turn navigation, ride-hailing, weather alerts, and local discovery.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Starting in Android 12 (API 31), users can grant "
            "approximate location even when the app requests ACCESS_FINE_LOCATION; apps should "
            "also declare ACCESS_COARSE_LOCATION alongside ACCESS_FINE_LOCATION."
        ),
        references=(
            f"{_REF_MANIFEST}#ACCESS_FINE_LOCATION",
            "https://developer.android.com/develop/sensors-and-location/location/permissions",
        ),
    ),
    _p(
        short_name="ACCESS_COARSE_LOCATION",
        human_name="Access Approximate Location",
        protection_level="dangerous",
        group="Location",
        base_risk=RiskLevel.LOW,
        technical_explanation=(
            "Grants access to approximate (city-block level) device location derived from network sources."
        ),
        misuse_scenarios=(
            "Coarse geographic profiling for advertising or analytics.",
        ),
        legitimate_use_cases=(
            "Local weather, regional store finders, and timezone/content localization.",
        ),
        android_version_notes=(
            "Runtime permission since API 23. Preferred over fine location when exact GPS coordinates are unnecessary."
        ),
    ),
    _p(
        short_name="ACCESS_BACKGROUND_LOCATION",
        human_name="Access Location in Background",
        protection_level="dangerous",
        group="Location",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows reading device location continuously even when no app activity is visible or "
            "active as a foreground service."
        ),
        misuse_scenarios=(
            "24/7 covert movement surveillance and building detailed geolocation histories.",
            "Monetizing user location trails via third-party data brokers.",
        ),
        legitimate_use_cases=(
            "Geofencing reminders, family safety locators, and automated fleet/delivery tracking.",
        ),
        android_version_notes=(
            "Introduced in Android 10 (API 29). Starting in Android 11 (API 30), apps cannot "
            "prompt for background location in the initial dialog and must direct users to system "
            "settings ('Allow all the time'). Google Play enforces strict policy review."
        ),
        references=(
            f"{_REF_MANIFEST}#ACCESS_BACKGROUND_LOCATION",
            "https://developer.android.com/develop/sensors-and-location/location/permissions/background",
        ),
    ),
    # --- Storage & Media ---
    _p(
        short_name="READ_EXTERNAL_STORAGE",
        human_name="Read Shared External Storage",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows reading files from shared external storage (downloads, photos, documents, "
            "or other apps' shared media depending on targetSdkVersion)."
        ),
        misuse_scenarios=(
            "Scanning shared storage for sensitive screenshots, PDFs, or exported backups.",
        ),
        legitimate_use_cases=(
            "Gallery viewers, media players, and file browsers on Android 12 and earlier.",
        ),
        android_version_notes=(
            "Scoped storage in Android 10 (API 29)+ limits access to media collections. Deprecated "
            "in Android 13 (API 33) in favor of READ_MEDIA_IMAGES/VIDEO/AUDIO and the Photo Picker; "
            "set android:maxSdkVersion='32' when only needed for older OS versions."
        ),
        deprecated_in_api=33,
        references=(
            f"{_REF_MANIFEST}#READ_EXTERNAL_STORAGE",
            "https://developer.android.com/training/data-storage/shared/media",
        ),
    ),
    _p(
        short_name="WRITE_EXTERNAL_STORAGE",
        human_name="Write Shared External Storage",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows writing to shared external storage on older Android versions."
        ),
        misuse_scenarios=(
            "Planting malicious payloads or modifying shared files across app boundaries on legacy APIs.",
        ),
        legitimate_use_cases=(
            "Saving downloaded media or exported documents on Android 9 (API 28) and below.",
        ),
        android_version_notes=(
            "Has no effect on Android 11 (API 30)+ (acts like READ_EXTERNAL_STORAGE only); apps "
            "should cap with android:maxSdkVersion='28' or '29' and use MediaStore or SAF."
        ),
        deprecated_in_api=30,
    ),
    _p(
        short_name="MANAGE_EXTERNAL_STORAGE",
        human_name="All Files Access (Manage External Storage)",
        protection_level="appop|special",
        group="Storage",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Grants broad read/write access across almost all shared storage directories outside "
            "the app's sandbox, bypassing Android's Scoped Storage isolation."
        ),
        misuse_scenarios=(
            "Reading arbitrary sensitive files (certificates, documents, app artifacts) saved by "
            "other applications or the user in shared storage.",
            "Ransomware-style bulk file encryption or mass document exfiltration.",
        ),
        legitimate_use_cases=(
            "Dedicated file managers, device backup/sync tools, and on-device antivirus scanners.",
        ),
        android_version_notes=(
            "Introduced in Android 11 (API 30). Not a standard runtime dialog; requires sending "
            "the user to ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION in Settings and requires "
            "Play Store policy approval."
        ),
        references=(
            f"{_REF_MANIFEST}#MANAGE_EXTERNAL_STORAGE",
            "https://developer.android.com/training/data-storage/manage-all-files",
        ),
    ),
    _p(
        short_name="READ_MEDIA_IMAGES",
        human_name="Read Shared Image Files",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.LOW,
        technical_explanation="Grants read access to image files in shared media storage.",
        misuse_scenarios=("Scanning user photos or screenshots containing sensitive info.",),
        legitimate_use_cases=("Photo editors and gallery apps; one-off picks should use Photo Picker.",),
        android_version_notes="Introduced in Android 13 (API 33) replacing READ_EXTERNAL_STORAGE for images.",
    ),
    _p(
        short_name="READ_MEDIA_VIDEO",
        human_name="Read Shared Video Files",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.LOW,
        technical_explanation="Grants read access to video files in shared media storage.",
        misuse_scenarios=("Scanning personal video recordings in shared storage.",),
        legitimate_use_cases=("Video editors and media players.",),
        android_version_notes="Introduced in Android 13 (API 33) replacing READ_EXTERNAL_STORAGE for videos.",
    ),
    _p(
        short_name="READ_MEDIA_AUDIO",
        human_name="Read Shared Audio Files",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.LOW,
        technical_explanation="Grants read access to audio files in shared media storage.",
        misuse_scenarios=("Enumerating local audio files/voice notes saved in shared directories.",),
        legitimate_use_cases=("Music players and podcast managers.",),
        android_version_notes="Introduced in Android 13 (API 33).",
    ),
    _p(
        short_name="READ_MEDIA_VISUAL_USER_SELECTED",
        human_name="Read User-Selected Photos and Videos",
        protection_level="dangerous",
        group="Storage",
        base_risk=RiskLevel.INFO,
        technical_explanation=(
            "Indicates support for Android 14's partial photo/video selection mode rather than full library access."
        ),
        misuse_scenarios=("Minimal misuse potential because access is scoped to user-selected items.",),
        legitimate_use_cases=("Privacy-preserving media sharing and upload workflows.",),
        android_version_notes="Introduced in Android 14 (API 34).",
    ),
    # --- Special App Access / Overlay / Install / Package Visibility ---
    _p(
        short_name="SYSTEM_ALERT_WINDOW",
        human_name="Display Over Other Apps (Screen Overlay)",
        protection_level="signature|appop|special",
        group="Special Access",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows creating TYPE_APPLICATION_OVERLAY windows drawn on top of other applications "
            "and system dialogs."
        ),
        misuse_scenarios=(
            "Tapjacking / clickjacking attacks tricking users into tapping hidden permission prompts.",
            "Overlay phishing screens placed over banking or authentication apps to steal credentials.",
        ),
        legitimate_use_cases=(
            "Floating chat heads, screen-dimmer/blue-light filters, accessibility magnifiers, and "
            "picture-in-picture tools.",
        ),
        android_version_notes=(
            "Requires explicit user opt-in in Settings (ACTION_MANAGE_OVERLAY_PERMISSION) on API 23+. "
            "Android 12 (API 31)+ allows untrusted touch events to be blocked over sensitive windows."
        ),
        references=(
            f"{_REF_MANIFEST}#SYSTEM_ALERT_WINDOW",
            "https://developer.android.com/privacy-and-security/risks/tapjacking",
        ),
    ),
    _p(
        short_name="REQUEST_INSTALL_PACKAGES",
        human_name="Request Package Installations",
        protection_level="signature|appop|special",
        group="Special Access",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows the app to prompt the system package installer to install additional APK files "
            "from local storage."
        ),
        misuse_scenarios=(
            "Dropper behavior: downloading and prompting installation of secondary malicious APKs.",
            "Bypassing Play Store review via out-of-band self-updating payloads.",
        ),
        legitimate_use_cases=(
            "Alternative app stores, enterprise MDM clients, web browsers, and file managers.",
        ),
        android_version_notes=(
            "Introduced in Android 8.0 (API 26) as a per-app 'Install unknown apps' special toggle. "
            "Restricted by Google Play policy unless the app's core purpose is package distribution."
        ),
        references=(
            f"{_REF_MANIFEST}#REQUEST_INSTALL_PACKAGES",
            "https://developer.android.com/reference/android/content/Intent#ACTION_INSTALL_PACKAGE",
        ),
    ),
    _p(
        short_name="QUERY_ALL_PACKAGES",
        human_name="Query All Installed Packages",
        protection_level="normal|special_policy",
        group="Package Visibility",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Grants unrestricted visibility into the full list of installed applications on the "
            "device, bypassing Android 11 package-visibility filtering."
        ),
        misuse_scenarios=(
            "Fingerprinting the user's installed banking, crypto, security, or medical apps.",
            "Identifying security/AV tools or targeted banking apps prior to overlay/phishing attacks.",
        ),
        legitimate_use_cases=(
            "Device launchers, antivirus/security scanners, accessibility tools, and backup managers.",
        ),
        android_version_notes=(
            "Introduced in Android 11 (API 30) alongside <queries> filtering. Most apps should "
            "declare specific packages or intents in <queries> rather than requesting QUERY_ALL_PACKAGES."
        ),
        references=(
            f"{_REF_MANIFEST}#QUERY_ALL_PACKAGES",
            "https://developer.android.com/training/package-visibility",
        ),
    ),
    _p(
        short_name="WRITE_SETTINGS",
        human_name="Modify System Settings",
        protection_level="signature|appop|special",
        group="Special Access",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Allows modifying global system settings such as screen brightness, timeout, or ringtone."
        ),
        misuse_scenarios=(
            "Altering device usability settings or keeping the screen unlocked/dimmed unexpectedly.",
        ),
        legitimate_use_cases=(
            "Battery savers, automation utilities, and custom volume/brightness controllers.",
        ),
        android_version_notes="Requires Settings toggle (ACTION_MANAGE_WRITE_SETTINGS) since API 23.",
    ),
    _p(
        short_name="PACKAGE_USAGE_STATS",
        human_name="Access App Usage Statistics",
        protection_level="signature|privileged|appop|special",
        group="Special Access",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Allows querying UsageStatsManager to inspect which apps are currently in the foreground "
            "and historical app-launch frequencies."
        ),
        misuse_scenarios=(
            "Monitoring when the user opens banking or authentication apps to trigger phishing overlays.",
            "Detailed behavioral profiling of screen time and app usage.",
        ),
        legitimate_use_cases=(
            "Digital wellbeing timers, parental controls, and enterprise productivity analytics.",
        ),
        android_version_notes="Requires special 'Usage Access' approval in Settings since API 21.",
    ),
    # --- High-Privilege Bindings (Accessibility / Device Admin / Notifications / VPN) ---
    _p(
        short_name="BIND_ACCESSIBILITY_SERVICE",
        human_name="Bind Accessibility Service",
        protection_level="signature",
        group="Device Administration & Accessibility",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "A service-protection permission declared on an AccessibilityService so only the system "
            "can bind to it. Once enabled by the user in Accessibility Settings, an AccessibilityService "
            "can read UI hierarchy/screen text across all apps and inject automated clicks or keystrokes."
        ),
        misuse_scenarios=(
            "Reading passwords, banking balances, or 2FA codes directly from other apps' UI trees.",
            "Automating taps to silently grant permissions, disable Play Protect, or authorize transfers.",
        ),
        legitimate_use_cases=(
            "Screen readers, assistive input tools for users with disabilities, and legitimate password managers.",
        ),
        android_version_notes=(
            "Note: BIND_ACCESSIBILITY_SERVICE is normally placed as android:permission on a <service> "
            "rather than <uses-permission>; seeing it in <uses-permission> is anomalous or redundant, "
            "while declaring an AccessibilityService warrants thorough review. Android 13 (API 33)+ "
            "blocks Accessibility access for sideloaded apps via 'Restricted Settings' unless manually bypassed."
        ),
        references=(
            f"{_REF_MANIFEST}#BIND_ACCESSIBILITY_SERVICE",
            "https://developer.android.com/guide/topics/ui/accessibility/service",
        ),
    ),
    _p(
        short_name="BIND_DEVICE_ADMIN",
        human_name="Bind Device Administrator",
        protection_level="signature",
        group="Device Administration & Accessibility",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Required on DeviceAdminReceiver components so the system can bind administrative "
            "policies (lock screen, password rules, or factory wipe)."
        ),
        misuse_scenarios=(
            "Preventing easy uninstallation while Device Admin remains active.",
            "Locking the device screen or wiping data in ransomware/stalkerware.",
        ),
        legitimate_use_cases=(
            "Enterprise Mobile Device Management (MDM) and corporate security compliance clients.",
        ),
        android_version_notes=(
            "Legacy Device Admin APIs were largely deprecated in Android 10 (API 29) in favor of "
            "Managed Profiles / Work Profile (Android Enterprise)."
        ),
    ),
    _p(
        short_name="BIND_NOTIFICATION_LISTENER_SERVICE",
        human_name="Bind Notification Listener Service",
        protection_level="signature",
        group="Device Administration & Accessibility",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Required on NotificationListenerService components. Once enabled in Notification Access "
            "Settings, the app can read, dismiss, and invoke actions on notifications from all apps."
        ),
        misuse_scenarios=(
            "Intercepting 2FA/OTP codes or private chat messages displayed in notifications without "
            "needing READ_SMS.",
        ),
        legitimate_use_cases=(
            "Smartwatch/wearable companions, car head-unit relays, and notification organizers.",
        ),
        android_version_notes="Requires explicit user enablement in Notification Access Settings.",
    ),
    _p(
        short_name="BIND_VPN_SERVICE",
        human_name="Bind VPN Service",
        protection_level="signature",
        group="Network",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation=(
            "Required on VpnService implementations so the system can route device network traffic "
            "through a local TUN interface controlled by the app."
        ),
        misuse_scenarios=(
            "Intercepting or rerouting unencrypted device network traffic or performing DNS hijacking.",
        ),
        legitimate_use_cases=(
            "VPN clients, local firewall/ad-blockers, and developer network-debugging tools.",
        ),
        android_version_notes="Requires user consent via VpnService.prepare() before activation.",
    ),
    # --- Network, Connectivity & Background ---
    _p(
        short_name="INTERNET",
        human_name="Full Network Access",
        protection_level="normal",
        group="Network",
        base_risk=RiskLevel.INFO,
        technical_explanation=(
            "Allows opening network sockets and making HTTP/HTTPS/TCP/UDP connections."
        ),
        misuse_scenarios=(
            "Required for data exfiltration or C2 communication when combined with sensitive data permissions.",
        ),
        legitimate_use_cases=(
            "Virtually all connected mobile applications (APIs, web views, analytics, updates).",
        ),
        android_version_notes="Normal permission automatically granted at install time since API 1.",
    ),
    _p(
        short_name="ACCESS_NETWORK_STATE",
        human_name="View Network Connections",
        protection_level="normal",
        group="Network",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows checking whether network connectivity (Wi-Fi/cellular) is available.",
        misuse_scenarios=("Minimal standalone risk; used to gate network operations.",),
        legitimate_use_cases=("Offline mode detection and adaptive media quality.",),
        android_version_notes="Normal permission automatically granted at install time.",
    ),
    _p(
        short_name="ACCESS_WIFI_STATE",
        human_name="View Wi-Fi Connections",
        protection_level="normal",
        group="Network",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows querying Wi-Fi state and link details.",
        misuse_scenarios=("SSID/BSSID fingerprinting on older Android versions if location is also granted.",),
        legitimate_use_cases=("Determining unmetered Wi-Fi status before large downloads.",),
        android_version_notes="Reading SSID/BSSID since Android 8.1+ also requires location permission.",
    ),
    _p(
        short_name="CHANGE_WIFI_STATE",
        human_name="Connect/Disconnect Wi-Fi",
        protection_level="normal",
        group="Network",
        base_risk=RiskLevel.LOW,
        technical_explanation="Allows changing Wi-Fi connectivity state or initiating scans.",
        misuse_scenarios=("Triggering frequent Wi-Fi scans or disrupting connectivity.",),
        legitimate_use_cases=("IoT device onboarding and Wi-Fi setup companions.",),
        android_version_notes="Wi-Fi scan results are throttled and gated by location since Android 9/10.",
    ),
    _p(
        short_name="BLUETOOTH",
        human_name="Pair with Bluetooth Devices (Legacy)",
        protection_level="normal",
        group="Bluetooth",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows connecting to paired Bluetooth devices on Android 11 and earlier.",
        misuse_scenarios=("Minimal standalone risk.",),
        legitimate_use_cases=("Audio accessories and wearable device connections.",),
        android_version_notes="Replaced by BLUETOOTH_CONNECT in Android 12 (API 31); set maxSdkVersion='30'.",
        deprecated_in_api=31,
    ),
    _p(
        short_name="BLUETOOTH_ADMIN",
        human_name="Access Bluetooth Settings (Legacy)",
        protection_level="normal",
        group="Bluetooth",
        base_risk=RiskLevel.LOW,
        technical_explanation="Allows discovering and pairing Bluetooth devices on Android 11 and earlier.",
        misuse_scenarios=("BLE beacon proximity tracking on older Android releases.",),
        legitimate_use_cases=("Wearable and IoT pairing workflows.",),
        android_version_notes="Replaced by BLUETOOTH_SCAN / BLUETOOTH_CONNECT in Android 12 (API 31).",
        deprecated_in_api=31,
    ),
    _p(
        short_name="BLUETOOTH_SCAN",
        human_name="Scan Nearby Bluetooth Devices",
        protection_level="dangerous",
        group="Bluetooth",
        base_risk=RiskLevel.LOW,
        technical_explanation="Allows discovering nearby Bluetooth/BLE devices on Android 12+.",
        misuse_scenarios=("Indoor proximity tracking via BLE beacons unless neverForLocation is set.",),
        legitimate_use_cases=("Connecting to headphones, smartwatches, and medical/IoT peripherals.",),
        android_version_notes=(
            "Introduced in Android 12 (API 31). Include usesPermissionFlags='neverForLocation' "
            "if scan results are not used to derive physical location."
        ),
    ),
    _p(
        short_name="BLUETOOTH_CONNECT",
        human_name="Connect to Paired Bluetooth Devices",
        protection_level="dangerous",
        group="Bluetooth",
        base_risk=RiskLevel.LOW,
        technical_explanation="Allows connecting to already-paired Bluetooth devices on Android 12+.",
        misuse_scenarios=("Minimal standalone risk beyond enumerating paired device names.",),
        legitimate_use_cases=("Bluetooth audio, car kits, and wearables.",),
        android_version_notes="Introduced in Android 12 (API 31) under NEARBY_DEVICES.",
    ),
    _p(
        short_name="NFC",
        human_name="Control Near Field Communication",
        protection_level="normal",
        group="Connectivity",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows reading/writing NFC tags and Host Card Emulation.",
        misuse_scenarios=("Unauthorized NFC tag interaction only when device is unlocked and tapped.",),
        legitimate_use_cases=("Tap-to-pay, transit cards, and hardware security key authentication.",),
        android_version_notes="Normal permission since API 9.",
    ),
    _p(
        short_name="RECEIVE_BOOT_COMPLETED",
        human_name="Run at Startup",
        protection_level="normal",
        group="Background Execution",
        base_risk=RiskLevel.LOW,
        technical_explanation=(
            "Allows receiving the ACTION_BOOT_COMPLETED broadcast after the device finishes booting."
        ),
        misuse_scenarios=(
            "Establishing persistence so background monitoring/spyware components restart after reboot.",
        ),
        legitimate_use_cases=(
            "Rescheduling alarms, sync jobs, messaging push listeners, and widgets after reboot.",
        ),
        android_version_notes=(
            "Normal permission; background execution limits on API 26+ restrict what can start "
            "from BOOT_COMPLETED without WorkManager or a foreground service."
        ),
    ),
    _p(
        short_name="WAKE_LOCK",
        human_name="Prevent Device from Sleeping",
        protection_level="normal",
        group="Background Execution",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows keeping the CPU awake or screen lit using PowerManager wake locks.",
        misuse_scenarios=("Battery drain if held excessively in background tasks.",),
        legitimate_use_cases=("Media playback, navigation, and WorkManager background jobs.",),
        android_version_notes="Normal permission; subject to Doze mode on API 23+.",
    ),
    _p(
        short_name="FOREGROUND_SERVICE",
        human_name="Run Foreground Service",
        protection_level="normal",
        group="Background Execution",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows running a user-visible foreground service with an ongoing notification.",
        misuse_scenarios=("Maintaining persistent background execution (visible via notification).",),
        legitimate_use_cases=("Music playback, active navigation, file uploads, and ongoing calls.",),
        android_version_notes="Required since Android 9 (API 28); Android 14 (API 34)+ also requires typed foreground service permissions.",
    ),
    _p(
        short_name="FOREGROUND_SERVICE_MEDIA_PROJECTION",
        human_name="Foreground Service for Screen Capture",
        protection_level="normal",
        group="Background Execution",
        base_risk=RiskLevel.MEDIUM,
        technical_explanation="Declares that a foreground service performs screen capture via MediaProjection.",
        misuse_scenarios=("Screen recording/streaming if paired with deceptive consent prompts.",),
        legitimate_use_cases=("Screen sharing in video calls, screencasting, and bug-reporting apps.",),
        android_version_notes="Required on Android 14 (API 34)+ for MediaProjection services.",
    ),
    _p(
        short_name="POST_NOTIFICATIONS",
        human_name="Send Notifications",
        protection_level="dangerous",
        group="Notifications",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows posting notifications to the user's notification shade on Android 13+.",
        misuse_scenarios=("Notification spam or misleading promotional alerts.",),
        legitimate_use_cases=("Messaging alerts, reminders, and foreground service status.",),
        android_version_notes="Introduced as a runtime permission in Android 13 (API 33).",
    ),
    _p(
        short_name="SCHEDULE_EXACT_ALARM",
        human_name="Schedule Exact Alarms",
        protection_level="appop|special",
        group="Background Execution",
        base_risk=RiskLevel.LOW,
        technical_explanation="Allows scheduling exact-time alarms via AlarmManager.",
        misuse_scenarios=("Waking device frequently or bypassing battery optimization windows.",),
        legitimate_use_cases=("Alarm clocks, calendar reminders, and medication timers.",),
        android_version_notes="Restricted special access on Android 12 (API 31)+; denied by default on Android 14+.",
    ),
    _p(
        short_name="USE_EXACT_ALARM",
        human_name="Use Exact Alarms (Clock/Calendar)",
        protection_level="normal|special_policy",
        group="Background Execution",
        base_risk=RiskLevel.LOW,
        technical_explanation="Grants automatic exact alarm capability reserved for alarm clocks and calendars.",
        misuse_scenarios=("Unintended battery impact if misused outside alarm/calendar apps.",),
        legitimate_use_cases=("Dedicated alarm clocks, timers, and calendar apps.",),
        android_version_notes="Introduced in Android 13 (API 33); strictly policed by Google Play.",
    ),
    _p(
        short_name="USE_BIOMETRIC",
        human_name="Use Biometric Hardware",
        protection_level="normal",
        group="Security & Authentication",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows prompting the system BiometricPrompt for fingerprint/face authentication.",
        misuse_scenarios=("Minimal risk; biometric templates never leave the hardware TEE/StrongBox.",),
        legitimate_use_cases=("App lock, banking sign-in, and cryptographic key unlock.",),
        android_version_notes="Introduced in Android 9 (API 28) replacing USE_FINGERPRINT.",
    ),
    _p(
        short_name="USE_FINGERPRINT",
        human_name="Use Fingerprint Hardware (Deprecated)",
        protection_level="normal",
        group="Security & Authentication",
        base_risk=RiskLevel.INFO,
        technical_explanation="Legacy permission for FingerprintManager prior to BiometricPrompt.",
        misuse_scenarios=("Minimal risk.",),
        legitimate_use_cases=("Legacy biometric authentication.",),
        android_version_notes="Deprecated in Android 9 (API 28) in favor of USE_BIOMETRIC.",
        deprecated_in_api=28,
    ),
    _p(
        short_name="VIBRATE",
        human_name="Control Vibration",
        protection_level="normal",
        group="Hardware",
        base_risk=RiskLevel.INFO,
        technical_explanation="Allows triggering haptic feedback or device vibration.",
        misuse_scenarios=("Negligible standalone security impact.",),
        legitimate_use_cases=("Notifications, alarms, and tactile UI feedback.",),
        android_version_notes="Normal permission since API 1.",
    ),
    _p(
        short_name="GET_TASKS",
        human_name="Retrieve Running Apps (Deprecated)",
        protection_level="normal",
        group="Package Visibility",
        base_risk=RiskLevel.LOW,
        technical_explanation="Legacy permission to query currently running tasks/activities.",
        misuse_scenarios=("Monitoring active foreground apps on pre-Lollipop devices.",),
        legitimate_use_cases=("Legacy app launchers and task switchers.",),
        android_version_notes="Deprecated in Android 5.0 (API 21); returns only the caller's own tasks on modern Android.",
        deprecated_in_api=21,
    ),
    _p(
        short_name="INSTALL_PACKAGES",
        human_name="Directly Install Packages (System/Privileged)",
        protection_level="signature|privileged",
        group="Privileged",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Privileged system permission allowing silent package installation without user confirmation."
        ),
        misuse_scenarios=(
            "Silent app installation if held by a system-signed or preinstalled component.",
        ),
        legitimate_use_cases=(
            "System app stores (e.g., Google Play Services/Play Store) and OS OTA installers.",
        ),
        android_version_notes=(
            "Signature|privileged only; third-party user-installed APKs will not be granted this permission."
        ),
    ),
    _p(
        short_name="WRITE_SECURE_SETTINGS",
        human_name="Modify Secure System Settings (System/Privileged)",
        protection_level="signature|privileged|development",
        group="Privileged",
        base_risk=RiskLevel.HIGH,
        technical_explanation=(
            "Privileged permission allowing modification of security-sensitive Settings.Secure values "
            "(such as enabled accessibility services or default input methods)."
        ),
        misuse_scenarios=(
            "Enabling sensitive services silently if granted via ADB or system signature.",
        ),
        legitimate_use_cases=(
            "System settings UI, OEM utilities, and ADB-authorized developer tools.",
        ),
        android_version_notes="Not grantable to ordinary third-party apps without ADB or system signature.",
    ),
)


class PermissionDatabase:
    """Lookup and filter interface over built-in and optional custom permission definitions."""

    def __init__(self, entries: list[PermissionIntel] | None = None) -> None:
        self._by_id: dict[str, PermissionIntel] = {}
        self._by_short: dict[str, PermissionIntel] = {}
        for item in entries if entries is not None else BUILTIN_PERMISSIONS:
            self._register(item)

    def _register(self, item: PermissionIntel) -> None:
        self._by_id[item.identifier] = item
        self._by_short[item.short_name] = item

    def load_custom_file(self, path: Path) -> None:
        """Load additional or override permission intelligence entries from JSON."""
        if not path.is_file():
            raise ConfigError(f"Custom permissions file does not exist: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ConfigError(f"Failed to parse custom permissions JSON {path}: {exc}") from exc

        if not isinstance(payload, list):
            raise ConfigError("Custom permissions JSON must be a list of permission objects")

        for idx, raw in enumerate(payload):
            if not isinstance(raw, dict):
                raise ConfigError(f"Custom permission entry #{idx} must be an object")
            try:
                identifier = str(raw["identifier"])
                short_name = str(raw.get("short_name") or identifier.rsplit(".", 1)[-1])
                risk_str = str(raw.get("base_risk", "INFO")).upper()
                entry = PermissionIntel(
                    identifier=identifier,
                    short_name=short_name,
                    human_name=str(raw["human_name"]),
                    protection_level=str(raw.get("protection_level", "unknown")),
                    group=str(raw.get("group", "Custom")),
                    base_risk=RiskLevel[risk_str],
                    technical_explanation=str(raw["technical_explanation"]),
                    misuse_scenarios=tuple(str(x) for x in raw.get("misuse_scenarios", [])),
                    legitimate_use_cases=tuple(str(x) for x in raw.get("legitimate_use_cases", [])),
                    android_version_notes=str(raw.get("android_version_notes", "")),
                    references=tuple(str(x) for x in raw.get("references", [])),
                    deprecated_in_api=raw.get("deprecated_in_api"),
                )
            except KeyError as exc:
                raise ConfigError(
                    f"Custom permission entry #{idx} missing required field {exc}"
                ) from exc
            self._register(entry)

    def lookup(self, name: str) -> PermissionIntel | None:
        """Lookup a permission by full identifier or short name."""
        cleaned = name.strip()
        if cleaned in self._by_id:
            return self._by_id[cleaned]
        if cleaned in self._by_short:
            return self._by_short[cleaned]
        return None

    def list_all(
        self,
        group: str | None = None,
        risk: RiskLevel | None = None,
    ) -> list[PermissionIntel]:
        """Return sorted list of permissions optionally filtered by group and/or base risk."""
        items = list(self._by_id.values())
        if group:
            g_low = group.strip().lower()
            items = [p for p in items if p.group.lower() == g_low]
        if risk is not None:
            items = [p for p in items if p.base_risk == risk]
        return sorted(items, key=lambda p: (-p.base_risk.rank, p.group, p.short_name))

    def count(self) -> int:
        return len(self._by_id)
