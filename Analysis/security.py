import os
from models.recommendation import create_recommendation, sort_recommendations


def analyze_orphaned_startup_entries(snapshot):
    """
    Identifies LaunchAgent and LaunchDaemon plist configurations whose target
    binary no longer exists on disk.
    """
    findings = []
    startup_entries = snapshot.get("startup_entries", [])

    for entry in startup_entries:
        label = entry.get("label")
        exec_path = entry.get("executable")
        binary_exists = entry.get("binary_exists", True)
        plist_path = entry.get("plist_path")
        run_at_load = entry.get("run_at_load", False)

        if exec_path and not binary_exists:
            severity = "high" if run_at_load else "medium"
            reason = (
                f"Startup configuration '{label}' references an executable that is missing or deleted: '{exec_path}'. "
                f"This broken launchd entry may cause repeated spawn failures or error logging."
            )
            findings.append(create_recommendation(
                rec_id=f"sec-orphaned-startup-{label.lower().replace('.', '-')}",
                category="startup",
                severity=severity,
                finding_type="suspected_cause",
                title=f"Orphaned Startup Configuration: {label}",
                reason=reason,
                target=plist_path,
                action="remove_orphaned_plist",
                reversible=True
            ))

    return findings


_HOMEBREW_EXEC_PREFIXES = (
    "/opt/homebrew/",
    "/usr/local/Cellar/",
    "/usr/local/opt/",
)
_HOMEBREW_LABEL_BIN_PREFIX = "/usr/local/bin/"


def _is_homebrew_service(label, exec_path):
    """Return True if a startup service is managed by Homebrew."""
    is_brew_label = isinstance(label, str) and label.startswith("homebrew.mxcl.")
    if isinstance(exec_path, str) and exec_path.strip():
        if "\x00" in exec_path or ".." in exec_path.replace("\\", "/").split("/"):
            return False
        norm_path = os.path.normpath(exec_path)
        if norm_path.startswith("//"):
            norm_path = "/" + norm_path.lstrip("/")
        if norm_path.startswith(_HOMEBREW_EXEC_PREFIXES):
            return True
        if is_brew_label and norm_path.startswith(_HOMEBREW_LABEL_BIN_PREFIX):
            return True
        return False
    return is_brew_label


def analyze_unsigned_background_services(snapshot):
    """
    Identifies startup daemons and launch agents running without a verified
    Apple Developer ID signature.
    """
    findings = []
    startup_entries = snapshot.get("startup_entries", [])

    for entry in startup_entries:
        label = entry.get("label")
        dev = entry.get("developer", "")
        exec_path = entry.get("executable")
        is_running = entry.get("is_running", False)

        if "Unsigned" in dev or "Unknown" in dev:
            status_text = "actively running" if is_running else "registered"
            if _is_homebrew_service(label, exec_path):
                severity = "info"
                finding_type = "observation"
                reason = (
                    f"Homebrew-managed startup service '{label}' is {status_text} from '{exec_path}'. "
                    "Homebrew-installed binaries are commonly ad-hoc signed or unsigned by default."
                )
            else:
                severity = "medium" if is_running else "low"
                finding_type = "suspected_cause"
                reason = (
                    f"Startup service '{label}' is {status_text} from '{exec_path}', but its binary lacks a verified "
                    "Apple or Developer ID code signature."
                )
            findings.append(create_recommendation(
                rec_id=f"sec-unsigned-startup-{label.lower().replace('.', '-')}",
                category="security",
                severity=severity,
                finding_type=finding_type,
                title=f"Unverified Startup Service: {label}",
                reason=reason,
                target=exec_path or label,
                action="review_unverified_service",
                reversible=True
            ))

    return findings


def analyze_unsigned_applications(snapshot):
    """
    Identifies installed user applications that lack verified code signing.
    """
    findings = []
    apps = snapshot.get("applications", [])

    for app in apps:
        if app.get("type") == "system":
            continue

        name = app.get("name")
        dev = app.get("developer", "")
        path = app.get("path")

        if "Unsigned" in dev or "Unknown" in dev:
            reason = (
                f"Application '{name}' at '{path}' is not signed with a recognized Developer ID certificate. "
                "Unsigned apps are common for open-source or locally built software and are contextual — "
                "not proof of a security issue."
            )
            findings.append(create_recommendation(
                rec_id=f"sec-unsigned-app-{name.lower().replace(' ', '-')}",
                category="security",
                severity="low",
                finding_type="observation",
                title=f"Unverified Application Signature: {name}",
                reason=reason,
                target=path,
                action="review_unverified_application",
                reversible=True
            ))

    return findings


def analyze_unusual_executable_paths(snapshot):
    """
    Identifies startup items or background programs executing from suspicious or temporary paths
    (e.g., /tmp, /var/tmp, ~/Downloads).
    """
    findings = []
    startup_entries = snapshot.get("startup_entries", [])
    suspicious_prefixes = ("/tmp", "/var/tmp", "/private/tmp", os.path.expanduser("~/Downloads"))

    for entry in startup_entries:
        label = entry.get("label")
        exec_path = entry.get("executable") or ""

        for prefix in suspicious_prefixes:
            if exec_path.startswith(prefix):
                findings.append(create_recommendation(
                    rec_id=f"sec-suspicious-path-{label.lower().replace('.', '-')}",
                    category="security",
                    severity="high",
                    finding_type="suspected_cause",
                    title=f"Startup Service in Temporary Path: {label}",
                    reason=(
                        f"Startup entry '{label}' executes from a temporary location '{exec_path}'. "
                        "Legitimate persistence items should reside in /Applications or standard system directories."
                    ),
                    target=exec_path,
                    action="investigate_unusual_path",
                    reversible=True
                ))

    return findings


def analyze_rosetta_translation(snapshot):
    """
    Identifies applications running under legacy Intel x86_64 translation via Rosetta 2.
    """
    findings = []
    apps = snapshot.get("applications", [])

    for app in apps:
        name = app.get("name")
        arch = app.get("architecture", "")
        path = app.get("path")

        if "Intel" in arch:
            reason = (
                f"'{name}' is compiled for Intel (x86_64) and executes through Rosetta 2 translation. "
                "Updating to a native Apple Silicon (arm64) build will reduce CPU translation overhead and battery consumption."
            )
            findings.append(create_recommendation(
                rec_id=f"sec-rosetta-intel-{name.lower().replace(' ', '-')}",
                category="performance",
                severity="info",
                finding_type="observation",
                title=f"Legacy Intel Architecture: {name}",
                reason=reason,
                target=path,
                action="check_for_native_arm64_update",
                reversible=True
            ))

    return findings


def analyze_os_security_posture(snapshot):
    """
    Evaluates read-only OS security controls (SIP, Gatekeeper, FileVault, Firewall)
    captured in snapshot['system']['security_posture'].
    """
    posture = snapshot.get("system", {}).get("security_posture")
    if not isinstance(posture, dict) or not posture:
        return []

    def _norm(key):
        val = posture.get(key)
        return val.lower() if isinstance(val, str) else None

    findings = []

    if _norm("sip") == "disabled":
        findings.append(create_recommendation(
            rec_id="sec-os-sip-disabled",
            category="security",
            severity="high",
            finding_type="confirmed_problem",
            title="System Integrity Protection (SIP) is Disabled",
            reason=(
                "macOS System Integrity Protection (SIP) is currently disabled, "
                "leaving protected system files and processes modifiable."
            ),
            target="macOS SIP",
            action="review_os_security_posture",
            reversible=True
        ))

    if _norm("gatekeeper") == "disabled":
        findings.append(create_recommendation(
            rec_id="sec-os-gatekeeper-disabled",
            category="security",
            severity="high",
            finding_type="confirmed_problem",
            title="Gatekeeper App Verification is Disabled",
            reason=(
                "macOS Gatekeeper assessment is disabled, allowing unverified applications "
                "to run without developer signature checks."
            ),
            target="macOS Gatekeeper",
            action="review_os_security_posture",
            reversible=True
        ))

    if _norm("filevault") == "off":
        findings.append(create_recommendation(
            rec_id="sec-os-filevault-off",
            category="security",
            severity="medium",
            finding_type="suspected_cause",
            title="FileVault Disk Encryption is Off",
            reason=(
                "FileVault full-disk encryption is turned off, leaving local data "
                "unencrypted if the device is lost or stolen."
            ),
            target="macOS FileVault",
            action="review_os_security_posture",
            reversible=True
        ))

    if _norm("firewall") == "disabled":
        findings.append(create_recommendation(
            rec_id="sec-os-firewall-disabled",
            category="security",
            severity="low",
            finding_type="observation",
            title="macOS Application Firewall is Disabled",
            reason=(
                "The built-in macOS Application Firewall is currently disabled. "
                "Enabling it can help restrict unsolicited incoming network connections."
            ),
            target="macOS Firewall",
            action="review_os_security_posture",
            reversible=True
        ))

    return findings


def analyze_security(snapshot):
    """
    Main entry point for security and configuration integrity analysis.
    Consumes snapshot data and returns prioritized security/audit recommendations.
    """
    findings = []
    findings.extend(analyze_os_security_posture(snapshot))
    findings.extend(analyze_orphaned_startup_entries(snapshot))
    findings.extend(analyze_unusual_executable_paths(snapshot))
    findings.extend(analyze_unsigned_background_services(snapshot))
    findings.extend(analyze_unsigned_applications(snapshot))
    findings.extend(analyze_rosetta_translation(snapshot))
    return sort_recommendations(findings)
