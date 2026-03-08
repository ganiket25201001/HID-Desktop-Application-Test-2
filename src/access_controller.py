"""
Access Controller Module - Implements Stage 6 (Controlled Device Access)
Handles USB port lockdown/unlock, quarantine of suspicious files, and report generation.
"""
import os
import shutil
import json
import logging
from datetime import datetime
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

# Default directories (relative to project root)
QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "quarantine")
REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def _enable_usb_storage():
    """Re-enable USB mass storage via Windows registry (requires admin)."""
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 3)
        winreg.CloseKey(key)
        logger.info("USB storage ENABLED via registry")
        return True
    except PermissionError:
        logger.warning("Cannot modify USB registry — admin privileges required")
        return False
    except Exception as e:
        logger.error(f"Failed to enable USB storage: {e}")
        return False


def _disable_usb_storage():
    """Disable USB mass storage via Windows registry (requires admin)."""
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 4)
        winreg.CloseKey(key)
        logger.info("USB storage DISABLED via registry")
        return True
    except PermissionError:
        logger.warning("Cannot modify USB registry — admin privileges required")
        return False
    except Exception as e:
        logger.error(f"Failed to disable USB storage: {e}")
        return False


def get_usb_storage_status() -> str:
    """Check current USB storage registry status. Returns 'Enabled', 'Disabled', or 'Unknown'."""
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ)
        value, _ = winreg.QueryValueEx(key, "Start")
        winreg.CloseKey(key)
        if value == 3:
            return "Enabled"
        elif value == 4:
            return "Disabled"
        return "Unknown"
    except Exception:
        return "Unknown"


def quarantine_files(classified_files: List[Dict], quarantine_dir: str = QUARANTINE_DIR) -> List[str]:
    """
    Move suspicious/dangerous files to quarantine.

    Args:
        classified_files: List of classified file results from ThreatAnalyzer
        quarantine_dir: Target quarantine directory

    Returns:
        List of quarantined file paths
    """
    os.makedirs(quarantine_dir, exist_ok=True)
    quarantined = []

    for result in classified_files:
        if result["verdict"] == "SAFE":
            continue

        src = result["file"]["path"]
        if not os.path.exists(src):
            continue

        # Create unique destination name to avoid collisions
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = f"{timestamp}_{result['file']['name']}"
        dest = os.path.join(quarantine_dir, safe_name)

        try:
            shutil.copy2(src, dest)
            logger.warning(f"Quarantined: {src} -> {dest}")
            quarantined.append(src)
        except Exception as e:
            logger.error(f"Failed to quarantine {src}: {e}")

    return quarantined


def apply_decision(device_info: Dict, decision: str, classified_files: List[Dict],
                   summary: Dict) -> Dict:
    """
    Apply a user's security decision for a USB device.

    Args:
        device_info: Device information dict (name, drive letter, etc.)
        decision: One of "ALLOW", "MANAGE", "BLOCK"
        classified_files: Classified file results
        summary: Drive summary from threat analysis

    Returns:
        Report dict with action taken
    """
    drive = device_info.get("drive", device_info.get("mount_point", "Unknown"))
    report = {"decision": decision, "drive": drive, "actions": []}

    if decision == "ALLOW":
        logger.info(f"ALLOW: Granting full access to {drive}")
        _enable_usb_storage()
        report["actions"].append("USB storage enabled")

    elif decision == "MANAGE":
        logger.warning(f"MANAGE: Enabling USB but quarantining threats from {drive}")
        _enable_usb_storage()
        quarantined = quarantine_files(classified_files)
        report["actions"].append("USB storage enabled")
        report["actions"].append(f"Quarantined {len(quarantined)} files")
        report["quarantined"] = quarantined

    elif decision == "BLOCK":
        logger.critical(f"BLOCK: Keeping USB storage disabled for {drive}")
        _disable_usb_storage()
        report["actions"].append("USB storage disabled")

    # Save report
    report_path = save_report(device_info, decision, classified_files, summary)
    report["report_path"] = report_path

    return report


def save_report(device_info: Dict, decision: str, classified_files: List[Dict],
                summary: Dict, report_dir: str = REPORT_DIR) -> str:
    """Save a JSON analysis report for a scanned device."""
    os.makedirs(report_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(report_dir, f"usb_report_{ts}.json")

    report = {
        "timestamp": ts,
        "device": {k: str(v) for k, v in device_info.items()},
        "decision": decision,
        "summary": summary,
        "files": [
            {
                "name": r["file"]["name"],
                "verdict": r["verdict"],
                "score": r["score"],
                "flags": r["flags"],
                "sha256": r.get("sha256", "")
            }
            for r in classified_files
        ]
    }

    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        logger.info(f"Report saved: {path}")
    except Exception as e:
        logger.error(f"Failed to save report: {e}")
        return ""

    return path


def get_saved_reports(report_dir: str = REPORT_DIR) -> List[Dict]:
    """Load and return all saved reports, newest first."""
    reports = []
    if not os.path.exists(report_dir):
        return reports

    for filename in sorted(os.listdir(report_dir), reverse=True):
        if filename.endswith(".json"):
            filepath = os.path.join(report_dir, filename)
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                data["_filepath"] = filepath
                reports.append(data)
            except Exception as e:
                logger.warning(f"Failed to read report {filepath}: {e}")

    return reports
