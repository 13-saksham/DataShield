"""
DataShield - Hardware Discovery & System Isolation Module
Enforces admin privilege checks, dual-layer OS disk protection, and structured hardware enumeration.
"""

import ctypes
import json
import logging
import os
import subprocess
from typing import Any, Dict, List, Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def is_admin() -> bool:
    """Checks if the script is executing with administrator/root privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except AttributeError:
        return os.geteuid() == 0


def get_boot_system_disk_number() -> Optional[int]:
    """
    Independently queries the physical disk holding the active OS partition.
    Provides a hard interlock independent of Get-Disk flags.
    """
    cmd = """
    $sysDrive = (Get-CimInstance Win32_OperatingSystem).SystemDrive
    if ($sysDrive) {
        $part = Get-Partition -DriveLetter $sysDrive.TrimEnd(':') -ErrorAction SilentlyContinue
        if ($part) {
            $disk = $part | Get-Disk -ErrorAction SilentlyContinue
            if ($disk) { return $disk.Number }
        }
    }
    """
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            check=True
        )
        out = res.stdout.strip()
        return int(out) if out.isdigit() else None
    except Exception as e:
        logging.error(f"Failed to query system partition disk index: {e}")
        return None


def get_raw_disks_windows() -> List[Dict[str, Any]]:
    """Retrieves all attached physical drives via PowerShell CIM instance."""
    cmd = """
    Get-Disk | Select-Object Number, FriendlyName, SerialNumber, BusType, Size, IsBoot, IsSystem, IsRemovable, PartitionStyle, OperationalStatus | ConvertTo-Json -Depth 2
    """
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            check=True
        )
        data = res.stdout.strip()
        if not data:
            return []
        parsed = json.loads(data)
        return [parsed] if isinstance(parsed, dict) else parsed
    except Exception as e:
        logging.error(f"Error enumerating physical disks: {e}")
        return []


def classify_media_type(bus_type: str, friendly_name: str, is_removable: bool) -> str:
    """Classifies storage architecture into deterministic categories."""
    bus = str(bus_type).strip().upper()
    name = str(friendly_name).strip().upper()

    if "NVME" in bus or "NVME" in name:
        return "NVME"
    if bus in ["USB"] or is_removable:
        return "USB_FLASH"
    if bus in ["SATA", "SCSI", "ATAPI", "RAID"]:
        if "SSD" in name:
            return "SSD_SATA"
        return "HDD_MAGNETIC"
    return "UNKNOWN"


def discover_devices() -> List[Dict[str, Any]]:
    """
    Discovers all physical disks and applies dual-layer safety interlocks.
    """
    if not is_admin():
        logging.warning("DataShield is NOT running as Administrator. Some hardware telemetry may be masked.")

    real_sys_disk = get_boot_system_disk_number()
    raw_disks = get_raw_disks_windows()
    normalized_devices = []

    for disk in raw_disks:
        disk_number = disk.get("Number")
        is_boot = bool(disk.get("IsBoot", False))
        is_system = bool(disk.get("IsSystem", False))
        is_removable = bool(disk.get("IsRemovable", False))
        bus_type = str(disk.get("BusType", "Unknown"))
        friendly_name = str(disk.get("FriendlyName", "Unknown Device"))
        serial = str(disk.get("SerialNumber", "")).strip()
        size_bytes = int(disk.get("Size", 0))

        # Dual-layer safety block: Flagged by OS OR matches active system drive
        is_protected = (real_sys_disk is not None and disk_number == real_sys_disk) or is_boot or is_system

        media_type = classify_media_type(bus_type, friendly_name, is_removable)

        # Baseline capability mapping
        capabilities = {
            "supports_crypto_scramble": (media_type == "NVME"),
            "supports_nvme_sanitize": (media_type == "NVME"),
            "supports_ata_secure_erase": (media_type in ["SSD_SATA", "HDD_MAGNETIC"]),
            "supports_block_overwrite": True
        }

        normalized = {
            "disk_number": disk_number,
            "model": friendly_name,
            "serial_number": serial if serial else "UNKNOWN_SERIAL",
            "bus_type": bus_type,
            "media_type": media_type,
            "size_gb": round(size_bytes / (1024**3), 2),
            "is_system": is_protected,
            "is_boot": is_protected,
            "is_removable": is_removable,
            "candidate": (not is_protected) and (serial != ""),
            "capabilities": capabilities
        }
        normalized_devices.append(normalized)

    return normalized_devices


if __name__ == "__main__":
    devices = discover_devices()
    print(json.dumps(devices, indent=2))