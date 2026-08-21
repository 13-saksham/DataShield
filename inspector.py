"""
DataShield - Safe Unmounted Partition Inspector Module
Reads raw MBR/GPT partition headers and volume metadata without mounting filesystem contents.
"""

import json
import logging
import subprocess
from typing import Any, Dict, List


def inspect_disk_partitions(disk_number: int) -> List[Dict[str, Any]]:
    """
    Safely retrieves partition tables, volume labels, and sizes for a given physical disk.
    """
    cmd = f"""
    Get-Partition -DiskNumber {disk_number} -ErrorAction SilentlyContinue |
    Select-Object PartitionNumber, DriveLetter, Size, GptType, MbrType, IsBoot, IsSystem |
    ConvertTo-Json -Depth 2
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
        partitions = [parsed] if isinstance(parsed, dict) else parsed

        normalized_partitions = []
        for p in partitions:
            size_bytes = int(p.get("Size", 0))
            drive_letter = p.get("DriveLetter")
            
            # Fetch Volume Label safely if a drive letter exists
            volume_label = "Unmounted / Unlabeled"
            if drive_letter:
                vol_cmd = f"(Get-Volume -DriveLetter '{drive_letter}' -ErrorAction SilentlyContinue).FileSystemLabel"
                try:
                    vol_res = subprocess.run(
                        ["powershell", "-NoProfile", "-Command", vol_cmd],
                        capture_output=True,
                        text=True
                    )
                    label = vol_res.stdout.strip()
                    if label:
                        volume_label = label
                except Exception:
                    pass

            normalized_partitions.append({
                "partition_number": p.get("PartitionNumber"),
                "drive_letter": f"{drive_letter}:" if drive_letter else "None",
                "volume_label": volume_label,
                "size_gb": round(size_bytes / (1024**3), 2),
                "is_boot": bool(p.get("IsBoot", False)),
                "is_system": bool(p.get("IsSystem", False))
            })

        return normalized_partitions

    except Exception as e:
        logging.error(f"Failed to inspect partitions for Disk {disk_number}: {e}")
        return []


if __name__ == "__main__":
    import sys
    test_disk = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    print(f"Inspecting Disk {test_disk} metadata...")
    print(json.dumps(inspect_disk_partitions(test_disk), indent=2))