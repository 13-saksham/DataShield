import subprocess
import json


def run_powershell(command):
    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            command
        ],
        capture_output=True,
        text=True,
        check=True
    )

    if not result.stdout.strip():
        return None

    return json.loads(result.stdout)


def get_disks():

    command = """
    Get-Disk |
    Select-Object Number,
                  FriendlyName,
                  SerialNumber,
                  BusType,
                  MediaType,
                  Size,
                  PartitionStyle,
                  OperationalStatus,
                  HealthStatus,
                  IsBoot,
                  IsSystem,
                  IsReadOnly,
                  IsOffline |
    ConvertTo-Json
    """

    data = run_powershell(command)

    if data is None:
        return []

    if isinstance(data, dict):
        data = [data]

    return data


def get_system_disk_number():

    command = """
    $systemDrive =
        (Get-CimInstance Win32_OperatingSystem).SystemDrive

    Get-Partition `
        -DriveLetter $systemDrive.TrimEnd(':') |
    Get-Disk |
    Select-Object -ExpandProperty Number
    """

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            command
        ],
        capture_output=True,
        text=True,
        check=True
    )

    return int(result.stdout.strip())


def assess_disk(disk, system_disk):

    number = int(disk["Number"])

    # HARD BLOCK #1
    if number == system_disk:

        return {
            "status": "PROTECTED",
            "risk": "CRITICAL",
            "action": "BLOCK",
            "reasons": [
                "Windows system disk"
            ]
        }

    # HARD BLOCK #2
    if disk["IsBoot"]:

        return {
            "status": "PROTECTED",
            "risk": "CRITICAL",
            "action": "BLOCK",
            "reasons": [
                "Boot disk"
            ]
        }

    # HARD BLOCK #3
    if disk["IsSystem"]:

        return {
            "status": "PROTECTED",
            "risk": "CRITICAL",
            "action": "BLOCK",
            "reasons": [
                "System disk"
            ]
        }

    reasons = []

    # USB/removable device
    if str(disk["BusType"]).upper() == "USB":
        reasons.append("USB removable storage")

    # Health check
    if str(disk["HealthStatus"]).lower() != "healthy":
        reasons.append("Disk health requires review")

    # Offline/read-only checks
    if disk["IsOffline"]:
        reasons.append("Disk is offline")

    if disk["IsReadOnly"]:
        reasons.append("Disk is read-only")

    # Candidate
    return {
        "status": "CANDIDATE",
        "risk": "MEDIUM",
        "action": "REQUIRES_CONFIRMATION",
        "reasons": reasons or [
            "Not a Windows system/boot disk"
        ]
    }


def main():

    print()
    print("=" * 70)
    print("                     DATASHIELD")
    print("              STORAGE SAFETY ENGINE")
    print("=" * 70)

    system_disk = get_system_disk_number()

    print(
        f"\nWindows System Disk:"
        f" PHYSICALDRIVE{system_disk}"
    )

    disks = get_disks()

    print(
        f"Physical Disks Detected:"
        f" {len(disks)}\n"
    )

    for disk in disks:

        assessment = assess_disk(
            disk,
            system_disk
        )

        print("-" * 70)

        print(
            f"PHYSICALDRIVE{disk['Number']}"
        )

        print(
            f"Model          : "
            f"{disk['FriendlyName']}"
        )

        print(
            f"Serial         : "
            f"{disk['SerialNumber']}"
        )

        print(
            f"Bus Type       : "
            f"{disk['BusType']}"
        )

        print(
            f"Size           : "
            f"{disk['Size']} bytes"
        )

        print(
            f"Health         : "
            f"{disk['HealthStatus']}"
        )

        print(
            f"Boot Disk      : "
            f"{disk['IsBoot']}"
        )

        print(
            f"System Disk    : "
            f"{disk['IsSystem']}"
        )

        print()
        print("SECURITY ASSESSMENT")

        print(
            f"Status         : "
            f"{assessment['status']}"
        )

        print(
            f"Risk           : "
            f"{assessment['risk']}"
        )

        print(
            f"Action         : "
            f"{assessment['action']}"
        )

        for reason in assessment["reasons"]:
            print(
                f"  - {reason}"
            )

        print("-" * 70)


if __name__ == "__main__":
    main()