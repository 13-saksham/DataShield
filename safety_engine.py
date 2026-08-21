import subprocess
import json


def get_system_drive():
    """
    Returns the Windows system drive.
    Usually C:
    """

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "(Get-CimInstance Win32_OperatingSystem).SystemDrive"
        ],
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout.strip()


def get_system_disk():
    """
    Finds the physical disk containing the Windows system partition.
    """

    command = """
    $systemDrive = (Get-CimInstance Win32_OperatingSystem).SystemDrive

    Get-Partition -DriveLetter $systemDrive.TrimEnd(':') |
    Get-Disk |
    Select-Object Number, FriendlyName, SerialNumber, BusType, IsBoot, IsSystem |
    ConvertTo-Json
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

    if not result.stdout.strip():
        return None

    return json.loads(result.stdout)


if __name__ == "__main__":

    print("\n========== DATASHIELD SAFETY ENGINE ==========\n")

    system_drive = get_system_drive()

    print(f"Windows System Drive : {system_drive}")

    disk = get_system_disk()

    if disk:
        print(f"System Disk Number   : {disk.get('Number')}")
        print(f"Model                : {disk.get('FriendlyName')}")
        print(f"Serial               : {disk.get('SerialNumber')}")
        print(f"Bus Type             : {disk.get('BusType')}")
        print(f"Boot Disk            : {disk.get('IsBoot')}")
        print(f"System Disk          : {disk.get('IsSystem')}")

        print("\n🔴 STATUS: PROTECTED")
        print("Reason: This disk contains the Windows system drive.")