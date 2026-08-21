import subprocess
import json


def get_storage_devices():
    command = [
        "powershell",
        "-NoProfile",
        "-Command",
        """
        Get-CimInstance Win32_DiskDrive |
        Select-Object DeviceID,Model,SerialNumber,
        InterfaceType,MediaType,Size,Status |
        ConvertTo-Json
        """
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    if not result.stdout.strip():
        return []

    data = json.loads(result.stdout)

    # Windows returns an object instead of a list
    # when only one disk exists.
    if isinstance(data, dict):
        data = [data]

    devices = []

    for disk in data:
        devices.append({
            "device_id": disk.get("DeviceID"),
            "model": disk.get("Model"),
            "serial": disk.get("SerialNumber"),
            "interface": disk.get("InterfaceType"),
            "media_type": disk.get("MediaType"),
            "size": disk.get("Size"),
            "status": disk.get("Status")
        })

    return devices


if __name__ == "__main__":

    devices = get_storage_devices()

    print("\n========== DATASHIELD ==========")
    print("       STORAGE DEVICES")
    print("================================\n")

    for device in devices:
        print(f"Device       : {device['device_id']}")
        print(f"Model        : {device['model']}")
        print(f"Serial       : {device['serial']}")
        print(f"Interface    : {device['interface']}")
        print(f"Media Type   : {device['media_type']}")
        print(f"Size         : {device['size']}")
        print(f"Status       : {device['status']}")
        print("--------------------------------")