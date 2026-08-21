from pathlib import Path

p = Path("app.py")
s = p.read_text(encoding="utf-8")

start = s.find("def discover_windows_devices():")
if start == -1:
    raise SystemExit("ERROR: discover_windows_devices() not found")

# Find next top-level function
rest = s[start + len("def discover_windows_devices():"):]
next_def = rest.find("\ndef ")

if next_def == -1:
    end = len(s)
else:
    end = start + len("def discover_windows_devices():") + next_def + 1

new_function = r'''def discover_windows_devices():
    """
    Discover physical storage devices using Windows PowerShell.

    This function is READ-ONLY.
    It does not format, erase, partition, mount, unmount,
    overwrite, or otherwise modify any storage device.
    """

    devices = []

    powershell_script = r"""
$ErrorActionPreference = "Stop"

Get-Disk |
Select-Object `
    Number,
    FriendlyName,
    SerialNumber,
    BusType,
    HealthStatus,
    OperationalStatus,
    Size,
    IsBoot,
    IsSystem,
    IsReadOnly,
    IsOffline,
    PartitionStyle |
ConvertTo-Json -Compress
"""

    try:

        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                powershell_script
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:

            print(
                "[DataShield] PowerShell discovery failed:"
            )

            print(
                result.stderr.strip()
            )

            return []

        output = result.stdout.strip()

        if not output:

            print(
                "[DataShield] PowerShell returned no disks."
            )

            return []

        raw_data = json.loads(output)

        if isinstance(raw_data, dict):

            raw_data = [raw_data]

        if not isinstance(raw_data, list):

            print(
                "[DataShield] Invalid PowerShell response."
            )

            return []

        for item in raw_data:

            if not isinstance(item, dict):
                continue

            number = safe_int(
                item.get("Number"),
                0
            )

            model = safe_string(
                item.get("FriendlyName"),
                "Unknown Storage Device"
            )

            serial = safe_string(
                item.get("SerialNumber"),
                "UNKNOWN"
            )

            bus = safe_string(
                item.get("BusType"),
                "Unknown"
            )

            health = safe_string(
                item.get("HealthStatus"),
                "Unknown"
            )

            operational_status = safe_string(
                item.get("OperationalStatus"),
                "Unknown"
            )

            partition_style = safe_string(
                item.get("PartitionStyle"),
                "Unknown"
            )

            size_bytes = safe_int(
                item.get("Size"),
                0
            )

            if size_bytes > 0:

                size_gb = round(
                    size_bytes / (1024 ** 3),
                    1
                )

            else:

                size_gb = 0

            is_system = bool(
                item.get("IsSystem", False)
            )

            is_boot = bool(
                item.get("IsBoot", False)
            )

            is_read_only = bool(
                item.get("IsReadOnly", False)
            )

            is_offline = bool(
                item.get("IsOffline", False)
            )

            bus_lower = bus.lower()
            model_lower = model.lower()

            is_usb = (
                "usb" in bus_lower
                or "usb" in model_lower
            )

            is_external = is_usb
            is_removable = is_usb

            device = {

                "number": number,

                "model": model,

                "name": model,

                "serial": serial,

                "bus": bus,

                "interface": bus,

                "health": health,

                "operational_status":
                    operational_status,

                "partition_style":
                    partition_style,

                "size_gb":
                    size_gb,

                "size":
                    f"{size_gb} GB",

                "is_system":
                    is_system,

                "is_boot":
                    is_boot,

                "is_external":
                    is_external,

                "is_removable":
                    is_removable,

                "is_usb":
                    is_usb,

                "is_read_only":
                    is_read_only,

                "is_offline":
                    is_offline
            }

            devices.append(device)

            print(
                f"[DataShield] DISCOVERED DISK: "
                f"#{device['number']} | "
                f"{device['model']} | "
                f"{device['bus']} | "
                f"{device['size_gb']} GB"
            )

        print(
            f"[DataShield] Discovered "
            f"{len(devices)} physical disk(s)."
        )

        print(
            f"[DataShield] TOTAL PHYSICAL DISKS DISCOVERED: "
            f"{len(devices)}"
        )

        return devices

    except json.JSONDecodeError as exc:

        print(
            f"[DataShield] Failed to parse PowerShell JSON: {exc}"
        )

        return []

    except subprocess.TimeoutExpired:

        print(
            "[DataShield] PowerShell discovery timed out."
        )

        return []

    except Exception as exc:

        print(
            f"[DataShield] Device discovery error: {exc}"
        )

        return []
'''

s = s[:start] + new_function + "\n\n" + s[end:]

p.write_text(s, encoding="utf-8")

print("DISCOVER_WINDOWS_DEVICES FUNCTION REPLACED SUCCESSFULLY")
