import ctypes
from ctypes import wintypes

# ---------------------------------------------------------
# DATASHIELD — WINDOWS READ-ONLY RAW DEVICE SCANNER
# DEMO DEVICE: PhysicalDrive1 ONLY
# ---------------------------------------------------------

DEVICE = r"\\.\PhysicalDrive1"

# Windows constants
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Controlled demo markers
MARKERS = [
    b"DATASHIELD_DEMO_AADHAAR",
    b"DATASHIELD_DEMO_SALARY",
    b"DATASHIELD_DEMO_PHOTO",
    b"DATASHIELD_DEMO_PASSWORD",
    b"DATASHIELD_DEMO_DOCUMENT",
]

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]

kernel32.CreateFileW.restype = wintypes.HANDLE

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def scan_device():
    # Hard safety gate
    if DEVICE != r"\\.\PhysicalDrive1":
        return {
            "status": "BLOCKED",
            "reason": "Only the designated demo USB is permitted."
        }

    handle = kernel32.CreateFileW(
        DEVICE,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )

    if handle == INVALID_HANDLE_VALUE:
        error_code = ctypes.get_last_error()

        return {
            "status": "OPEN_FAILED",
            "device": DEVICE,
            "read_only": True,
            "windows_error": error_code,
        }

    kernel32.CloseHandle(handle)

    return {
        "status": "RAW_DEVICE_ACCESS_OK",
        "device": DEVICE,
        "read_only": True,
    }


if __name__ == "__main__":
    print()
    print("DataShield — Raw Device Access Test")
    print("------------------------------------")

    result = scan_device()

    for key, value in result.items():
        print(f"{key}: {value}")