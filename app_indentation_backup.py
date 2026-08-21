# ============================================================
# DATASHIELD
# ============================================================
#
# Storage Sanitization Safety & Verification Prototype
#
# IMPORTANT:
# This prototype is READ-ONLY with respect to physical storage.
# It discovers devices, classifies them, performs safety checks,
# generates an audit record and simulates execution.
#
# NO REAL DISK-WIPE COMMAND IS EXECUTED.
#
# ============================================================


# ============================================================
# IMPORTS
# ============================================================

from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from fastapi.responses import RedirectResponse, HTMLResponse

from pathlib import Path

import subprocess
import json
import hashlib
import os
import uuid
import threading
from datetime import datetime

from sanitization_engine import recommend_sanitization


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

app = FastAPI(
    title="DataShield",
    description="Storage Sanitization Safety & Verification",
    version="1.0.0"
)


# ============================================================
# PATH CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

TEMPLATES_DIR = BASE_DIR / "templates"


templates = Jinja2Templates(
    directory=str(TEMPLATES_DIR)
)


# ============================================================
# PERSISTENT AUDIT STORAGE
# ============================================================

DATA_DIR = BASE_DIR / "data"
AUDIT_FILE = DATA_DIR / "audit_records.json"
_AUDIT_LOCK = threading.Lock()


def ensure_audit_store():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not AUDIT_FILE.exists():
        AUDIT_FILE.write_text("[]", encoding="utf-8")


def load_audit_records():
    ensure_audit_store()

    try:
        raw = AUDIT_FILE.read_text(encoding="utf-8")

        if not raw.strip():
            return []

        data = json.loads(raw)

        return data if isinstance(data, list) else []

    except (json.JSONDecodeError, OSError):
        return []


def save_audit_records(records):
    ensure_audit_store()

    temp_file = AUDIT_FILE.with_suffix(".tmp")

    temp_file.write_text(
        json.dumps(
            records,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    os.replace(
        temp_file,
        AUDIT_FILE
    )


def append_audit_record(record):
    with _AUDIT_LOCK:

        records = load_audit_records()

        records.insert(0, record)

        # Keep prototype storage bounded.
        records = records[:500]

        save_audit_records(records)

        return record


def get_audit_record(operation_id):

    for record in load_audit_records():

        if record.get("operation_id") == operation_id:
            return record

    return None


def create_operation_id():

    timestamp = datetime.now().strftime(
        "%Y%m%d-%H%M%S"
    )

    suffix = uuid.uuid4().hex[:8].upper()

    return f"DS-{timestamp}-{suffix}"


def create_record_integrity_hash(record):

    payload = dict(record)

    payload.pop(
        "record_hash",
        None
    )

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def verify_record_integrity(record):

    stored = record.get(
        "record_hash",
        ""
    )

    if not stored:
        return False

    return (
        stored
        ==
        create_record_integrity_hash(record)
    )


def create_execution_audit_record(
    device,
    assessment,
    result,
    recommendation
):

    operation_id = create_operation_id()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    record = {

        "operation_id":
            operation_id,

        "timestamp":
            timestamp,

        "device": {

            "number":
                device.get("number"),

            "model":
                device.get("model"),

            "name":
                device.get("name"),

            "serial":
                device.get("serial"),

            "bus":
                device.get("bus"),

            "interface":
                device.get("interface"),

            "health":
                device.get("health"),

            "operational_status":
                device.get("operational_status"),

            "partition_style":
                device.get("partition_style"),

            "size_gb":
                device.get("size_gb"),

            "size":
                device.get("size"),

            "is_system":
                device.get(
                    "is_system",
                    False
                ),

            "is_boot":
                device.get(
                    "is_boot",
                    False
                ),

            "is_external":
                device.get(
                    "is_external",
                    False
                ),

            "is_removable":
                device.get(
                    "is_removable",
                    False
                ),

            "is_usb":
                device.get(
                    "is_usb",
                    False
                )
        },

        "assessment": {

            "score":
                assessment.get(
                    "score",
                    0
                ),

            "candidate":
                assessment.get(
                    "candidate",
                    False
                ),

            "status":
                assessment.get(
                    "status",
                    "UNKNOWN"
                ),

            "risk":
                assessment.get(
                    "risk",
                    "UNKNOWN"
                ),

            "passed_count":
                assessment.get(
                    "passed_count",
                    0
                ),

            "total_checks":
                assessment.get(
                    "total_checks",
                    0
                ),

            "checks":
                assessment.get(
                    "checks",
                    []
                )
        },

        "recommendation":
            recommendation or {},

        "result":
            result,

        # Explicit prototype safety markers.
        "simulation_only":
            True,

        "physical_data_modified":
            False
    }

    record["record_hash"] = (
        create_record_integrity_hash(
            record
        )
    )

    return append_audit_record(
        record
    )


def escape_html(value):

    text = safe_string(
        value,
        ""
    )

    return (
        text
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )



# ============================================================
# BASIC HELPERS
# ============================================================

def safe_string(value, default="UNKNOWN"):
    """
    Convert a value into a safe string.
    """

    if value is None:
        return default

    try:
        return str(value).strip()
    except Exception:
        return default


def safe_int(value, default=0):
    """
    Convert a value into an integer safely.
    """

    try:
        return int(value)
    except Exception:
        return default


def safe_float(value, default=0):
    """
    Convert a value into a float safely.
    """

    try:
        return float(value)
    except Exception:
        return default


# ============================================================
# WINDOWS DEVICE DISCOVERY
# ============================================================

def discover_windows_devices():
    """
    Discover physical disks using Windows PowerShell.

    We use Get-Disk because it provides useful safety-related
    information such as:

        Number
        FriendlyName
        SerialNumber
        BusType
        HealthStatus
        OperationalStatus
        Size
        IsBoot
        IsSystem
        IsReadOnly
        IsOffline

    This function ONLY reads device information.

    It does NOT:
        - format disks
        - erase disks
        - write sectors
        - modify partitions
        - mount/unmount anything
    """

    devices = []


    # ========================================================
    # POWERSHELL SCRIPT
    # ========================================================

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


        # ====================================================
        # CHECK POWERSHELL ERROR
        # ====================================================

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


        # ====================================================
        # PARSE JSON
        # ====================================================

        raw_data = json.loads(output)


        # Get-Disk returns an object rather than a list
        # when only one disk exists.
        if isinstance(raw_data, dict):

            raw_data = [raw_data]


        if not isinstance(raw_data, list):

            return []


        # ====================================================
        # NORMALIZE RAW DEVICES
        # ====================================================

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


            # =================================================
            # SYSTEM / BOOT FLAGS
            # =================================================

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


            # =================================================
            # USB / EXTERNAL DETECTION
            # =================================================

            bus_lower = bus.lower()

            model_lower = model.lower()


            is_usb = (
                "usb" in bus_lower
                or "usb" in model_lower
            )


            # Windows Get-Disk does not always expose a simple
            # "removable" flag, so USB is treated as external.
            is_external = is_usb


            is_removable = is_usb


            # =================================================
            # CREATE DEVICE
            # =================================================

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
        f"[DataShield] TOTAL PHYSICAL DISKS DISCOVERED: {len(devices)}"
        )


        return devices


    except json.JSONDecodeError as error:

        print(
            "[DataShield] Could not parse "
            "PowerShell JSON:"
        )

        print(error)

        return []


    except subprocess.TimeoutExpired:

        print(
            "[DataShield] Windows disk discovery timed out."
        )

        return []


    except Exception as error:

        print(
            "[DataShield] Device discovery error:"
        )

        print(error)

        return []


# ============================================================
# DEVICE NORMALIZATION
# ============================================================

def normalize_device(device):
    """
    Guarantee a consistent device structure.

    This is extremely important because every route expects
    the same keys.

    It also applies conservative safety classification.

    RULE:

        System disk
            -> PROTECTED

        Boot disk
            -> PROTECTED

        USB / removable external disk
            -> CANDIDATE

        Unknown internal disk
            -> REVIEW / PROTECTED
    """

    device = dict(device)


    # ========================================================
    # BASIC INFORMATION
    # ========================================================

    number = safe_int(
        device.get("number"),
        0
    )


    model = safe_string(
        device.get("model")
        or device.get("name"),
        "Unknown Storage Device"
    )


    name = safe_string(
        device.get("name")
        or model,
        model
    )


    serial = safe_string(
        device.get("serial"),
        "UNKNOWN"
    )


    bus = safe_string(
        device.get("bus")
        or device.get("interface"),
        "Unknown"
    )


    interface = safe_string(
        device.get("interface")
        or bus,
        bus
    )


    health = safe_string(
        device.get("health"),
        "Unknown"
    )


    operational_status = safe_string(
        device.get("operational_status"),
        "Unknown"
    )


    partition_style = safe_string(
        device.get("partition_style"),
        "Unknown"
    )


    size_gb = safe_float(
        device.get("size_gb"),
        0
    )


    # ========================================================
    # SYSTEM DISK
    # ========================================================

    is_system = bool(
        device.get("is_system", False)
    )


    # ========================================================
    # BOOT DISK
    # ========================================================

    is_boot = bool(
        device.get("is_boot", False)
    )


    # ========================================================
    # BUS / USB DETECTION
    # ========================================================

    bus_lower = bus.lower()

    interface_lower = interface.lower()

    model_lower = model.lower()


    is_usb = bool(
        device.get("is_usb", False)
    )


    if (
        "usb" in bus_lower
        or "usb" in interface_lower
        or "usb" in model_lower
    ):

        is_usb = True


    # ========================================================
    # EXTERNAL DEVICE
    # ========================================================

    is_external = bool(
        device.get("is_external", False)
    )


    if is_usb:

        is_external = True


    # ========================================================
    # REMOVABLE
    # ========================================================

    is_removable = bool(
        device.get("is_removable", False)
    )


    if is_usb:

        is_removable = True


    # ========================================================
    # SYSTEM PROTECTION
    #
    # We NEVER classify a system/boot disk as candidate.
    # ========================================================

    if is_system or is_boot:

        candidate = False

        protected = True

        status = "PROTECTED"

        safety_status = (
            "SYSTEM / BOOT DISK PROTECTED"
        )

        risk = "CRITICAL"

        reason = (
            "Windows system or boot disk. "
            "Destructive operations are blocked."
        )

        safety_score = 100


    # ========================================================
    # USB / REMOVABLE CANDIDATE
    # ========================================================

    elif is_external or is_removable or is_usb:

        candidate = True

        protected = False

        status = "CANDIDATE"

        safety_status = (
            "CANDIDATE FOR SANITIZATION"
        )

        risk = "LOW"

        reason = (
            "External/removable storage detected "
            "and it is not the Windows system or boot disk."
        )

        safety_score = 96


    # ========================================================
    # UNKNOWN INTERNAL DEVICE
    # ========================================================

    else:

        candidate = False

        protected = True

        status = "REVIEW"

        safety_status = (
            "MANUAL REVIEW REQUIRED"
        )

        risk = "UNKNOWN"

        reason = (
            "Device is not clearly identified as "
            "safe external/removable storage."
        )

        safety_score = 50


    # ========================================================
    # WRITE NORMALIZED FIELDS
    # ========================================================

    device["number"] = number

    device["model"] = model

    device["name"] = name

    device["serial"] = serial

    device["bus"] = bus

    device["interface"] = interface

    device["health"] = health

    device["operational_status"] = (
        operational_status
    )

    device["partition_style"] = (
        partition_style
    )

    device["size_gb"] = size_gb

    device["size"] = (
        f"{size_gb} GB"
        if size_gb
        else "Unknown"
    )


    device["is_system"] = is_system

    device["is_boot"] = is_boot

    device["is_external"] = is_external

    device["is_removable"] = is_removable

    device["is_usb"] = is_usb


    device["candidate"] = candidate

    device["protected"] = protected

    device["status"] = status

    device["safety_status"] = (
        safety_status
    )

    device["risk"] = risk

    device["reason"] = reason

    device["safety_score"] = safety_score


    return device


# ============================================================
# DEVICE DATA
# ============================================================

def get_device_data():
    """
    Get actual Windows devices.

    If discovery fails, use a safe fallback so that the UI
    remains functional for demonstration.

    IMPORTANT:
    The fallback is ONLY used when discovery returns nothing.
    """

    discovered = discover_windows_devices()


    # ========================================================
    # REAL WINDOWS DEVICES
    # ========================================================

    if discovered:

        devices = []


        for raw_device in discovered:

            normalized = normalize_device(
                raw_device
            )

            devices.append(
                normalized
            )


        return devices


    # ========================================================
    # FALLBACK DATA
    # ========================================================

    fallback_devices = [

        {

            "number": 0,

            "model":
                "WD PC SN740 SDDPNQD-512G-2006",

            "name":
                "WD PC SN740 SDDPNQD-512G-2006",

            "serial":
                "E823_8FA6_BF53_0001_001B_448B_47BC_C5A0",

            "bus":
                "NVMe",

            "interface":
                "NVMe",

            "health":
                "Healthy",

            "operational_status":
                "Online",

            "partition_style":
                "GPT",

            "size_gb":
                476.9,

            "is_system":
                True,

            "is_boot":
                True,

            "is_external":
                False,

            "is_removable":
                False,

            "is_usb":
                False
        },


        {

            "number": 1,

            "model":
                "SanDisk Cruzer Blade USB Device",

            "name":
                "SanDisk Cruzer Blade USB Device",

            "serial":
                "4C530000150609123524",

            "bus":
                "USB",

            "interface":
                "USB",

            "health":
                "Healthy",

            "operational_status":
                "Online",

            "partition_style":
                "MBR",

            "size_gb":
                28.6,

            "is_system":
                False,

            "is_boot":
                False,

            "is_external":
                True,

            "is_removable":
                True,

            "is_usb":
                True
        }

    ]


    return [

        normalize_device(device)

        for device in fallback_devices

    ]


# ============================================================
# DEVICE LOOKUP
# ============================================================

def find_device(disk_number):

    devices = get_device_data()


    for device in devices:

        if device["number"] == disk_number:

            return device


    return None


# ============================================================
# SAFETY ASSESSMENT
# ============================================================

def assess_device(device):
    """
    Perform detailed safety assessment.

    This function never modifies the device.
    """

    device = normalize_device(
        device
    )


    checks = []


    # ========================================================
    # CHECK 1 — IDENTITY
    # ========================================================

    identity_passed = (
        device["serial"] != "UNKNOWN"
        and
        device["model"] != "Unknown Storage Device"
    )


    checks.append({

        "name":
            "Device identity verification",

        "passed":
            identity_passed

    })


    # ========================================================
    # CHECK 2 — SYSTEM DISK
    # ========================================================

    system_passed = (
        not device["is_system"]
    )


    checks.append({

        "name":
            "Windows system-disk protection",

        "passed":
            system_passed

    })


    # ========================================================
    # CHECK 3 — BOOT DISK
    # ========================================================

    boot_passed = (
        not device["is_boot"]
    )


    checks.append({

        "name":
            "Boot-disk protection",

        "passed":
            boot_passed

    })


    # ========================================================
    # CHECK 4 — EXTERNAL DEVICE
    # ========================================================

    external_passed = (
        device["is_external"]
        or
        device["is_removable"]
        or
        device["is_usb"]
    )


    checks.append({

        "name":
            "External-device validation",

        "passed":
            external_passed

    })


    # ========================================================
    # CHECK 5 — HEALTH
    # ========================================================

    health_lower = (
        device["health"]
        .lower()
    )


    health_passed = (
        health_lower
        in [
            "healthy",
            "ok",
            "online"
        ]
    )


    checks.append({

        "name":
            "Device health validation",

        "passed":
            health_passed

    })


    # ========================================================
    # CHECK 6 — OPERATIONAL STATUS
    # ========================================================

    operational_lower = (
        device["operational_status"]
        .lower()
    )


    operational_passed = (
        operational_lower
        in [
            "online",
            "healthy",
            "ok"
        ]
    )


    checks.append({

        "name":
            "Operational-state validation",

        "passed":
            operational_passed

    })


    # ========================================================
    # COUNT PASSED CHECKS
    # ========================================================

    passed_count = sum(

        1

        for check in checks

        if check["passed"]

    )


    total_checks = len(checks)


    score = int(

        (
            passed_count
            /
            total_checks
        )
        * 100

    )


    # ========================================================
    # CANDIDATE RULE
    #
    # ALL of these must be true:
    #
    # 1. identity valid
    # 2. not system
    # 3. not boot
    # 4. external/removable/USB
    # 5. healthy
    # 6. operational
    # ========================================================

    candidate = (

        identity_passed

        and

        not device["is_system"]

        and

        not device["is_boot"]

        and

        external_passed

        and

        health_passed

        and

        operational_passed

    )


    # ========================================================
    # FINAL STATUS
    # ========================================================

    if device["is_system"]:

        status = "PROTECTED"

        risk = "CRITICAL"

    elif device["is_boot"]:

        status = "PROTECTED"

        risk = "CRITICAL"

    elif candidate:

        status = "CANDIDATE"

        risk = "LOW"

    else:

        status = "REVIEW"

        risk = "MEDIUM"


    # ========================================================
    # RETURN ASSESSMENT
    # ========================================================

    return {

        "checks":
            checks,

        "score":
            score,

        "candidate":
            candidate,

        "status":
            status,

        "risk":
            risk,

        "passed_count":
            passed_count,

        "total_checks":
            total_checks

    }


# ============================================================
# AUDIT HASH
# ============================================================

def create_audit_hash(
    device,
    assessment
):
    """
    Generate a deterministic SHA-256 audit fingerprint.
    """

    raw = (

        f"{device['number']}|"

        f"{device['model']}|"

        f"{device['serial']}|"

        f"{device['bus']}|"

        f"{device['is_system']}|"

        f"{device['is_boot']}|"

        f"{device['is_external']}|"

        f"{assessment['score']}|"

        f"{assessment['status']}"

    )


    return hashlib.sha256(

        raw.encode("utf-8")

    ).hexdigest()


# ============================================================
# HOME / LANDING
# ============================================================

@app.get("/")
def landing(request: Request):

    devices = get_device_data()


    assessments = [

        assess_device(device)

        for device in devices

    ]


    protected_count = sum(

        1

        for assessment in assessments

        if assessment["status"]
        == "PROTECTED"

    )


    candidate_count = sum(

        1

        for assessment in assessments

        if assessment["candidate"]

    )


    return templates.TemplateResponse(

        request=request,

        name="landing.html",

        context={

            "devices":
                devices,

            "device_count":
                len(devices),

            "protected_count":
                protected_count,

            "candidate_count":
                candidate_count

        }

    )


# ============================================================
# COMMAND CENTER
# ============================================================

@app.get("/command")
def command_center(request: Request):

    devices = get_device_data()


    enriched_devices = []


    for device in devices:

        device = normalize_device(
            device
        )


        assessment = assess_device(
            device
        )


        device["assessment"] = (
            assessment
        )


        enriched_devices.append(
            device
        )


    protected_count = sum(

        1

        for device in enriched_devices

        if device["status"]
        == "PROTECTED"

    )


    candidate_count = sum(

        1

        for device in enriched_devices

        if device["candidate"]

    )


    review_count = sum(

        1

        for device in enriched_devices

        if device["status"]
        == "REVIEW"

    )


    return templates.TemplateResponse(

        request=request,

        name="command.html",

        context={

            "devices":
                enriched_devices,

            "device_count":
                len(enriched_devices),

            "protected_count":
                protected_count,

            "candidate_count":
                candidate_count,

            "review_count":
                review_count

        }

    )


# ============================================================
# SAFETY CHECK
# ============================================================

@app.get("/safety/{disk_number}")
def safety_check(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )


    if device is None:

        return templates.TemplateResponse(

            request=request,

            name="not_found.html",

            context={}

        )


    assessment = assess_device(
        device
    )


    return templates.TemplateResponse(

        request=request,

        name="safety.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "score":
                assessment["score"],

            "checks":
                assessment["checks"]

        }

    )


# ============================================================
# SAFETY GATE
# ============================================================

@app.get("/gate/{disk_number}")
def safety_gate(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )


    if device is None:

        return templates.TemplateResponse(

            request=request,

            name="not_found.html",

            context={}

        )


    assessment = assess_device(
        device
    )


    return templates.TemplateResponse(

        request=request,

        name="gate.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "score":
                assessment["score"],

            "candidate":
                assessment["candidate"]

        }

    )


# ============================================================
# SANITIZATION PLAN
# ============================================================

@app.get("/plan/{disk_number}")
def sanitization_plan(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )


    if device is None:

        return templates.TemplateResponse(

            request=request,

            name="not_found.html",

            context={}

        )


    assessment = assess_device(
        device
    )
    recommendation = recommend_sanitization(
       device
   )
 


    # ========================================================
    # PLAN IS ALLOWED ONLY FOR CANDIDATE DEVICES
    # ========================================================

    plan_allowed = (
        assessment["candidate"]
    )


    return templates.TemplateResponse(

        request=request,

        name="plan.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "recommendation":
                recommendation,

            "score":
                assessment["score"],

            "candidate":
                assessment["candidate"],

            "plan_allowed":
                plan_allowed,

            "mode":
                "CONTROLLED SANITIZATION"

        }

    )


# ============================================================
# DRY RUN
# ============================================================

@app.get("/dry-run/{disk_number}")
def dry_run(request: Request, disk_number: int):

    # Get all currently detected devices
    devices = get_device_data()

    # Find requested device
    device = None

    for item in devices:
        if item.get("number") == disk_number:
            device = item
            break

    # Device doesn't exist
    if device is None:
        return templates.TemplateResponse(
            request=request,
            name="not_found.html",
            context={}
        )

    # --------------------------------------------------
    # SAFETY CHECK
    # --------------------------------------------------

    is_system = bool(device.get("is_system", False))
    is_boot = bool(device.get("is_boot", False))
    is_external = bool(device.get("is_external", False))
    is_removable = bool(device.get("is_removable", False))
    is_candidate = bool(device.get("candidate", False))
    is_protected = bool(device.get("protected", False))

    # Never allow the system/boot disk into the dry-run
    if is_system or is_boot or is_protected:

        return templates.TemplateResponse(
            request=request,
            name="safety.html",
            context={
                "device": device,
                "error": "This device is protected and cannot enter the dry-run."
            }
        )

    # --------------------------------------------------
    # DRY RUN RESULT
    # --------------------------------------------------

    dry_run_result = {
        "identity": True,
        "system_protection": not is_system,
        "boot_protection": not is_boot,
        "external_validation": (
            is_external or is_removable
        ),
        "plan_validation": True,
        "passed": (
            is_candidate
            and not is_system
            and not is_boot
            and not is_protected
        ),
        "simulation_only": True,
        "physical_data_modified": False
    }

    # --------------------------------------------------
    # SHOW DRY RUN PAGE
    # --------------------------------------------------

    return templates.TemplateResponse(
        request=request,
        name="dry_run.html",
        context={
            "device": device,
            "dry_run": dry_run_result
        }
    )



# ============================================================
# ============================================================
# AUDIT RECORD
# ============================================================

@app.get("/audit/{disk_number}")
def audit_record(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )

    if device is None:

        return templates.TemplateResponse(
            request=request,
            name="not_found.html",
            context={}
        )

    assessment = assess_device(
        device
    )

    recommendation = recommend_sanitization(
        device
    )

    # Use the latest persisted execution for this disk if one exists.
    latest = None

    for record in load_audit_records():

        if (
            record.get("device", {}).get("number")
            ==
            disk_number
        ):
            latest = record
            break

    if latest:

        operation_id = latest.get(
            "operation_id"
        )

        timestamp = latest.get(
            "timestamp"
        )

        audit_hash = latest.get(
            "record_hash"
        )

        integrity_valid = (
            verify_record_integrity(
                latest
            )
        )

    else:

        operation_id = create_operation_id()

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        provisional = {

            "operation_id":
                operation_id,

            "timestamp":
                timestamp,

            "disk_number":
                disk_number,

            "score":
                assessment["score"],

            "status":
                assessment["status"],

            "simulation_only":
                True
        }

        audit_hash = hashlib.sha256(
            json.dumps(
                provisional,
                sort_keys=True
            ).encode("utf-8")
        ).hexdigest()

        integrity_valid = True

    return templates.TemplateResponse(

        request=request,

        name="audit.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "recommendation":
                recommendation,

            "score":
                assessment["score"],

            "dry_run":
                True,

            "audit_hash":
                audit_hash,

            "record_hash":
                audit_hash,

            "timestamp":
                timestamp,

            "operation_id":
                operation_id,

            "integrity_valid":
                integrity_valid
        }
    )


# ============================================================
# AUDIT HISTORY
# ============================================================

@app.get(
    "/audit-history",
    response_class=HTMLResponse
)
def audit_history():

    records = load_audit_records()

    total = len(records)

    successful = sum(
        1
        for record in records
        if record.get("result", {}).get("status")
        ==
        "SIMULATION COMPLETE"
    )

    blocked = sum(
        1
        for record in records
        if record.get("result", {}).get("status")
        ==
        "BLOCKED"
    )

    verified = sum(
        1
        for record in records
        if verify_record_integrity(record)
    )

    rows = []

    for record in records:

        device = record.get(
            "device",
            {}
        )

        assessment = record.get(
            "assessment",
            {}
        )

        result = record.get(
            "result",
            {}
        )

        operation_id = escape_html(
            record.get(
                "operation_id",
                "UNKNOWN"
            )
        )

        timestamp = escape_html(
            record.get(
                "timestamp",
                "UNKNOWN"
            )
        )

        number = safe_int(
            device.get("number"),
            0
        )

        model = escape_html(
            device.get(
                "model",
                "Unknown Device"
            )
        )

        score = safe_int(
            assessment.get("score"),
            0
        )

        risk = escape_html(
            assessment.get(
                "risk",
                "UNKNOWN"
            )
        )

        status = escape_html(
            result.get(
                "status",
                "UNKNOWN"
            )
        )

        integrity = (
            "VERIFIED"
            if verify_record_integrity(record)
            else
            "INVALID"
        )

        rows.append(
            f"""
            <tr>
                <td><code>{operation_id}</code></td>
                <td>{timestamp}</td>
                <td>
                    PHYSICALDRIVE{number}<br>
                    <small>{model}</small>
                </td>
                <td>{score}/100</td>
                <td>{risk}</td>
                <td>{status}</td>
                <td>{integrity}</td>
                <td>
                    <a href="/audit-operation/{operation_id}">
                        VIEW
                    </a>
                </td>
            </tr>
            """
        )

    if rows:

        rows_html = "".join(
            rows
        )

    else:

        rows_html = """
        <tr>
            <td colspan="8">
                No audit records yet.
            </td>
        </tr>
        """

    page = f"""
<!DOCTYPE html>
<html>
<head>

<meta charset="UTF-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>

<title>
    DataShield // Audit History
</title>

<style>

body {{
    margin: 0;
    background:
        radial-gradient(
            circle at 70% 0%,
            rgba(100,55,210,.20),
            transparent 35%
        ),
        #05060b;
    color: #f5f6fb;
    font-family: Arial, sans-serif;
}}

main {{
    width: 94%;
    max-width: 1400px;
    margin: auto;
    padding: 60px 0;
}}

.brand {{
    font-weight: 900;
    letter-spacing: 4px;
}}

h1 {{
    font-size: 70px;
    letter-spacing: -4px;
    margin: 70px 0 10px;
}}

.sub {{
    color: #858a9e;
    margin-bottom: 35px;
}}

.stats {{
    display: grid;
    grid-template-columns:
        repeat(4, 1fr);
    gap: 15px;
    margin-bottom: 25px;
}}

.stat {{
    background: #11121c;
    border: 1px solid #292b39;
    border-radius: 18px;
    padding: 22px;
}}

.stat span {{
    color: #777c91;
    font-size: 10px;
    letter-spacing: 2px;
}}

.stat b {{
    display: block;
    font-size: 32px;
    margin-top: 10px;
}}

.panel {{
    overflow: auto;
    background: #11121c;
    border: 1px solid #292b39;
    border-radius: 20px;
}}

table {{
    width: 100%;
    min-width: 1050px;
    border-collapse: collapse;
}}

th,
td {{
    padding: 17px;
    text-align: left;
    border-bottom: 1px solid #252735;
    font-size: 13px;
}}

th {{
    color: #777c91;
    font-size: 10px;
    letter-spacing: 2px;
}}

small {{
    color: #74798d;
}}

code {{
    color: #aa8dff;
}}

a {{
    color: #ffffff;
    background:
        linear-gradient(
            90deg,
            #6137e8,
            #8747ff
        );
    text-decoration: none;
    padding: 8px 12px;
    border-radius: 8px;
    font-size: 10px;
    font-weight: 800;
}}

.back {{
    display: inline-block;
    margin-top: 25px;
    background: none;
    color: #aaaebe;
    padding: 0;
}}

@media(max-width:800px) {{

    .stats {{
        grid-template-columns:
            repeat(2, 1fr);
    }}

    h1 {{
        font-size: 52px;
    }}

}}

</style>

</head>

<body>

<main>

<div class="brand">
    DATASHIELD
</div>

<h1>
    Audit History
</h1>

<div class="sub">
    Persistent record of controlled
    sanitization simulations.
</div>

<div class="stats">

    <div class="stat">
        <span>TOTAL RECORDS</span>
        <b>{total}</b>
    </div>

    <div class="stat">
        <span>SIMULATIONS PASSED</span>
        <b>{successful}</b>
    </div>

    <div class="stat">
        <span>BLOCKED</span>
        <b>{blocked}</b>
    </div>

    <div class="stat">
        <span>INTEGRITY VERIFIED</span>
        <b>{verified}</b>
    </div>

</div>

<div class="panel">

<table>

<thead>

<tr>

<th>
    OPERATION ID
</th>

<th>
    TIMESTAMP
</th>

<th>
    TARGET
</th>

<th>
    SCORE
</th>

<th>
    RISK
</th>

<th>
    RESULT
</th>

<th>
    INTEGRITY
</th>

<th>
</th>

</tr>

</thead>

<tbody>

{rows_html}

</tbody>

</table>

</div>

<a
    class="back"
    href="/command"
>
    ← COMMAND CENTER
</a>

</main>

</body>
</html>
"""

    return HTMLResponse(
        page
    )


# ============================================================
# INDIVIDUAL AUDIT OPERATION
# ============================================================

@app.get(
    "/audit-operation/{operation_id}",
    response_class=HTMLResponse
)
def audit_operation(
    operation_id: str
):

    record = get_audit_record(
        operation_id
    )

    if record is None:

        return HTMLResponse(
            """
            <h1>
                Audit record not found
            </h1>
            <a href="/audit-history">
                Back to Audit History
            </a>
            """,
            status_code=404
        )

    device = record.get(
        "device",
        {}
    )

    assessment = record.get(
        "assessment",
        {}
    )

    recommendation = record.get(
        "recommendation",
        {}
    )

    result = record.get(
        "result",
        {}
    )

    integrity_valid = (
        verify_record_integrity(
            record
        )
    )

    checks_html = ""

    for check in assessment.get(
        "checks",
        []
    ):

        state = (
            "PASSED"
            if check.get("passed")
            else
            "BLOCKED"
        )

        checks_html += (
            "<li>"
            + escape_html(
                check.get(
                    "name",
                    "Check"
                )
            )
            + " — "
            + state
            + "</li>"
        )

    page = f"""
<!DOCTYPE html>
<html>

<head>

<meta charset="UTF-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>

<title>
    DataShield // Audit Record
</title>

<style>

body {{
    margin: 0;
    background: #05060b;
    color: #f5f6fb;
    font-family: Arial, sans-serif;
}}

main {{
    width: 92%;
    max-width: 1000px;
    margin: auto;
    padding: 50px 0;
}}

a {{
    color: #a98cff;
}}

h1 {{
    font-size: 58px;
    letter-spacing: -3px;
}}

.card {{
    background: #11121c;
    border: 1px solid #292b38;
    border-radius: 20px;
    padding: 28px;
    margin: 18px 0;
}}

h2 {{
    color: #81869b;
    font-size: 11px;
    letter-spacing: 3px;
}}

.row {{
    display: flex;
    justify-content: space-between;
    gap: 20px;
    padding: 14px 0;
    border-bottom: 1px solid #242632;
}}

.hash {{
    background: #090a10;
    color: #a98cff;
    padding: 18px;
    border-radius: 12px;
    font-family: Consolas, monospace;
    word-break: break-all;
}}

.ok {{
    color: #42f59b;
}}

</style>

</head>

<body>

<main>

<a href="/audit-history">
    ← AUDIT HISTORY
</a>

<h1>
    Audit Record
</h1>

<div class="card">

<h2>
    OPERATION
</h2>

<div class="row">
    <span>Operation ID</span>
    <b>{escape_html(record.get("operation_id"))}</b>
</div>

<div class="row">
    <span>Timestamp</span>
    <b>{escape_html(record.get("timestamp"))}</b>
</div>

<div class="row">
    <span>Result</span>
    <b class="ok">
        {escape_html(result.get("status"))}
    </b>
</div>

<div class="row">
    <span>Simulation Only</span>
    <b class="ok">
        YES
    </b>
</div>

<div class="row">
    <span>Physical Data Modified</span>
    <b class="ok">
        NO
    </b>
</div>

</div>


<div class="card">

<h2>
    TARGET DEVICE
</h2>

<div class="row">
    <span>Device</span>
    <b>
        {escape_html(device.get("model"))}
    </b>
</div>

<div class="row">
    <span>Physical Disk</span>
    <b>
        PHYSICALDRIVE
        {escape_html(device.get("number"))}
    </b>
</div>

<div class="row">
    <span>Serial</span>
    <b>
        {escape_html(device.get("serial"))}
    </b>
</div>

<div class="row">
    <span>Interface</span>
    <b>
        {escape_html(device.get("interface", device.get("bus")))}
    </b>
</div>

<div class="row">
    <span>Capacity</span>
    <b>
        {escape_html(device.get("size"))}
    </b>
</div>

</div>


<div class="card">

<h2>
    SAFETY ASSESSMENT
</h2>

<div class="row">
    <span>Safety Score</span>
    <b>
        {safe_int(assessment.get("score"))}/100
    </b>
</div>

<div class="row">
    <span>Status</span>
    <b>
        {escape_html(assessment.get("status"))}
    </b>
</div>

<div class="row">
    <span>Risk</span>
    <b>
        {escape_html(assessment.get("risk"))}
    </b>
</div>

<ul>
    {checks_html}
</ul>

</div>


<div class="card">

<h2>
    SANITIZATION INTELLIGENCE
</h2>

<div class="row">
    <span>Method</span>
    <b>
        {escape_html(
            recommendation.get(
                "method",
                "CONTROLLED USB SANITIZATION"
            )
        )}
    </b>
</div>

<div class="row">
    <span>Method Code</span>
    <b>
        {escape_html(
            recommendation.get(
                "method_code",
                "USB_CONTROLLED"
            )
        )}
    </b>
</div>

<div class="row">
    <span>Confidence</span>
    <b>
        {safe_int(
            recommendation.get(
                "confidence"
            )
        )}/100
    </b>
</div>

<div class="row">
    <span>Scope</span>
    <b>
        {escape_html(
            recommendation.get(
                "estimated_scope",
                "—"
            )
        )}
    </b>
</div>

</div>


<div class="card">

<h2>
    SHA-256 INTEGRITY
</h2>

<div class="hash">
    {escape_html(
        record.get(
            "record_hash"
        )
    )}
</div>

<p class="ok">

{
    "✓ RECORD INTEGRITY VERIFIED"
    if integrity_valid
    else
    "⚠ RECORD INTEGRITY FAILED"
}

</p>

</div>

</main>

</body>
</html>
"""

    return HTMLResponse(
        page
    )


# ============================================================
# CERTIFICATE
# ============================================================

@app.get(
    "/certificate/{operation_id}",
    response_class=HTMLResponse
)
def certificate(
    operation_id: str
):

    record = get_audit_record(
        operation_id
    )

    if record is None:

        return HTMLResponse(
            """
            <h1>
                Certificate record not found
            </h1>
            <a href="/audit-history">
                Back
            </a>
            """,
            status_code=404
        )

    device = record.get(
        "device",
        {}
    )

    assessment = record.get(
        "assessment",
        {}
    )

    recommendation = record.get(
        "recommendation",
        {}
    )

    result = record.get(
        "result",
        {}
    )

    integrity_valid = (
        verify_record_integrity(
            record
        )
    )

    integrity_text = (
        "SHA-256 integrity verified."
        if integrity_valid
        else
        "Integrity verification failed."
    )

    page = f"""
<!DOCTYPE html>
<html>

<head>

<meta charset="UTF-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>

<title>
    DataShield // Certificate
</title>

<style>

body {{
    margin: 0;
    background: #eef0f4;
    color: #11131a;
    font-family: Arial, sans-serif;
}}

.sheet {{
    width: 90%;
    max-width: 900px;
    margin: 45px auto;
    padding: 55px;
    background: white;
    border: 1px solid #d7d9df;
}}

.brand {{
    font-weight: 900;
    letter-spacing: 4px;
}}

h1 {{
    font-size: 48px;
}}

.badge {{
    display: inline-block;
    padding: 10px 14px;
    border: 1px solid #2d9c68;
    color: #187447;
    border-radius: 20px;
    font-weight: bold;
}}

.title {{
    margin-top: 35px;
    color: #666;
    font-size: 11px;
    letter-spacing: 3px;
}}

.row {{
    display: flex;
    justify-content: space-between;
    gap: 20px;
    padding: 14px 0;
    border-bottom: 1px solid #eee;
}}

.hash {{
    background: #f3f4f6;
    padding: 16px;
    font-family: Consolas, monospace;
    font-size: 12px;
    word-break: break-all;
}}

button {{
    margin-top: 25px;
    padding: 13px 20px;
    border: 0;
    border-radius: 8px;
    background: #11131a;
    color: white;
    cursor: pointer;
}}

@media print {{
    button {{
        display: none;
    }}

    .sheet {{
        margin: 0;
        border: 0;
    }}

    body {{
        background: white;
    }}
}}

</style>

</head>

<body>

<div class="sheet">

<div class="brand">
    DATASHIELD
</div>

<h1>
    Sanitization Certificate
</h1>

<p>
    Controlled Sanitization Simulation Certificate
</p>

<p>
    <span class="badge">
        SIMULATION —
        NO PHYSICAL DATA MODIFIED
    </span>
</p>

<div class="title">
    OPERATION
</div>

<div class="row">
    <span>Operation ID</span>
    <b>
        {escape_html(record.get("operation_id"))}
    </b>
</div>

<div class="row">
    <span>Date / Time</span>
    <b>
        {escape_html(record.get("timestamp"))}
    </b>
</div>

<div class="title">
    TARGET DEVICE
</div>

<div class="row">
    <span>Device</span>
    <b>
        {escape_html(device.get("model"))}
    </b>
</div>

<div class="row">
    <span>Physical Disk</span>
    <b>
        PHYSICALDRIVE
        {escape_html(device.get("number"))}
    </b>
</div>

<div class="row">
    <span>Serial</span>
    <b>
        {escape_html(device.get("serial"))}
    </b>
</div>

<div class="row">
    <span>Interface</span>
    <b>
        {escape_html(device.get("interface", device.get("bus")))}
    </b>
</div>

<div class="title">
    VALIDATION
</div>

<div class="row">
    <span>Safety Score</span>
    <b>
        {safe_int(assessment.get("score"))}/100
    </b>
</div>

<div class="row">
    <span>Risk</span>
    <b>
        {escape_html(assessment.get("risk"))}
    </b>
</div>

<div class="row">
    <span>Recommended Method</span>
    <b>
        {escape_html(
            recommendation.get(
                "method",
                "CONTROLLED USB SANITIZATION"
            )
        )}
    </b>
</div>

<div class="row">
    <span>Execution Result</span>
    <b>
        {escape_html(result.get("status"))}
    </b>
</div>

<div class="title">
    INTEGRITY
</div>

<div class="hash">
    {escape_html(
        record.get("record_hash")
    )}
</div>

<p>
    <b>
        {integrity_text}
    </b>
</p>

<button
    onclick="window.print()"
>
    PRINT / SAVE AS PDF
</button>

</div>

</body>
</html>
"""

    return HTMLResponse(
        page
    )


# ============================================================
# AUDIT APIs
# ============================================================

@app.get("/api/audit-history")
def api_audit_history():

    records = load_audit_records()

    return {

        "count":
            len(records),

        "integrity_verified":
            sum(
                1
                for record in records
                if verify_record_integrity(
                    record
                )
            ),

        "records":
            records
    }


@app.get("/api/audit/{operation_id}")
def api_audit(
    operation_id: str
):

    record = get_audit_record(
        operation_id
    )

    if record is None:

        return {

            "found":
                False,

            "operation_id":
                operation_id
        }

    return {

        "found":
            True,

        "integrity_verified":
            verify_record_integrity(
                record
            ),

        "record":
            record
    }


# AUTHORIZATION
# ============================================================

@app.get("/authorize/{disk_number}")
def authorize(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )


    if device is None:

        return templates.TemplateResponse(

            request=request,

            name="not_found.html",

            context={}

        )


    assessment = assess_device(
        device
    )


    # ========================================================
    # AUTHORIZATION CONDITION
    #
    # The device must:
    #
    #   - be a candidate
    #   - not be system disk
    #   - not be boot disk
    #   - have valid identity
    #   - pass all safety checks
    # ========================================================

    authorized = (

        assessment["candidate"]

        and

        assessment["score"] >= 80

        and

        not device["is_system"]

        and

        not device["is_boot"]

    )


    return templates.TemplateResponse(

        request=request,

        name="authorize.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "score":
                assessment["score"],

            "authorized":
                authorized

        }

    )


# ============================================================
# ============================================================
# CONTROLLED EXECUTION
# ============================================================

@app.get("/execute/{disk_number}")
def execute(
    request: Request,
    disk_number: int
):

    device = find_device(
        disk_number
    )

    if device is None:

        return templates.TemplateResponse(
            request=request,
            name="not_found.html",
            context={}
        )

    assessment = assess_device(
        device
    )

    recommendation = recommend_sanitization(
        device
    )

    # ========================================================
    # FINAL SAFETY LOCK
    # ========================================================

    execution_allowed = (

        assessment["candidate"]

        and

        not device["is_system"]

        and

        not device["is_boot"]

        and

        assessment["score"] >= 80

    )

    # ========================================================
    # SIMULATION ONLY
    #
    # NO destructive command is executed.
    # ========================================================

    if execution_allowed:

        result = {

            "status":
                "SIMULATION COMPLETE",

            "message":
                (
                    "DataShield successfully completed "
                    "the controlled sanitization simulation. "
                    "No physical data was modified."
                ),

            "modified":
                False
        }

    else:

        result = {

            "status":
                "BLOCKED",

            "message":
                (
                    "DataShield safety engine blocked "
                    "the operation because the device "
                    "did not satisfy the required "
                    "safety conditions."
                ),

            "modified":
                False
        }

    # Persist the complete simulation result.
    audit_record = create_execution_audit_record(
        device,
        assessment,
        result,
        recommendation
    )

    return templates.TemplateResponse(

        request=request,

        name="execute.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "recommendation":
                recommendation,

            "result":
                result,

            "simulation":
                True,

            "execution_allowed":
                execution_allowed,

            "operation_id":
                audit_record[
                    "operation_id"
                ],

            "audit_hash":
                audit_record[
                    "record_hash"
                ],

            "record_hash":
                audit_record[
                    "record_hash"
                ],

            "timestamp":
                audit_record[
                    "timestamp"
                ]
        }
    )


# HEALTH ENDPOINT
# ============================================================

@app.get("/health")
def health():

    return {

        "application":
            "DataShield",

        "status":
            "online",

        "engine":
            "active",

        "mode":
            "simulation",

        "physical_write":
            False,

        "audit_records":
            len(
                load_audit_records()
            )

    }


# ============================================================
# DEVICE DEBUG ENDPOINT
# ============================================================
#
# VERY USEFUL WHILE WE ARE DEVELOPING.
#
# Open:
#
# http://127.0.0.1:8000/api/devices
#
# This lets us see exactly what Windows detected.
#
# ============================================================

@app.get("/api/devices")
def api_devices():

    devices = get_device_data()


    return {

        "count":
            len(devices),

        "devices":
            devices

    }


# ============================================================
# SINGLE DEVICE DEBUG ENDPOINT
# ============================================================

@app.get("/api/device/{disk_number}")
def api_device(
    disk_number: int
):

    device = find_device(
        disk_number
    )


    if device is None:

        return {

            "found":
                False,

            "disk_number":
                disk_number

        }


    assessment = assess_device(
        device
    )


    return {

        "found":
            True,

        "device":
            device,

        "assessment":
            assessment

    }


# ============================================================
# APPLICATION START
# ============================================================

ensure_audit_store()

if __name__ == "__main__":

    import uvicorn


    uvicorn.run(

        "app:app",

        host="127.0.0.1",

        port=8000,

        reload=True

    )