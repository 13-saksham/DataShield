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
from fastapi.responses import RedirectResponse

from pathlib import Path

import subprocess
import json
import hashlib
from datetime import datetime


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
            f"[DataShield] Discovered "
            f"{len(devices)} physical disk(s)."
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


    audit_hash = create_audit_hash(

        device,

        assessment

    )


    timestamp = datetime.now().strftime(

        "%Y-%m-%d %H:%M:%S"

    )


    return templates.TemplateResponse(

        request=request,

        name="audit.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "score":
                assessment["score"],

            "dry_run":
                assessment["candidate"],

            "audit_hash":
                audit_hash,

            "timestamp":
                timestamp

        }

    )


# ============================================================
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


    return templates.TemplateResponse(

        request=request,

        name="execute.html",

        context={

            "device":
                device,

            "assessment":
                assessment,

            "result":
                result,

            "simulation":
                True,

            "execution_allowed":
                execution_allowed

        }

    )


# ============================================================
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
            False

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

if __name__ == "__main__":

    import uvicorn


    uvicorn.run(

        "app:app",

        host="127.0.0.1",

        port=8000,

        reload=True

    )