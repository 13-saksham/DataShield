from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from pathlib import Path
from datetime import datetime
import subprocess, json, hashlib, base64, io, uuid
import qrcode
from sanitization_engine import recommend_sanitization
from ai_routes import attach_ai

app = FastAPI(title="DataShield", description="Storage Sanitization Safety & Verification", version="1.0.0")
BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Prototype certificate store: records persist while the server is running.
CERTIFICATES = {}

def safe_string(value, default="UNKNOWN"):
    try:
        return default if value is None else str(value).strip()
    except Exception:
        return default

def safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default

def safe_float(value, default=0):
    try:
        return float(value)
    except Exception:
        return default

def create_certificate_id():
    return "DS-" + uuid.uuid4().hex[:12].upper()

def create_qr_code(url):
    qr = qrcode.QRCode(version=1, box_size=8, border=4)
    qr.add_data(url)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("utf-8")

def discover_windows_devices():
    powershell_script = r'''
$ErrorActionPreference = "Stop"
Get-Disk |
Select-Object Number,FriendlyName,SerialNumber,BusType,HealthStatus,OperationalStatus,Size,IsBoot,IsSystem,IsReadOnly,IsOffline,PartitionStyle |
ConvertTo-Json -Compress
'''
    try:
        result = subprocess.run(
            ["powershell","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command",powershell_script],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0:
            print("[DataShield] PowerShell discovery failed:", result.stderr.strip())
            return []
        output = result.stdout.strip()
        if not output:
            return []
        raw = json.loads(output)
        if isinstance(raw, dict):
            raw = [raw]
        devices = []
        for item in raw if isinstance(raw, list) else []:
            if not isinstance(item, dict):
                continue
            number = safe_int(item.get("Number"))
            model = safe_string(item.get("FriendlyName"), "Unknown Storage Device")
            serial = safe_string(item.get("SerialNumber"))
            bus = safe_string(item.get("BusType"), "Unknown")
            health = safe_string(item.get("HealthStatus"), "Unknown")
            operational = safe_string(item.get("OperationalStatus"), "Unknown")
            partition = safe_string(item.get("PartitionStyle"), "Unknown")
            size_bytes = safe_int(item.get("Size"))
            size_gb = round(size_bytes / (1024 ** 3), 1) if size_bytes > 0 else 0
            is_system = bool(item.get("IsSystem", False))
            is_boot = bool(item.get("IsBoot", False))
            is_read_only = bool(item.get("IsReadOnly", False))
            is_offline = bool(item.get("IsOffline", False))
            is_usb = "usb" in bus.lower() or "usb" in model.lower()
            device = {
                "number": number, "model": model, "name": model, "serial": serial,
                "bus": bus, "interface": bus, "health": health,
                "operational_status": operational, "partition_style": partition,
                "size_gb": size_gb, "size": f"{size_gb} GB",
                "is_system": is_system, "is_boot": is_boot,
                "is_external": is_usb, "is_removable": is_usb, "is_usb": is_usb,
                "is_read_only": is_read_only, "is_offline": is_offline
            }
            devices.append(device)
            print(f"[DataShield] DISCOVERED DISK: #{number} | {model} | {bus} | {size_gb} GB")
        print(f"[DataShield] Discovered {len(devices)} physical disk(s).")
        print(f"[DataShield] TOTAL PHYSICAL DISKS DISCOVERED: {len(devices)}")
        return devices
    except Exception as e:
        print("[DataShield] Device discovery error:", e)
        return []

def normalize_device(d):
    d = dict(d)
    number = safe_int(d.get("number"))
    model = safe_string(d.get("model") or d.get("name"), "Unknown Storage Device")
    serial = safe_string(d.get("serial"))
    bus = safe_string(d.get("bus") or d.get("interface"), "Unknown")
    interface = safe_string(d.get("interface") or bus, bus)
    health = safe_string(d.get("health"), "Unknown")
    operational = safe_string(d.get("operational_status"), "Unknown")
    partition = safe_string(d.get("partition_style"), "Unknown")
    size_gb = safe_float(d.get("size_gb"))
    is_system = bool(d.get("is_system", False))
    is_boot = bool(d.get("is_boot", False))
    is_usb = bool(d.get("is_usb", False)) or "usb" in (bus + " " + interface + " " + model).lower()
    is_external = bool(d.get("is_external", False)) or is_usb
    is_removable = bool(d.get("is_removable", False)) or is_usb
    if is_system or is_boot:
        candidate, protected, status, risk = False, True, "PROTECTED", "CRITICAL"
        safety_status = "SYSTEM / BOOT DISK PROTECTED"
        reason = "Windows system or boot disk. Destructive operations are blocked."
        safety_score = 100
    elif is_external or is_removable or is_usb:
        candidate, protected, status, risk = True, False, "CANDIDATE", "LOW"
        safety_status = "CANDIDATE FOR SANITIZATION"
        reason = "External/removable storage detected and it is not the Windows system or boot disk."
        safety_score = 96
    else:
        candidate, protected, status, risk = False, True, "REVIEW", "UNKNOWN"
        safety_status = "MANUAL REVIEW REQUIRED"
        reason = "Device is not clearly identified as safe external/removable storage."
        safety_score = 50
    d.update({
        "number": number, "model": model, "name": model, "serial": serial,
        "bus": bus, "interface": interface, "health": health,
        "operational_status": operational, "partition_style": partition,
        "size_gb": size_gb, "size": f"{size_gb} GB" if size_gb else "Unknown",
        "is_system": is_system, "is_boot": is_boot, "is_external": is_external,
        "is_removable": is_removable, "is_usb": is_usb,
        "candidate": candidate, "protected": protected, "status": status,
        "safety_status": safety_status, "risk": risk, "reason": reason,
        "safety_score": safety_score
    })
    return d

def get_device_data():
    discovered = discover_windows_devices()
    return [normalize_device(x) for x in discovered]

def find_device(number):
    attach_ai(app, templates, find_device)
    return next((d for d in get_device_data() if d["number"] == number), None)

def assess_device(device):
    device = normalize_device(device)
    checks = [
        {"name": "Device identity verification", "passed": device["serial"] != "UNKNOWN" and device["model"] != "Unknown Storage Device"},
        {"name": "Windows system-disk protection", "passed": not device["is_system"]},
        {"name": "Boot-disk protection", "passed": not device["is_boot"]},
        {"name": "External-device validation", "passed": device["is_external"] or device["is_removable"] or device["is_usb"]},
        {"name": "Device health validation", "passed": device["health"].lower() in ["healthy","ok","online"]},
        {"name": "Operational-state validation", "passed": device["operational_status"].lower() in ["online","healthy","ok"]}
    ]
    passed = sum(1 for c in checks if c["passed"])
    score = int(passed / len(checks) * 100)
    candidate = all(c["passed"] for c in checks)
    if device["is_system"] or device["is_boot"]:
        status, risk = "PROTECTED", "CRITICAL"
    elif candidate:
        status, risk = "CANDIDATE", "LOW"
    else:
        status, risk = "REVIEW", "MEDIUM"
    return {"checks": checks, "score": score, "candidate": candidate, "status": status, "risk": risk,
            "passed_count": passed, "total_checks": len(checks)}

def create_audit_hash(device, assessment):
    raw = "|".join(map(str, [
        device["number"], device["model"], device["serial"], device["bus"],
        device["is_system"], device["is_boot"], device["is_external"],
        assessment["score"], assessment["status"]
    ]))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

@app.get("/")
def landing(request: Request):
    devices = get_device_data()
    assessments = [assess_device(d) for d in devices]
    return templates.TemplateResponse(request=request, name="landing.html", context={
        "devices": devices, "device_count": len(devices),
        "protected_count": sum(a["status"] == "PROTECTED" for a in assessments),
        "candidate_count": sum(a["candidate"] for a in assessments)
    })

@app.get("/command")
def command_center(request: Request):
    devices = get_device_data()
    enriched = []
    for d in devices:
        d["assessment"] = assess_device(d)
        enriched.append(d)
    return templates.TemplateResponse(request=request, name="command.html", context={
        "devices": enriched, "device_count": len(enriched),
        "protected_count": sum(d["status"] == "PROTECTED" for d in enriched),
        "candidate_count": sum(d["candidate"] for d in enriched),
        "review_count": sum(d["status"] == "REVIEW" for d in enriched)
    })

@app.get("/safety/{disk_number}")
def safety_check(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    return templates.TemplateResponse(request=request, name="safety.html", context={
        "device": device, "assessment": assessment, "score": assessment["score"], "checks": assessment["checks"]
    })

@app.get("/gate/{disk_number}")
def safety_gate(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    return templates.TemplateResponse(request=request, name="gate.html", context={
        "device": device, "assessment": assessment, "score": assessment["score"], "candidate": assessment["candidate"]
    })

@app.get("/plan/{disk_number}")
def plan(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    recommendation = recommend_sanitization(device)
    return templates.TemplateResponse(request=request, name="plan.html", context={
        "device": device, "assessment": assessment, "score": assessment["score"],
        "candidate": assessment["candidate"], "plan_allowed": assessment["candidate"],
        "mode": "CONTROLLED SANITIZATION", "recommendation": recommendation
    })

@app.get("/dry-run/{disk_number}")
def dry_run(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    if device["is_system"] or device["is_boot"] or device["protected"]:
        return templates.TemplateResponse(request=request, name="safety.html", context={
            "device": device, "assessment": assessment,
            "error": "This device is protected and cannot enter the dry-run."
        })
    result = {
        "identity": True, "system_protection": not device["is_system"],
        "boot_protection": not device["is_boot"],
        "external_validation": device["is_external"] or device["is_removable"],
        "plan_validation": True, "passed": assessment["candidate"],
        "simulation_only": True, "physical_data_modified": False
    }
    return templates.TemplateResponse(request=request, name="dry_run.html", context={"device": device, "dry_run": result})

@app.get("/audit/{disk_number}")
def audit_record(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    return templates.TemplateResponse(request=request, name="audit.html", context={
        "device": device, "assessment": assessment, "score": assessment["score"],
        "dry_run": assessment["candidate"], "audit_hash": create_audit_hash(device, assessment),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })

@app.get("/authorize/{disk_number}")
def authorize(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    authorized = assessment["candidate"] and assessment["score"] >= 80 and not device["is_system"] and not device["is_boot"]
    return templates.TemplateResponse(request=request, name="authorize.html", context={
        "device": device, "assessment": assessment, "score": assessment["score"], "authorized": authorized
    })

@app.get("/execute/{disk_number}")
def execute(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    allowed = assessment["candidate"] and not device["is_system"] and not device["is_boot"] and assessment["score"] >= 80
    result = {
        "status": "SIMULATION COMPLETE" if allowed else "BLOCKED",
        "message": "DataShield completed the controlled sanitization simulation. No physical data was modified." if allowed
                   else "DataShield safety engine blocked the operation because safety conditions were not satisfied.",
        "modified": False
    }
    return templates.TemplateResponse(request=request, name="execute.html", context={
        "device": device, "assessment": assessment, "result": result,
        "simulation": True, "execution_allowed": allowed
    })

@app.get("/certificate/{disk_number}")
def certificate(request: Request, disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    assessment = assess_device(device)
    if not assessment["candidate"]:
        return templates.TemplateResponse(request=request, name="safety.html", context={
            "device": device, "assessment": assessment,
            "error": "Certificate cannot be generated for a protected or unapproved device."
        })
    certificate_id = create_certificate_id()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    method = "CONTROLLED USB SANITIZATION"
    audit_hash = create_audit_hash(device, assessment)
    url = str(request.base_url).rstrip("/") + "/verify/" + certificate_id
    CERTIFICATES[certificate_id] = {
        "certificate_id": certificate_id, "device": device, "method": method,
        "status": "VERIFIED", "timestamp": timestamp, "audit_hash": audit_hash
    }
    return templates.TemplateResponse(request=request, name="certificate.html", context={
        "certificate_id": certificate_id, "device": device, "method": method,
        "status": "VERIFIED", "timestamp": timestamp, "qr_code": create_qr_code(url)
    })

@app.get("/verify/{certificate_id}")
def verify_certificate(request: Request, certificate_id: str):
    record = CERTIFICATES.get(certificate_id)
    if record is None:
        return templates.TemplateResponse(request=request, name="not_found.html", context={})
    url = str(request.base_url).rstrip("/") + "/verify/" + certificate_id
    return templates.TemplateResponse(request=request, name="certificate.html", context={
        "certificate_id": record["certificate_id"], "device": record["device"],
        "method": record["method"], "status": record["status"],
        "timestamp": record["timestamp"], "qr_code": create_qr_code(url)
    })

@app.get("/health")
def health():
    return {"application": "DataShield", "status": "online", "engine": "active",
            "mode": "simulation", "physical_write": False}

@app.get("/api/devices")
def api_devices():
    devices = get_device_data()
    return {"count": len(devices), "devices": devices}

@app.get("/api/device/{disk_number}")
def api_device(disk_number: int):
    device = find_device(disk_number)
    if device is None:
        return {"found": False, "disk_number": disk_number}
    return {"found": True, "device": device, "assessment": assess_device(device)}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
