# ============================================================
#  DataShield  —  ai_routes.py
# ============================================================
#  Bolts the AI onto your existing FastAPI app.
#
#  ⚠️ PUT THIS FILE NEXT TO app.py  (same folder)
#
#  Then add these THREE LINES to app.py — nothing else changes:
#
#      from ai_routes import attach_ai                     # (1) near the top
#      ...
#      attach_ai(app, templates, find_device)              # (2) after find_device is defined
#
#  That is the whole integration. Your existing routes,
#  templates and safety engine are untouched.
# ============================================================

import os
import uuid
import threading
import traceback

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ai import analyse_device, capabilities, recommend_method, detect_media_type
from ai.drive_scanner import get_mount_points


router = APIRouter()

# Injected by attach_ai() so this file never imports app.py
# (that would be a circular import).
_templates = None
_find_device = None


# ------------------------------------------------------------
#  BACKGROUND SCAN JOBS
# ------------------------------------------------------------
#  A full drive scan takes a minute or two. Running it inside
#  the HTTP request would freeze the browser, so we run it on a
#  thread and let the page poll for progress.
#
#  Jobs live in memory only. Nothing is written to disk — which
#  is rule 5 of the scanner: results vanish.
# ------------------------------------------------------------

JOBS = {}
_lock = threading.Lock()


def _set(job_id, **fields):
    with _lock:
        if job_id in JOBS:
            JOBS[job_id].update(fields)


def _run_scan(job_id, device, options):
    try:
        def progress(done, total):
            _set(job_id, scanned=done, total=total,
                 percent=round(min(99.0, done / max(total, 1) * 100.0), 1))

        result = analyse_device(device, progress=progress, **options)
        _set(job_id, state="done", percent=100.0, result=result)
    except Exception as error:
        traceback.print_exc()
        _set(job_id, state="error", error=str(error))


def _device_or_stub(disk_number, path=None):
    """
    Find the real device. If `path` was given (demo / test mode)
    and the disk is not present, fall back to a labelled stub so
    the whole interface can be demonstrated with no hardware.
    """
    device = _find_device(disk_number) if _find_device else None
    if device:
        return device
    if path:
        return {
            "number": disk_number, "model": "DEMO TEST VOLUME", "name": "DEMO TEST VOLUME",
            "serial": "DEMO-0000", "bus": "USB", "interface": "USB", "health": "Healthy",
            "operational_status": "Online", "partition_style": "MBR",
            "size_gb": 32, "size": "32 GB",
            "is_system": False, "is_boot": False, "is_external": True,
            "is_removable": True, "is_usb": True, "candidate": True,
            "protected": False, "status": "CANDIDATE", "safety_score": 96,
        }
    return None


# ============================================================
#  1. THE INTERFACE  (an HTML page)
# ============================================================

@router.get("/ai/scan/{disk_number}")
def ai_scan_page(request: Request, disk_number: int, path: str = ""):
    device = _device_or_stub(disk_number, path)
    if device is None:
        return _templates.TemplateResponse(
            request=request, name="not_found.html", context={})

    # The method advice needs no scan at all, so we can show it
    # instantly while the file scan runs in the background.
    instant_method = recommend_method(device)
    mounts = get_mount_points(disk_number) if not path else [path]

    return _templates.TemplateResponse(
        request=request, name="ai_scan.html",
        context={
            "device": device,
            "disk_number": disk_number,
            "method": instant_method,
            "capabilities": capabilities(),
            "mount_points": mounts,
            "demo_path": path,
        })


# ============================================================
#  2. START A SCAN  (returns a job id straight away)
# ============================================================

@router.get("/api/ai/scan/start/{disk_number}")
def ai_scan_start(disk_number: int, path: str = "", seconds: int = 300,
                  faces: bool = True, redact: bool = True, skip: bool = False):
    device = _device_or_stub(disk_number, path)
    if device is None:
        return JSONResponse({"error": "device not found", "disk": disk_number},
                            status_code=404)

    if device.get("is_system") or device.get("is_boot"):
        return JSONResponse(
            {"error": "This is the Windows system or boot disk. DataShield will not "
                      "scan or sanitize it.", "blocked": True}, status_code=403)

    options = {
        "do_scan": not skip,
        "time_limit": max(10, min(int(seconds), 1800)),
        "do_faces": faces,
        "redact": redact,
    }
    if path:
        if not os.path.isdir(path):
            return JSONResponse({"error": f"folder not found: {path}"}, status_code=400)
        options["paths"] = [path]

    job_id = uuid.uuid4().hex[:12]
    with _lock:
        JOBS[job_id] = {"id": job_id, "state": "running", "percent": 0.0,
                        "scanned": 0, "total": 0, "disk": disk_number,
                        "device_model": device.get("model")}

    threading.Thread(target=_run_scan, args=(job_id, device, options), daemon=True).start()
    return {"job_id": job_id, "state": "running"}


# ============================================================
#  3. POLL FOR PROGRESS / RESULT
# ============================================================

@router.get("/api/ai/scan/status/{job_id}")
def ai_scan_status(job_id: str):
    with _lock:
        job = JOBS.get(job_id)
    if job is None:
        return JSONResponse({"error": "unknown job"}, status_code=404)
    return job


# ============================================================
#  4. SYNCHRONOUS JSON  (for partners, scripts and your CLI)
# ============================================================

@router.get("/api/ai/analyse/{disk_number}")
def ai_analyse(disk_number: int, path: str = "", seconds: int = 120,
               faces: bool = True, redact: bool = True):
    device = _device_or_stub(disk_number, path)
    if device is None:
        return JSONResponse({"error": "device not found"}, status_code=404)
    options = {"time_limit": max(10, min(int(seconds), 1800)),
               "do_faces": faces, "redact": redact}
    if path:
        options["paths"] = [path]
    return analyse_device(device, **options)


# ============================================================
#  5. METHOD ONLY  —  instant, no file scan needed
# ============================================================

@router.get("/api/ai/method/{disk_number}")
def ai_method(disk_number: int):
    device = _find_device(disk_number) if _find_device else None
    if device is None:
        return JSONResponse({"error": "device not found"}, status_code=404)
    media_type, media_confidence, reasons = detect_media_type(device)
    return {
        "disk": disk_number,
        "media_type": media_type,
        "media_type_confidence": media_confidence,
        "media_reasons": reasons,
        "recommendation": recommend_method(device),
    }


# ============================================================
#  6. WHAT CAN THE AI DO ON THIS MACHINE RIGHT NOW?
# ============================================================

@router.get("/api/ai/capabilities")
def ai_capabilities():
    return capabilities()


# ============================================================
#  THE ATTACH FUNCTION  —  call this once from app.py
# ============================================================

def attach_ai(app, templates, find_device):
    """
    app         : your FastAPI() instance
    templates   : your Jinja2Templates instance
    find_device : your existing find_device(number) function
    """
    global _templates, _find_device
    _templates = templates
    _find_device = find_device
    app.include_router(router)
    caps = capabilities()
    print(f"[DataShield AI {caps['version']}] attached — "
          f"faces:{caps['face_detection']} pdf:{caps['pdf_text_extraction']} "
          f"offline:True")
    return app
