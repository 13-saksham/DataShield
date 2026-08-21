# ============================================================
#  verify_ai.py  —  prove the AI actually works
# ============================================================
#      python verify_ai.py
#
#  Run this before your demo. If everything says PASS, the AI
#  is working. If a judge asks "how do you know your detector
#  is right?", run this in front of them — it takes 3 seconds.
# ============================================================

import os
import sys
import shutil
import tempfile

from ai.id_patterns import (is_valid_aadhaar, is_valid_card, is_valid_pan,
                            is_valid_ifsc, is_valid_gstin, is_valid_vid,
                            find_identity_numbers)
from ai.method_advisor import recommend_method, detect_media_type
from ai.confidence import score_drive, score_file
from ai import capabilities

PASS, FAIL = 0, 0


def check(name, got, want):
    global PASS, FAIL
    ok = got == want
    PASS, FAIL = PASS + ok, FAIL + (not ok)
    print(f"  [{'PASS' if ok else 'FAIL'}]  {name:<52} got={got!r:<10} want={want!r}")


print("\n" + "=" * 78)
print("  DATASHIELD AI — SELF TEST")
print("=" * 78)

# ------------------------------------------------------------
print("\n1. CHECKSUM VALIDATORS  (this is what stops false alarms)")
# ------------------------------------------------------------
check("Aadhaar 999999990019 — valid Verhoeff",   is_valid_aadhaar("999999990019"), True)
check("Aadhaar 999999990018 — broken Verhoeff",  is_valid_aadhaar("999999990018"), False)
check("Aadhaar 123456789012 — starts with 1",    is_valid_aadhaar("123456789012"), False)
check("Aadhaar 111111111111 — test data",        is_valid_aadhaar("111111111111"), False)
check("Card 4012888888881881 — valid Luhn",      is_valid_card("4012888888881881"), True)
check("Card 4012888888881882 — broken Luhn",     is_valid_card("4012888888881882"), False)
check("Amex 378282246310005 — valid Luhn",       is_valid_card("378282246310005"), True)
check("PAN  ABCPD1234E — valid",                 is_valid_pan("ABCPD1234E"), True)
check("PAN  ABCXD1234E — bad entity char",       is_valid_pan("ABCXD1234E"), False)
check("IFSC HDFC0001234 — valid",                is_valid_ifsc("HDFC0001234"), True)
check("IFSC HDFC1001234 — 5th char not 0",       is_valid_ifsc("HDFC1001234"), False)
check("GSTIN 27AAPFU0939F1ZV — valid",           is_valid_gstin("27AAPFU0939F1ZV"), True)
check("GSTIN 27AAPFU0939F1ZX — bad check digit", is_valid_gstin("27AAPFU0939F1ZX"), False)
check("VID vs 16-digit invoice number",          is_valid_vid("9988776655443322"), False)
check("VID vs a Visa card number",               is_valid_vid("4012888888881881"), False)

# ------------------------------------------------------------
print("\n2. FALSE-POSITIVE CONTROL  (harmless text must stay clean)")
# ------------------------------------------------------------
harmless = ("Standup at 10am. Ticket 4521 is blocked. "
            "Invoice number 9988776655443322 is still pending. "
            "Order ref 300400500600700800.")
check("harmless note -> 0 verified IDs",
      find_identity_numbers(harmless)["total_validated"], 0)

real = "Aadhaar: 999999990019 and card 4012888888881881 on file."
check("real IDs   -> 2 verified IDs",
      find_identity_numbers(real)["total_validated"], 2)

# ------------------------------------------------------------
print("\n3. METHOD ADVISOR  (right method for the right media)")
# ------------------------------------------------------------
def plan(model, bus, size, health="Healthy", **extra):
    device = {"number": 9, "model": model, "bus": bus, "size_gb": size,
              "health": health, "is_system": False, "is_boot": False}
    device.update(extra)
    return recommend_method(device)

check("NVMe SSD      -> PURGE",
      plan("Samsung SSD 990 PRO", "NVMe", 2000)["nist_level"], "PURGE")
check("SATA SSD      -> PURGE",
      plan("Samsung SSD 870 EVO", "SATA", 500)["nist_level"], "PURGE")
check("Spinning HDD  -> PURGE",
      plan("WDC WD10EZEX", "SATA", 1000)["nist_level"], "PURGE")
check("USB pen drive -> CLEAR (cannot purge flash)",
      plan("SanDisk Cruzer Blade", "USB", 32, is_usb=True)["nist_level"], "CLEAR")
check("Self-encrypting -> CRYPTO_ERASE",
      plan("Samsung SSD 980 OPAL", "SATA", 1000)["method_code"], "CRYPTO_ERASE")
check("Failing drive -> DESTROY",
      plan("ST2000DM008", "SATA", 2000, health="Warning")["nist_level"], "DESTROY")
check("8 TB USB is an HDD, not a flash stick",
      plan("Seagate Backup+ Hub", "USB", 8000, is_usb=True)["media_type"], "HDD")
check("System disk  -> BLOCKED",
      recommend_method({"number": 0, "model": "Boot", "bus": "NVMe", "size_gb": 512,
                        "is_system": True, "is_boot": True})["method_code"],
      "SYSTEM_PROTECTION")

# ------------------------------------------------------------
print("\n4. CONFIDENCE MODEL  (must be monotonic and bounded)")
# ------------------------------------------------------------
clean  = score_drive({})
mild   = score_drive({"photos_with_faces": 3})
bad    = score_drive({"id_documents": 12, "financial": 8})
awful  = score_drive({"id_documents": 40, "credentials": 9, "crypto_wallets": 4})

check("empty drive -> 100",                       clean["confidence"], 100)
check("clean verdict",                            clean["verdict"], "SAFE")
check("more risk always lowers confidence",
      mild["confidence"] > bad["confidence"] > awful["confidence"], True)
check("confidence never goes below 0",            awful["confidence"] >= 0, True)
check("bad drive is flagged",                     bad["verdict"] in
      ("SENSITIVE", "CRITICAL"), True)
check("partial coverage caps the score",
      score_drive({}, coverage_percent=20.0)["coverage_capped"], True)
check("a skipped scan cannot look clean",
      score_drive({}, coverage_percent=0.0)["confidence"] <= 40, True)

single = score_file({"category": "credentials", "validated_ids": 0})
check("one private key -> not safe to sanitize",  single["safe_to_sanitize"], False)

# ------------------------------------------------------------
print("\n5. PRIVACY GUARANTEE  (the design, not a promise)")
# ------------------------------------------------------------
here = os.path.dirname(os.path.abspath(__file__))
ai_dir = os.path.join(here, "ai")
banned = ("import requests", "import urllib", "import socket",
          "import http.client", "from urllib", "httpx")
offenders = []
for filename in os.listdir(ai_dir):
    if filename.endswith(".py"):
        body = open(os.path.join(ai_dir, filename), encoding="utf-8").read()
        for word in banned:
            if word in body:
                offenders.append(f"{filename}: {word}")
check("no networking code anywhere in ai/", offenders, [])

from ai.drive_scanner import certificate_payload
payload = certificate_payload(
    {"coverage_percent": 100.0, "files_scanned": 10, "files_seen": 10,
     "total_sensitive_files": 3,
     "counts": {"id_documents": 3}, "detail": {"validated_id_numbers": 3, "faces_total": 1}},
    bad)
leaky = [k for k, v in payload.items()
         if isinstance(v, str) and ("/" in v or "\\" in v or ".pdf" in v)]
check("certificate payload contains no file paths", leaky, [])

# ------------------------------------------------------------
print("\n6. WHAT THIS MACHINE CAN DO RIGHT NOW")
# ------------------------------------------------------------
for key, value in capabilities().items():
    print(f"       {key:28} {value}")

caps = capabilities()
if not caps["face_detection"]:
    print("\n  ⚠  OpenCV is missing — face and document-image detection are OFF.")
    print("     Fix:  pip install opencv-python")
if not caps["pdf_text_extraction"]:
    print("\n  ⚠  pypdf is missing — PDF text is read by raw string extraction only.")
    print("     Fix:  pip install pypdf")

# ------------------------------------------------------------
print("\n" + "=" * 78)
print(f"  {PASS} passed, {FAIL} failed")
print("=" * 78 + "\n")
sys.exit(1 if FAIL else 0)
