# ============================================================
#  make_test_drive.py  —  build a fake "drive" full of
#  realistic-looking sensitive files, so you can demo and test
#  the AI with NO hardware and NO real personal data.
#
#      python make_test_drive.py
#      python make_test_drive.py C:\my_demo_folder
#
#  Every ID number below is GENERATED to pass its checksum but
#  is NOT issued to anybody. Nothing here is real personal data.
# ============================================================

import os
import sys
import random


# ---- Verhoeff tables so we can MAKE valid Aadhaar numbers ----
_D = ((0,1,2,3,4,5,6,7,8,9),(1,2,3,4,0,6,7,8,9,5),(2,3,4,0,1,7,8,9,5,6),
      (3,4,0,1,2,8,9,5,6,7),(4,0,1,2,3,9,5,6,7,8),(5,9,8,7,6,0,4,3,2,1),
      (6,5,9,8,7,1,0,4,3,2),(7,6,5,9,8,2,1,0,4,3),(8,7,6,5,9,3,2,1,0,4),
      (9,8,7,6,5,4,3,2,1,0))
_P = ((0,1,2,3,4,5,6,7,8,9),(1,5,7,6,2,8,3,0,9,4),(5,8,0,3,7,9,6,1,4,2),
      (8,9,1,6,0,4,3,5,2,7),(9,4,5,3,1,2,6,8,7,0),(4,2,8,6,5,7,3,9,0,1),
      (2,7,9,3,8,0,6,4,1,5),(7,0,4,6,9,1,3,2,5,8))
_INV = (0,4,3,2,1,5,6,7,8,9)


def make_aadhaar(rng):
    body = [rng.randint(2, 9)] + [rng.randint(0, 9) for _ in range(10)]
    c = 0
    for i, digit in enumerate(reversed(body)):
        c = _D[c][_P[(i + 1) % 8][digit]]
    return "".join(map(str, body)) + str(_INV[c])


def make_card(rng, prefix="4012"):
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(11))
    total = 0
    for i, ch in enumerate(reversed(body)):
        v = int(ch)
        if i % 2 == 0:
            v *= 2
            if v > 9:
                v -= 9
        total += v
    return body + str((10 - total % 10) % 10)


def make_pan(rng):
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return ("".join(rng.choice(letters) for _ in range(3)) + "P" + rng.choice(letters)
            + "".join(str(rng.randint(0, 9)) for _ in range(4)) + rng.choice(letters))


def build(root):
    rng = random.Random(20260816)          # same fake data every run
    os.makedirs(root, exist_ok=True)
    for folder in ("Documents", "Downloads", "Pictures", "Desktop", "Music"):
        os.makedirs(os.path.join(root, folder), exist_ok=True)

    created = []

    def write(relative, text):
        path = os.path.join(root, relative)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        created.append(relative)

    # ---- identity documents ---------------------------------
    for n in range(1, 5):
        write(f"Documents/aadhaar_copy_{n}.txt",
              "GOVERNMENT OF INDIA\nUnique Identification Authority of India\n"
              f"Name: Demo Person {n}\nDOB: 0{n}/06/1998\n"
              f"Aadhaar: {make_aadhaar(rng)}\nAddress: 12 Test Lane, Demo City\n")

    write("Documents/pan_card_scan.txt",
          f"INCOME TAX DEPARTMENT\nPermanent Account Number\nPAN: {make_pan(rng)}\n"
          f"Also on file: {make_pan(rng)}\n")

    write("Downloads/passport_details.txt",
          "REPUBLIC OF INDIA PASSPORT\nType: P  Country: IND\n"
          "P<INDDEMO<<PERSON<<<<<<<<<<<<<<<<<<<<<<<<<<<\n"
          "Passport No: M1234567\n")

    # ---- financial ------------------------------------------
    for n in range(1, 4):
        write(f"Documents/bank_statement_2026_{n:02d}.csv",
              "date,description,debit,credit,balance\n"
              "2026-01-05,SALARY CREDIT,,84500.00,132900.00\n"
              "2026-01-09,UPI/demo.person@okhdfcbank,1200.00,,131700.00\n"
              f"Account IFSC: HDFC0001234\nCard on file: {make_card(rng)}\n")

    write("Documents/salary_slip_march.txt",
          f"PAYSLIP — March 2026\nGross: 105000\nPF: 12600\n"
          f"Bank IFSC: ICIC0004567\nCard: {make_card(rng, '5425')}\n")

    write("Downloads/form16_2025_26.txt",
          f"FORM 16 — TDS CERTIFICATE\nPAN of employee: {make_pan(rng)}\n"
          "GSTIN of employer: 27AAPFU0939F1ZV\n")

    # ---- credentials ----------------------------------------
    write("Desktop/id_rsa",
          "-----BEGIN OPENSSH PRIVATE KEY-----\n"
          "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n"
          "NOT-A-REAL-KEY-THIS-IS-DEMO-DATA-ONLY\n"
          "-----END OPENSSH PRIVATE KEY-----\n")

    write("Documents/passwords_backup.txt",
          "netbanking: hunter2\nemail: correcthorsebattery\n2fa backup codes: 883-221\n")

    write("Desktop/wallet.dat",
          "seed phrase: demo demo demo demo demo demo demo demo demo demo demo demo\n")

    # ---- medical --------------------------------------------
    write("Documents/medical_report_blood_test.txt",
          "PATHOLOGY REPORT\nPatient: Demo Person\nHaemoglobin: 13.4 g/dL\n"
          "Prescription attached. Hospital: Demo General.\n")

    # ---- harmless files, to prove we do NOT over-report ------
    write("Documents/shopping_list.txt", "milk\nbread\nbananas\nwashing powder\n")
    write("Music/playlist.txt", "song one\nsong two\nsong three\n")
    write("Documents/meeting_notes.txt",
          "Standup 10am. Ticket 4521 blocked. Invoice number 9988776655443322 pending.\n"
          "(that long number is random and should FAIL the Luhn check)\n")

    # ---- pictures -------------------------------------------
    try:
        import cv2
        import numpy as np

        # a) a real photo containing a face
        try:
            from skimage import data
            cv2.imwrite(os.path.join(root, "Pictures", "family_photo.png"),
                        cv2.cvtColor(data.astronaut(), cv2.COLOR_RGB2BGR))
            created.append("Pictures/family_photo.png")
        except Exception:
            pass

        # b) an image that LOOKS like a scanned ID card
        card = np.full((520, 830, 3), 246, dtype=np.uint8)
        cv2.rectangle(card, (18, 18), (812, 502), (205, 205, 205), 2)
        for row in range(90, 470, 34):          # printed text lines
            cv2.rectangle(card, (60, row), (60 + 480 + (row % 90), row + 13), (48, 48, 48), -1)
        cv2.rectangle(card, (640, 90), (780, 280), (170, 170, 170), -1)   # photo box
        cv2.imwrite(os.path.join(root, "Pictures", "scanned_licence.png"), card)
        created.append("Pictures/scanned_licence.png")

        # c) an ordinary colourful holiday photo — must NOT be flagged
        beach = np.zeros((600, 900, 3), dtype=np.uint8)
        beach[:300] = (200, 140, 60)            # sky
        beach[300:] = (70, 150, 220)            # sand
        cv2.circle(beach, (720, 90), 55, (60, 230, 250), -1)
        cv2.imwrite(os.path.join(root, "Pictures", "holiday_beach.png"), beach)
        created.append("Pictures/holiday_beach.png")

    except Exception as error:
        print("  (skipped image fixtures — OpenCV not available:", error, ")")

    return created


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.getcwd(), "test_drive")
    files = build(target)
    print(f"\n✅ Built a fake drive at: {target}")
    print(f"   {len(files)} files created — all fake, none real.\n")
    print("   Now run:")
    print(f"     python -m ai.engine \"{target}\"")
    print("   or open  http://127.0.0.1:8000/ai/scan/0?path=" + target.replace("\\", "/"))
