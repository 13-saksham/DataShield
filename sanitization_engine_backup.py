# ============================================================
# DATASHIELD - SANITIZATION INTELLIGENCE ENGINE
# ============================================================
#
# Decision-support engine for recommending a sanitization
# strategy based on device characteristics.
#
# IMPORTANT:
# This module DOES NOT erase, overwrite, format, or modify
# any physical storage device.
#
# It only produces a SAFE recommendation.
# ============================================================


# ============================================================
# SANITIZATION ENGINE
# ============================================================

def recommend_sanitization(device):
    """
    Analyze a normalized DataShield device and return a
    sanitization recommendation.

    No physical operation is performed.
    """

    # --------------------------------------------------------
    # Read device properties safely
    # --------------------------------------------------------

    model = str(
        device.get("model", "Unknown Device")
    )

    bus = str(
        device.get("bus", "Unknown")
    )

    health = str(
        device.get("health", "Unknown")
    )

    size_gb = device.get(
        "size_gb",
        0
    )

    is_system = bool(
        device.get(
            "is_system",
            False
        )
    )

    is_boot = bool(
        device.get(
            "is_boot",
            False
        )
    )

    is_external = bool(
        device.get(
            "is_external",
            False
        )
    )

    is_removable = bool(
        device.get(
            "is_removable",
            False
        )
    )

    is_usb = bool(
        device.get(
            "is_usb",
            False
        )
    )

    candidate = bool(
        device.get(
            "candidate",
            False
        )
    )


    # ========================================================
    # ABSOLUTE SAFETY BLOCK
    # ========================================================

    if is_system or is_boot:

        return {

            "eligible": False,

            "method": "BLOCKED",

            "method_code": "SYSTEM_PROTECTION",

            "confidence": 100,

            "risk": "CRITICAL",

            "reason":
                "System or boot device detected.",

            "recommendation":
                "Do not sanitize this device.",

            "verification":
                "No destructive operation permitted.",

            "estimated_scope":
                "BLOCKED",

            "simulation_only":
                True
        }


    # ========================================================
    # CANDIDATE VALIDATION
    # ========================================================

    if not candidate:

        return {

            "eligible": False,

            "method": "MANUAL REVIEW",

            "method_code": "REVIEW_REQUIRED",

            "confidence": 50,

            "risk": "UNKNOWN",

            "reason":
                "Device has not passed the DataShield "
                "candidate safety gate.",

            "recommendation":
                "Complete manual verification before "
                "considering sanitization.",

            "verification":
                "Identity and device classification review.",

            "estimated_scope":
                "UNKNOWN",

            "simulation_only":
                True
        }


    # ========================================================
    # USB / REMOVABLE STORAGE
    # ========================================================

    if is_usb or is_removable or is_external:

        return {

            "eligible": True,

            "method":
                "CONTROLLED USB SANITIZATION",

            "method_code":
                "USB_CONTROLLED",

            "confidence": 94,

            "risk": "LOW",

            "reason":
                "External/removable USB storage detected "
                "and safety gate passed.",

            "recommendation":
                "Use a controlled sanitization workflow "
                "with explicit authorization and "
                "post-operation verification.",

            "verification":
                "Re-enumeration and independent "
                "verification of the resulting storage state.",

            "estimated_scope":
                f"{size_gb} GB",

            "simulation_only":
                True
        }


    # ========================================================
    # SSD / NVMe
    # ========================================================

    bus_lower = bus.lower()

    model_lower = model.lower()


    if (
        "nvme" in bus_lower
        or
        "nvme" in model_lower
    ):

        return {

            "eligible": True,

            "method":
                "SSD / NVMe CONTROLLED SANITIZATION",

            "method_code":
                "SSD_CONTROLLED",

            "confidence": 90,

            "risk": "MEDIUM",

            "reason":
                "Solid-state storage detected. "
                "Traditional repeated overwriting is "
                "not automatically assumed to provide "
                "complete sanitization.",

            "recommendation":
                "Use a storage-device-aware sanitization "
                "method appropriate to the hardware, "
                "followed by verification.",

            "verification":
                "Independent post-operation verification "
                "and device-state validation.",

            "estimated_scope":
                f"{size_gb} GB",

            "simulation_only":
                True
        }


    # ========================================================
    # UNKNOWN / GENERIC STORAGE
    # ========================================================

    return {

        "eligible": True,

        "method":
            "CONTROLLED STORAGE SANITIZATION",

        "method_code":
            "GENERIC_CONTROLLED",

        "confidence": 75,

        "risk": "MEDIUM",

        "reason":
            "Storage device passed the safety gate, "
            "but its media characteristics require "
            "additional verification.",

        "recommendation":
            "Perform controlled sanitization only after "
            "explicit authorization.",

        "verification":
            "Independent post-operation verification.",

        "estimated_scope":
            f"{size_gb} GB",

        "simulation_only":
            True
    }


# ============================================================
# HUMAN-READABLE SUMMARY
# ============================================================

def recommendation_summary(
    device,
    recommendation
):
    """
    Generate a concise summary for UI/audit usage.
    """

    return {

        "device":
            device.get(
                "model",
                "Unknown Device"
            ),

        "method":
            recommendation.get(
                "method",
                "UNKNOWN"
            ),

        "risk":
            recommendation.get(
                "risk",
                "UNKNOWN"
            ),

        "confidence":
            recommendation.get(
                "confidence",
                0
            ),

        "eligible":
            recommendation.get(
                "eligible",
                False
            ),

        "reason":
            recommendation.get(
                "reason",
                ""
            ),

        "verification":
            recommendation.get(
                "verification",
                ""
            ),

        "simulation_only":
            True
    }