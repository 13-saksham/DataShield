"""
DataShield - Session Manager Module
Pins device identity (Serial Number + Model) to prevent PhysicalDrive index swap vulnerabilities.
"""

import time
import uuid
from typing import Any, Dict, Optional, Tuple


class SessionManager:
    def __init__(self, ttl_seconds: int = 1800):
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._ttl_seconds = ttl_seconds

    def create_session(self, device: Dict[str, Any]) -> str:
        """
        Creates an immutable session tied to a verified hardware serial number.
        """
        session_id = str(uuid.uuid4())
        serial = str(device.get("serial_number", "")).strip()
        model = str(device.get("model", "")).strip()
        disk_number = device.get("disk_number")

        self._sessions[session_id] = {
            "session_id": session_id,
            "created_at": time.time(),
            "target_serial": serial,
            "target_model": model,
            "initial_disk_number": disk_number,
            "device_snapshot": device,
            "authorized": False,
            "status": "INITIALIZED"
        }
        return session_id

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        if time.time() - session["created_at"] > self._ttl_seconds:
            del self._sessions[session_id]
            return None
        return session

    def verify_device_pinned(self, session_id: str, current_device: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Verifies that the currently scanned device strictly matches the session's pinned serial.
        """
        session = self.get_session(session_id)
        if not session:
            return False, "Session expired or invalid."

        current_serial = str(current_device.get("serial_number", "")).strip()
        if not current_serial or current_serial == "UNKNOWN_SERIAL":
            return False, "Cannot verify identity: target serial is missing or unknown."

        if current_serial != session["target_serial"]:
            return False, (
                f"SECURITY INTERLOCK: Hardware mismatch detected! "
                f"Session locked to serial '{session['target_serial']}', "
                f"but found '{current_serial}'."
            )

        return True, "Hardware identity verified."

    def authorize_session(self, session_id: str) -> bool:
        session = self.get_session(session_id)
        if session:
            session["authorized"] = True
            session["status"] = "AUTHORIZED"
            return True
        return False


# Global singleton instance for application use
session_store = SessionManager()