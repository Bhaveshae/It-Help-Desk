import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List


class TicketStore:
    def __init__(self, directory_path: str = "data/directory.json"):
        raw = json.loads(Path(directory_path).read_text(encoding="utf-8"))
        self.users: Dict[str, Dict[str, str]] = raw["users"]
        self.tickets: List[Dict[str, Any]] = list(raw["initial_tickets"])
        self._idempotency_index: Dict[str, Dict[str, Any]] = {
            t["idempotency_key"]: t for t in self.tickets if "idempotency_key" in t
        }
        self._counter = 1043
        self._simulated_timeout_fired: set[str] = set()

    def get_user(self, user_id: str) -> Optional[Dict[str, str]]:
        return self.users.get(user_id)

    def find_open_duplicate(self, user_id: str, category: str) -> Optional[Dict[str, Any]]:
        for t in self.tickets:
            if t["user"] == user_id and t["category"] == category and t["status"] == "Open":
                return t
        return None

    def _raw_create_api(
        self,
        user: str,
        category: str,
        priority: str,
        summary: str,
        idem_key: str,
        simulate_timeout_once: bool = False,
    ) -> Dict[str, Any]:
        ticket_id = f"INC-{self._counter}"
        self._counter += 1
        record = {
            "ticket_id": ticket_id,
            "user": user,
            "category": category,
            "priority": priority,
            "summary": summary,
            "status": "Open",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "idempotency_key": idem_key,
        }
        self.tickets.append(record)
        self._idempotency_index[idem_key] = record

        if simulate_timeout_once and idem_key not in self._simulated_timeout_fired:
            self._simulated_timeout_fired.add(idem_key)
            raise TimeoutError("Upstream ticketing gateway timed out after commit")

        return record

    def create_ticket_safe(
        self,
        user: str,
        category: str,
        priority: str,
        summary: str,
        simulate_timeout_once: bool = False,
    ) -> Dict[str, Any]:
        """Idempotent wrapper: prevents duplicate tickets when retrying after a timeout."""
        dup = self.find_open_duplicate(user, category)
        if dup:
            return {"ticket": dup, "status": "duplicate_existing", "retried": False}

        norm = f"{user}:{category}:{summary.strip().lower()[:40]}"
        idem_key = hashlib.sha256(norm.encode()).hexdigest()[:16]

        if idem_key in self._idempotency_index:
            return {"ticket": self._idempotency_index[idem_key], "status": "idempotent_recovered", "retried": True}

        try:
            rec = self._raw_create_api(user, category, priority, summary, idem_key, simulate_timeout_once)
            return {"ticket": rec, "status": "created", "retried": False}
        except TimeoutError:
            if idem_key in self._idempotency_index:
                return {"ticket": self._idempotency_index[idem_key], "status": "idempotent_recovered", "retried": True}
            rec = self._raw_create_api(user, category, priority, summary, idem_key, False)
            return {"ticket": rec, "status": "created_after_retry", "retried": True}
