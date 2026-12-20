"""Site-wide settings with deployment defaults and administrator overrides."""

import json
import logging
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BehaviourSetting(ABC):
    name: str

    def settings_path(self) -> str:
        roles = Path(os.getenv("USER_ROLES_PATH") or "data/user_roles.json")
        return str(roles.with_name(f"{self.name}.json"))

    def settings(self) -> dict:
        try:
            value = json.loads(Path(self.settings_path()).read_bytes())
            if self.settings_errors(value):
                raise ValueError(f"Invalid {self.name} settings")
            return value
        except FileNotFoundError:
            return self.deployment_default()
        except (OSError, ValueError):
            logging.getLogger(__name__).exception("Cannot read %s, using defaults", self.name)
            return self.defaults()

    @staticmethod
    @abstractmethod
    def defaults() -> dict: ...

    @staticmethod
    @abstractmethod
    def settings_errors(value, _context=None) -> list[str]: ...

    @abstractmethod
    def deployment_default(self) -> dict: ...


class TicketRequirements(BehaviourSetting):
    @staticmethod
    def defaults():
        return {"states": ["EXPLOITABLE", "RESOLVED", "IN_TRIAGE"]}

    def deployment_default(self):
        raw = os.getenv("MOSA_TICKET_REQUIRED_STATES")
        if raw is None:
            return self.defaults()
        value = {"states": [state.strip().upper() for state in raw.split(",") if state.strip()]}
        if self.settings_errors(value):
            logging.getLogger(__name__).error("Invalid MOSA_TICKET_REQUIRED_STATES, using defaults")
            return self.defaults()
        return value

    @staticmethod
    def settings_errors(value, _context=None):
        from .logic import STATE_PRIORITY

        if not isinstance(value, dict) or set(value) != {"states"} or not isinstance(value["states"], list):
            return ["Expected a list of decision states"]
        states = value["states"]
        if any(not isinstance(s, str) or s not in STATE_PRIORITY for s in states) or len(set(states)) != len(states):
            return ["Expected distinct supported assessment decisions"]
        return []

    def states(self) -> list[str]:
        return self.settings()["states"]


ticket_required_states = TicketRequirements("ticket_required_states")
