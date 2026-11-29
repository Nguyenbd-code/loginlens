"""Map each detection rule to MITRE ATT&CK techniques.

ATT&CK is the standard catalog of attacker behavior, so tagging alerts with
technique IDs lets them line up with other security tools and reports.
IDs and names checked against attack.mitre.org (Enterprise) in Nov 2026.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str  # the tactic that applies to this kind of alert

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "tactic": self.tactic, "url": self.url}


PASSWORD_GUESSING = Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access")
PASSWORD_SPRAYING = Technique("T1110.003", "Brute Force: Password Spraying", "Credential Access")
LOCAL_ACCOUNTS = Technique("T1078.003", "Valid Accounts: Local Accounts", "Initial Access")

# keyed by rule name (the constants in detect.py)
TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "brute_force": (PASSWORD_GUESSING,),
    "password_spray": (PASSWORD_SPRAYING,),
    # guessed their way in, then logged in with a real account
    "success_after_failures": (PASSWORD_GUESSING, LOCAL_ACCOUNTS),
}


def techniques_for(rule: str) -> tuple[Technique, ...]:
    return TECHNIQUES.get(rule, ())
