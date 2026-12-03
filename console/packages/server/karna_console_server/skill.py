"""The Karna skill bundled with the console: the overview that goes into the
assistant's system prompt and the reference files its read_skill tool reads."""
from __future__ import annotations

import os

from karna_console_core.assistant_tools import SKILL_REFERENCES


class SkillDirectory:
    def __init__(self, directory: str):
        self.directory = directory

    def read(self, name: str) -> str:
        if name not in SKILL_REFERENCES:
            raise ValueError("unknown skill reference")
        with open(os.path.join(self.directory, "reference", f"{name}.md"), encoding="utf-8") as fh:
            return fh.read()[:40_000]

    def overview(self) -> str:
        """SKILL.md without its front matter, for the system prompt; empty when the
        skill is not bundled (the assistant then works without it)."""
        try:
            with open(os.path.join(self.directory, "SKILL.md"), encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            return ""
        if text.startswith("---"):
            end = text.find("\n---", 3)
            if end >= 0:
                text = text[end + 4:]
        return text.strip()[:12_000]
