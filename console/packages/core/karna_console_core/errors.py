"""Errors raised by the console's pure logic.

`ConsoleError` carries the HTTP status and message an edition's server
returns for it; core never imports a web framework. `ToolError` is a tool
call the console refused or could not run: its text is told to the model."""
from __future__ import annotations


class ConsoleError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class ToolError(Exception):
    """A tool call the console refused or could not run; told to the model."""
