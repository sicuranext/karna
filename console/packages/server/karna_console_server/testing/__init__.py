"""Tools for testing an edition built on the shared server.

- fakes: a fake Kong Admin API and a scripted OpenAI-compatible model, both
  real HTTP servers on loopback that record what the console sends them.
- doubles: in-memory implementations of the Deps interfaces.
- conformance: test cases an edition runs against its own implementations
  (for instance EventSourceContract, which checks that a source applies the
  scope and computes the same statistics as the reference).
- testclient_available(): False where starlette's TestClient cannot run.
"""
from __future__ import annotations


def testclient_available() -> bool:
    """Whether starlette's TestClient works with the installed httpx."""
    try:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        TestClient(FastAPI()).close()
        return True
    except Exception:
        return False
