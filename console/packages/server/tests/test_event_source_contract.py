"""The reference EventSource passes the contract every edition's source must pass."""
import unittest

from karna_console_server.testing.conformance import EventSourceContract
from karna_console_server.testing.doubles import MemoryEvents


class MemoryEventsContract(EventSourceContract, unittest.TestCase):
    def make_source(self, events):
        return MemoryEvents(events)


if __name__ == "__main__":
    unittest.main()
