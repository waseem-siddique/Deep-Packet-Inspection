import sys

import pytest

import main


class FakeEngine:
    instances = []

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.started = False
        self.closed = False
        self.__class__.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def reset_fake_engine():
    FakeEngine.instances = []


def test_offline_capture_does_not_inherit_interface_environment(monkeypatch):
    monkeypatch.setattr(main, "DPIEngine", FakeEngine)
    monkeypatch.setenv("DPI_INTERFACE", "eth0")
    monkeypatch.setattr(sys, "argv", ["dpi", "--no-banner", "-r", "capture.pcap"])
    main.main()
    engine = FakeEngine.instances[0]
    assert engine.pcap_file == "capture.pcap"
    assert engine.interface is None
    assert engine.started and engine.closed


def test_interface_environment_is_a_live_capture_fallback(monkeypatch):
    monkeypatch.setattr(main, "DPIEngine", FakeEngine)
    monkeypatch.setenv("DPI_INTERFACE", "eth0")
    monkeypatch.setattr(sys, "argv", ["dpi", "--no-banner"])
    main.main()
    assert FakeEngine.instances[0].interface == "eth0"


def test_interface_and_pcap_are_mutually_exclusive(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["dpi", "-i", "eth0", "-r", "capture.pcap"])
    with pytest.raises(SystemExit):
        main.main()
