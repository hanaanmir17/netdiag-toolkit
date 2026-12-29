"""A traceroute that hits the time limit should keep the hops it found."""

import subprocess

import pytest

from app import create_app, network_ops

PARTIAL = " 1  192.168.1.1  1.234 ms\n 2  *\n 3  10.0.0.1  8.500 ms\n"


def _time_out(monkeypatch, stdout):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=stdout)

    monkeypatch.setattr(network_ops.subprocess, "run", fake_run)


# subprocess hands back bytes here on some platforms, even with text=True.
@pytest.mark.parametrize("stdout", [PARTIAL, PARTIAL.encode()])
def test_partial_hops_are_kept(monkeypatch, stdout):
    _time_out(monkeypatch, stdout)
    result = network_ops.run_traceroute("example.com", timeout=30)
    assert [hop.hop for hop in result.hops] == [1, 2, 3]
    assert result.success is True
    assert result.error is None
    assert "30 seconds" in result.warning


@pytest.mark.parametrize("stdout", [None, b""])
def test_timeout_without_hops_is_an_error(monkeypatch, stdout):
    _time_out(monkeypatch, stdout)
    result = network_ops.run_traceroute("example.com", timeout=30)
    assert result.success is False
    assert "timed out" in result.error


def test_api_returns_partial_hops_with_the_warning(monkeypatch):
    _time_out(monkeypatch, PARTIAL)
    body = create_app().test_client().post("/api/traceroute", json={"target": "example.com"}).get_json()
    assert body["ok"] is True
    assert len(body["hops"]) == 3
    assert "30 seconds" in body["warning"]
