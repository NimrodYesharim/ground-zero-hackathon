"""Splunk health: a red that is only resource usage (IO wait under emulation) still accepts data."""
from groundzero.splunk import client


def _details(**features):
    return {"health": "red", "features": {k: {"health": v, "features": {}} for k, v in features.items()}}


def test_red_only_on_resource_usage_still_accepts_data():
    assert client.only_resource_red(_details(**{"Resource Usage": "red", "Data Forwarding": "green", "Index Processor": "green"}))


def test_red_on_anything_else_does_not():
    assert not client.only_resource_red(_details(**{"Resource Usage": "red", "Index Processor": "red"}))
    assert not client.only_resource_red(_details(**{"Index Processor": "red"}))
    assert not client.only_resource_red({})
