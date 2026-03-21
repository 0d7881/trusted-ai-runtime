from __future__ import annotations

import pytest

from backend.tests.support.tee_engine import clear_fake_client_probe_cache


@pytest.fixture(autouse=True)
def _clear_fake_client_probe_cache() -> None:
    clear_fake_client_probe_cache()
