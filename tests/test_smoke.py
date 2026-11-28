"""Smoke test for the skeleton: packages must be importable."""

import ownapps
import ownapps.domain
import ownapps.infra
import ownapps.services
import ownapps.web
import ownapps_worker


def test_packages_importable() -> None:
    assert ownapps.__doc__
    assert ownapps.domain.__doc__
    assert ownapps.services.__doc__
    assert ownapps.infra.__doc__
    assert ownapps.web.__doc__
    assert ownapps_worker.__doc__
