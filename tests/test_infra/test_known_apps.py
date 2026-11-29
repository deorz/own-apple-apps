"""Known apps registry lookups."""

from ownapps.infra.known_apps import KNOWN_APPS, get_known_app


def test_known_app_found() -> None:
    app = get_known_app(492224193)
    assert app is not None
    assert app['title'] == 'СберБанк Онлайн'
    assert app['id'] == 492224193


def test_unknown_id_returns_none() -> None:
    assert get_known_app(1) is None


def test_non_int_returns_none() -> None:
    assert get_known_app('492224193') is None
    assert get_known_app(492224193.0) is None


def test_ids_unique() -> None:
    ids = [app['id'] for app in KNOWN_APPS]
    assert len(ids) == len(set(ids))
