"""Public App Store metadata for selection hints; not an account inventory."""

from typing import Final, TypedDict


class KnownApp(TypedDict):
    id: int
    title: str
    category: str
    aliases: tuple[str, ...]


KNOWN_APPS: Final[tuple[KnownApp, ...]] = (
    {
        'id': 492224193,
        'title': 'СберБанк Онлайн',
        'category': 'Банки и финансы',
        'aliases': ('Сбер', 'Сбербанк', 'Sber', 'Sberbank', 'Салют'),
    },
    {
        'id': 6443619924,
        'title': 'СБОЛ',
        'category': 'Банки и финансы',
        'aliases': ('Сбер', 'Сбербанк', 'СБOЛ', 'SBOL', 'СБОЛ 2022'),
    },
    {
        'id': 6473541769,
        'title': 'Учёт Онлайн',
        'category': 'Банки и финансы',
        'aliases': ('Сбер', 'Сбербанк', 'Учет Онлайн', 'Accounting Online', 'Uchet Online'),
    },
    {
        'id': 6499320220,
        'title': 'Бюджет Онлайн',
        'category': 'Банки и финансы',
        'aliases': ('Сбер', 'Сбербанк', 'Budget Online', 'Budget Online — in your pocket'),
    },
    {
        'id': 1535767566,
        'title': 'ЮMoney',
        'category': 'Банки и финансы',
        'aliases': ('Юмани', 'YooMoney', 'ЮМoney', 'Яндекс Деньги'),
    },
    {
        'id': 417281773,
        'title': 'Авито',
        'category': 'Покупки и доставка',
        'aliases': ('Avito', 'Объявления', 'Авито: товары, мебель для дома'),
    },
    {
        'id': 6505025679,
        'title': 'Купер',
        'category': 'Покупки и доставка',
        'aliases': ('Kuper', 'Доставка продуктов', 'СберМаркет'),
    },
    {
        'id': 1166642457,
        'title': 'СберМаркет',
        'category': 'Покупки и доставка',
        'aliases': ('Купер', 'SberMarket', 'Instamart', 'Доставка продуктов'),
    },
    {
        'id': 570400364,
        'title': 'Еаптека',
        'category': 'Покупки и доставка',
        'aliases': ('ЕАПТЕКА', 'Сбер Еаптека', 'Eapteka', 'Аптека'),
    },
    {
        'id': 1195015982,
        'title': 'РЖД Пассажирам',
        'category': 'Транспорт',
        'aliases': ('РЖД', 'RZD', 'Билеты на поезд', 'РЖД Пассажирам: билеты; вокзал'),
    },
    {
        'id': 963153237,
        'title': 'Яндекс Заправки',
        'category': 'Транспорт',
        'aliases': ('Yandex Zapravki', 'Заправки', 'АЗС', 'Runner'),
    },
    {
        'id': 1035253732,
        'title': 'АЗС Роснефть',
        'category': 'Транспорт',
        'aliases': ('Роснефть', 'Rosneft', 'АЗС', 'Заправки'),
    },
    {
        'id': 959900548,
        'title': 'АЗС ЛУКОЙЛ',
        'category': 'Транспорт',
        'aliases': ('Лукойл', 'Lukoil', 'АЗС', 'Заправки'),
    },
    {
        'id': 6739530834,
        'title': 'MAX',
        'category': 'Общение',
        'aliases': ('МАКС', 'Макс', 'Мессенджер', 'MAX: messenger, calls'),
    },
    {
        'id': 564177498,
        'title': 'ВКонтакте',
        'category': 'Общение',
        'aliases': ('ВК', 'VK', 'VKontakte', 'VK: social network, messenger'),
    },
    {
        'id': 511310430,
        'title': 'Почта Mail',
        'category': 'Общение',
        'aliases': ('Mail.ru', 'Почта Mail.ru', 'Майл', 'Электронная почта'),
    },
    {
        'id': 6447614666,
        'title': 'VK Видео',
        'category': 'Видео',
        'aliases': ('ВК Видео', 'VK Video', 'Фильмы', 'VK Видео: фильмы и мультфильмы'),
    },
    {
        'id': 966511294,
        'title': 'RUTUBE',
        'category': 'Видео',
        'aliases': ('Рутуб', 'RuTube', 'RUTUBE: видео, шоу, трансляции'),
    },
)


def get_known_app(value: object) -> dict[str, object] | None:
    """Optional label for an already parsed ID; unknown manual IDs remain valid.

    Boundary function: called from Jinja filters with arbitrary values, so the
    runtime guard rejects everything that is not exactly an int (including bools).
    """
    if type(value) is not int:
        return None
    entry = next((app for app in KNOWN_APPS if app['id'] == value), None)
    return dict(entry) if entry is not None else None
