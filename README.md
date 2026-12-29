<p align="center">
  <img src="img/logo.png" alt="firc" width="180"/>
</p>

<p align="center">
  <strong>firc отправляет выбранные сайты через нужный интерфейс роутера Keenetic.<br/>По доменам, а не по адресам.</strong>
</p>

<p align="center">
  <a href="#установка"><strong>Установка</strong></a> ·
  <a href="#сравнение">Сравнение</a> ·
  <a href="https://firc.hoaxisr.ru">Документация</a> ·
  <a href="https://github.com/hoaxisr/firc/releases">Релизы</a>
</p>

## Как это работает

<p align="center"><picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="img/how-phone-dark.svg"/>
  <source media="(max-width: 600px)" srcset="img/how-phone.svg"/>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-dark.svg"/>
  <img src="img/how.svg" alt="Обычная маршрутизация по адресам направляет в туннель оба сайта на общем адресе. firc выдаёт домену из правил свой адрес, и в туннель уходит только он." width="860"/>
</picture></p>

firc выдаёт домену из правил собственный адрес, по нему узнаёт соединение и отправляет в нужный интерфейс: VPN, туннель или второго провайдера. Настоящий адрес сайта роутер подставляет сам.

## Возможности

<p align="center"><picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="img/features-phone-dark.svg"/>
  <source media="(max-width: 600px)" srcset="img/features-phone.svg"/>
  <source media="(prefers-color-scheme: dark)" srcset="img/features-dark.svg"/>
  <img src="img/features.svg" alt="Маршрутизация по доменам, подсети и порты, большие списки, туннели VLESS и Hysteria2, десинк без сервера, запасной интерфейс, выбор устройств, журнал соединений, защита от утечек, блокировка рекламы, DNS для каждой группы, свои ответы DNS" width="860"/>
</picture></p>

**Группы: какие сайты куда направляются**

<p align="center"><picture>
  <source media="(max-width: 600px)" srcset="img/ui-groups-phone.png"/>
  <img src="img/ui-groups.png" alt="Список групп: YouTube, ChatGPT, Telegram и Instagram, у каждой свой интерфейс и правила; группа «Реклама» блокирует домены" width="860"/>
</picture></p>

**Соединения: кто, через что и с какой скоростью**

<p align="center"><picture>
  <source media="(max-width: 600px)" srcset="img/ui-connections-phone.png"/>
  <img src="img/ui-connections.png" alt="Схема скорости: устройство, группа, выход" width="860"/>
</picture></p>

**Туннели VLESS, Hysteria2 и десинк без сторонних программ**

<p align="center"><picture>
  <source media="(max-width: 600px)" srcset="img/ui-tunnels-phone.png"/>
  <img src="img/ui-tunnels.png" alt="Список туннелей со скоростью и группами" width="860"/>
</picture></p>

## Сравнение

firc 0.11.0, [mt-c](https://github.com/dan0102dan/mt-c) 0.9.4 и оригинальный [MagiTrickle](https://magitrickle.dev) 0.9.4 на одном роутере.

<p align="center"><picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="img/benchmark-phone-dark.svg"/>
  <source media="(max-width: 600px)" srcset="img/benchmark-phone.svg"/>
  <source media="(prefers-color-scheme: dark)" srcset="img/benchmark-dark.svg"/>
  <img src="img/benchmark.svg" alt="Загрузка списка на 100 000 доменов, память, запуск, возврат правил, ответы DNS и память на 1 000 правил: оригинал, mt-c и firc" width="860"/>
</picture></p>

firc быстрее всех загружает большие списки, отвечает на запросы DNS и возвращает правила после прошивки. Меньше всего памяти на обычном числе правил занимает mt-c, и запускается с ними он тоже быстрее. Скорость самого трафика не сравнивали.

Keenetic KN-1810, 29 декабря 2026. [Полные таблицы, методика и сырые данные](docs/benchmarks/2026-12-29/README.md).

## Установка

Нужен Keenetic с [Entware](https://help.keenetic.com/hc/ru/articles/360021214160). Подключитесь к нему по SSH и выполните:

```shell
mkdir -p /opt/etc/opkg
grep -qs repo.hoaxisr.ru /opt/etc/opkg.conf /opt/etc/opkg/*.conf ||
  echo "src/gz hoaxisr http://repo.hoaxisr.ru/$(opkg print-architecture | awk '$2 ~ /_kn$/ {sub(/_kn$/, "", $2); sub(/-/, "-k", $2); print $2; exit}')" > /opt/etc/opkg/hoaxisr.conf
opkg update && opkg install firc
```

Откройте `http://адрес-роутера:666` и войдите с логином `root` и паролем Entware. Дальше поможет [быстрый старт](https://firc.hoaxisr.ru/quickstart/).

Обновление: `opkg update && opkg upgrade firc` или кнопка в веб-интерфейсе.

<details>
<summary>Установка из файла</summary>

| Роутер | Пакет |
|---|---|
| Keenetic, aarch64 | `firc_<версия>-<ревизия>_entware_aarch64-3.10_kn.ipk` |
| Keenetic, mipsel | `firc_<версия>-<ревизия>_entware_mipsel-3.4_kn.ipk` |
| Keenetic, mips (big-endian) | `firc_<версия>-<ревизия>_entware_mips-3.4_kn.ipk` |

```shell
curl -L -O https://github.com/hoaxisr/firc/releases/download/<версия>/firc_<версия>-<ревизия>_entware_<таргет>.ipk
opkg install ./firc_<версия>-<ревизия>_entware_<таргет>.ipk
```

`-L` обязателен: без него `curl` сохранит пустой файл, а `opkg` ответит `Malformed package file`.

</details>

<details>
<summary>Сколько нужно места и памяти</summary>

- Накопитель: firc занимает около 6,4 МБ. С нуля, вместе с `curl` и OpenSSL, около 15 МБ. Самообновлению нужно ещё около 2,8 МБ.
- Память демона: около 9 МБ на 1 000 правил и около 22 МБ при 300 000 правил в списках. Пока такой список обновляется, до 43 МБ. Каждый туннель занимает память отдельно.

</details>

<details>
<summary>Отключение и работа вместе с другими программами</summary>

- Файл `/opt/etc/firc/disabled` запрещает автозапуск и самообновление.
- `fircd --release` убирает правила firc и сохраняет настройки, это нужно перед запуском другой программы маршрутизации: [docs/release.md](docs/release.md).
- `--ready-fd` сообщает внешней программе, что firc запустился: [docs/ready-fd.md](docs/ready-fd.md).

</details>

<details>
<summary>Особенности</summary>

- `traceroute` до домена из правил показывает выданный адрес на каждом шаге.
- Обратный запрос (PTR) к выданному адресу возвращает домен.
- OpenWrt не поддерживается.

</details>

## Ссылки

[Документация](https://firc.hoaxisr.ru) · [Лимиты](docs/limits.md) · [HTTP API](docs/swagger.yaml) · [Сборка](BUILDING.md) · [Как помочь](CONTRIBUTING.md) · [Сообщить об ошибке](https://github.com/hoaxisr/firc/issues)

firc продолжает форк [MagiTrickle](https://magitrickle.dev), который [dan0102dan](https://github.com/dan0102dan) переписал на C. Маршрутизация здесь устроена иначе, общим остаётся в основном вид веб-интерфейса.

## Лицензия

GPL-3.0-or-later, см. [LICENSE](LICENSE).

Шесть файлов клиента Hysteria2 адаптированы из [steer](https://github.com/splify2/steer) (ревизия 70d11eb, GPL-3.0) и изменены: `quic.c`, `quic.h`, `qcssl.c`, `qcssl.h` в `src/tunvless/src/proto/quic/` и `hy2conn.c`, `hy2conn.h` в `src/tunvless/src/proto/hysteria2/`. Об этом говорит первая строка каждого из них.

QUIC в tunvless — библиотека [ngtcp2](https://github.com/ngtcp2/ngtcp2) под лицензией MIT, Copyright (c) 2016 ngtcp2 contributors; её исходники скачиваются при сборке.

Так же при сборке скачиваются и входят в tunvless: wolfSSL (GPL-3.0), zlib (лицензия zlib, Copyright (C) 1995-2026 Jean-loup Gailly and Mark Adler), brotli (MIT, Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors) и zstd (BSD, Copyright (c) Meta Platforms, Inc. and affiliates).
