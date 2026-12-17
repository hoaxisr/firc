# Desync2 PR-1 — отчёт о реализации

**Ветка:** `desync2/pr-1-strategy-registry`  
**Базовый commit:** `35b939840e8fd603d0f5b5aadd01d72fd989c6bb` (`origin/main`, актуальный upstream/main)  
**Worktree:** `/Users/damistic/Projects/Firc by hoaxisr/wt-desync2-pr1`  
**PR-0:** ветка `desync2/pr-0-baseline` / `853580bad1aec987f9f3e1036bc49021eb0d8ee7` не изменялась и не
вливалась в эту ветку. Ни один файл/фикстура PR-0 не тронут.

PR-1 реализует только слой формата, строгой проверки, идентичности, каталога, IR и
версионируемого snapshot-контракта в `src/backend-c`. Runtime-интеграции, API, UI,
сетевых операций, обучателя, политики и миграции памяти здесь нет. `tunvless` не
линкует cJSON, новые файлы стратегий или компилятор.

---

## 1. Что реализовано

### 1.1 Внешний JSON-формат Desync2 (`firc.strategy/v1`)

Документ — строгий JSON-объект с обязательными полями:

```json
{
  "format": "firc.strategy/v1",
  "engine": "desync2",
  "metadata": {
    "name": "обязательное непустое имя",
    "description": "опционально, по умолчанию пусто",
    "tags": ["опционально", "до 16 тегов"]
  },
  "assets": {
    "local_name": "hex:0102..." // или "base64:..."
  },
  "definition": {
    "schema": "desync2/v1",
    "profiles": [
      {
        "network": "tcp",
        "ports": ["443", "8000-8100"],
        "payload": ["tls_client_hello", "http_req"],
        "stages": [
          {"kind": "tlsrec", "pos": "1,midsld"},
          {"kind": "fake", "blob": "local_name", "delay": 5, "repeats": 2},
          {"kind": "multisplit", "pos": "sni+1,2,midsld", "seqovl": 2,
           "seqovl_pattern": "local_name", "nodrop": true}
        ]
      }
    ]
  }
}
```

Закрытые наборы ключей на каждом уровне; любые `auto_tune`, `adaptive`, `preset`,
`candidates`, `quic_fallback`, неизвестные поля, `null`, неверные типы и регистр
ключей отвергаются. Профили: 1..32; `network` v1 — только `tcp`; стадии 1..16;
`ports` 1..64 диапазонов; `payload` 1..4 из `all`, `tls_client_hello`, `http_req`,
`unknown`; позиции 1..16.

MVP-операции и допустимые модификаторы:

| Операция | Обязательное | Необязательные поля |
| --- | --- | --- |
| `split` | `pos`; обязана быть последней стадией | `delay` (0..10000 мс) |
| `tlsrec` | `pos`; обязана быть первой стадией | — |
| `fake` | `blob` | `delay`, `repeats` (0..16, 0 нормализуется в 1), `tcp_seq`, `tcp_ts`, `tcp_md5` |
| `multisplit`, `multidisorder` | `pos` | `delay`, `repeats`, `tcp_seq`, `tcp_ts`, `tcp_md5`, `blob`, `nodrop`, `seqovl` (0..65535), `seqovl_pattern` (только при `seqovl > 0`) |

`tcp_seq`/`tcp_ts` — точные int32 (`-2147483648..2147483647`), проверяются на double
без насыщения и без округления. Ассеты самодостаточны: только `hex:` или строгий
канонический `base64:`; пути запрещены. Лимит одного ассета 60000 байт, суммарно не
более 131072 байт, до 64 ассетов, документ не более 256 KiB.

Строгая обвязка над существующим cJSON:

- до разбора: лимит длины, копия с NUL, запрет встроенных NUL, BOM, невалидного UTF-8,
  глубины >32, комментариев, raw control-символов, дробных/экспонентных/ведущих нулей и
  `-0` в числовых лексемах, а также escaped NUL (`\u0000`) в любых строках/ключах;
- разбор `cJSON_ParseWithLengthOpts` с полным потреблением входа и запретом trailing data;
- схемный обход DOM: все элементы объектов проверяются на дубликаты (включая
  эквивалентные escaped-ключи), точный case-sensitive набор ключей, типы, `null`,
  UTF-8, control-символы и целые без `valueint`-насыщения;
- бинарный формат и ассеты переносятся в типизированную модель; канонизация и ID
  считаются по модели, а не по форматированию cJSON.

### 1.2 Канонизация и content-addressed ID

**D2 ID** = `"d2:" + SHA-256(canonical)`.

Канонические байты — детерминированная big-endian-сериализация семантической модели:
домен `firc.desync2.canonical/v1`, протокол, профили, отсортированные/слитые порты,
каноническая маска payload, стадии с подставленными дефолтами, нормализованные
`repeats` (0→1), отсортированные уникальные позиции (`host`→`sni`), байты
`tcp_seq`/`tcp_ts`, а ссылки на ассеты заменены на `(длина, SHA-256(bytes))`. В ID не
входят `metadata`, имена/пути файлов, локальные имена ассетов, порядок неиспользуемых
ассетов и форматирование JSON. Изменение байтов ассета или операции меняет ID;
переименование/переформатирование — нет.

**D1 ID** = `"d1:" + SHA-256(fingerprint)`.

Fingerprint строится на этапе сборки из реальных `dsy_golden()`/`dsy_qgolden()` и
`dsyblob.c`:

- TCP: домен `firc.desync1/v1/tcp`, число стадий и для каждой стадии kind, семантика
  blob (`none` / фиксированные байты с длиной и SHA-256 / `reasm_data`), `sni`, `pos`,
  `host`, `tcp_seq`, `tcp_ts`, `tcp_md5`, `nodrop`, `seqovl`, нормализованный `repeats`
  (0→1). Номер слота, имя и группировочный `family` не входят.
- QUIC: домен `firc.desync1/v1/quic`, fake-режим, `fake_ttl`, `repeats`, `out_range`,
  `resize`, `split`, `order`. `id`/номер слота не входит.
- No-op слот 0: отдельный домен `firc.desync1/v1/noop` + protocol bit (TCP/QUIC);
  слот/имя не входят.

Golden-примеры (проверяются тестами и обязаны совпадать на всех архитектурах):

- D2 split: `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd`
- D2 complex (tlsrec+fake+multidisorder, ассеты, порты, payload):
  `d2:c6ed9109ad81b54cb223981db265c8ea1ea95b9eb5c30ab2aeeb136479baa063`
- D1 TCP no-op: `d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b`
- D1 TCP #1: `d1:586e3cfb42982b159ef50bd88e58aeb883fc64f05f5cb0ecfd04277dfad866cc`
- D1 TCP #45: `d1:77b5d1257d06a0609f09aecfcb4707d0c4be1c265ae7c308d4264a6df7f07477`
- D1 QUIC no-op: `d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227`
- D1 QUIC #1: `d1:6650ce7d09e0567b4155a16ce7e3283282d04c9dd46f481233a34aac66bdb580`
- D1 QUIC #24: `d1:abde0cc1c2bd9611fdfece17c41a1f2759e0735a291f853f16ccc9323cf27253`

### 1.3 D1-дескрипторы

`tools/gen_d1_descriptors.c` вызывается `HOSTCC` на этапе сборки и читает существующие
`dsygolden.c`, `dsyqgold.c`, `dsyblob.c` (через `dsyhello.c`); таблица генерируется в
`$(BUILDDIR)/gen/d1_descriptors.c` и компилируется в `fircd`. В таблице только
`{protocols, slot, digest[32]}` — никаких D1-стадий/blob-ов/строк профилей в `fircd`
нет. Таблица содержит **71 дескриптор**:

- TCP: no-op слот `0` + стратегии `1..45` (46);
- QUIC: no-op слот `0` + стратегии `1..24` (25).

Имена отображаются как `None (TCP)`, `None (QUIC)`, `Golden #N`, `QUIC #N`.
Соответствие исходникам проверяется в CI: `tests/unit/desync1-descriptors.golden.txt`
содержит 71 ожидаемую строку `proto slot digest`; unit-тест
`test_strategy_catalog.c` сравнивает с ней всю сгенерированную таблицу. Манифест —
тестовая фикстура, не источник каталога. Перегенерация после осознанного изменения D1:
`src/backend-c/build/host/gen/gen_d1_descriptors --manifest > src/backend-c/tests/unit/desync1-descriptors.golden.txt`.

### 1.4 Единый каталог D1/D2

Каталог — read-only, immutable-снимок, отсортированный строго по ID; вставка не зависит
от порядка файлов. Запись содержит `id`, `id_digest`, `engine`, `source`, `protocols`,
`valid`, `compatible`, `unavailable_reason`, `name`, `description`, `tags`, `handle`.

- D1 handle: `const firc_d1_descriptor_t *` (статическая сгенерированная таблица);
  `slot` 0..45/0..24.
- D2 handle: `const firc_d2_strategy_t *` (владеет каталог).
- Невалидный D2-документ в каталог не добавляется, D1-записи не затрагивает.
- Дубликат идентичного D2 ID — `FIRC_ERR_EXIST`; коллизия/повреждение целостности —
  `FIRC_ERR_PROTO`; при ошибке владение `strategy` остаётся у вызывающего.
- Протоколы разделены явно: `FIRC_PROTO_TCP` (TCP-транспорт), `FIRC_PROTO_UDP`
  (обычный UDP-транспорт, будущие D2 UDP-профили), `FIRC_PROTO_QUIC` (применимость
  только к QUIC Initial). D1 QUIC имеет только `FIRC_PROTO_QUIC`, не `FIRC_PROTO_UDP`;
  `firc_strategy_protocol_covers()` не выводит один бит из другого.

### 1.5 Типизированный IR

Публичный pointer-free заголовок `firc/strategy_ir.h` (без cJSON) описывает
фиксированные структуры, enum-константы, лимиты и wire-кодек:

- `firc_d2_ir_t`: ABI version, schema version, protocols, `id_digest[32]`, таблица
  ассетов (`offset`, `len`, `sha256[32]`), массив профилей (до 32), массив стадий (до
  16 в профиле), позиции (до 16), пул байтов ассетов (до 131072).
- Операции: `FIRC_D2_OP_SPLIT/TLSREC/FAKE/MULTISPLIT/MULTIDISORDER`.
- Позиции: `NUM`, `SNI`, `MIDSLD`, `SNIEXT`, `ENDHOST`, `EXTLEN` (SNI/HOST
  нормализованы в `SNI`).
- Профиль: network (v1 TCP), `payload_mask`, слитые порты, стадии.
- Стадия: kind, flags (`NODROP`, `TCP_MD5`), repeats 1..16, delay_ms, seqovl,
  tcp_seq/tcp_ts, индексы blob/pattern ассетов (-1 если нет), позиции.
- Wire-формат IR: заголовок 92 байта (`"FIRCIR01"`, ABI, schema, total_len,
  protocols, counts, `asset_data_len`, `id_digest`, SHA-256 тела) + тело явным
  little-endian: таблица ассетов, профили/стадии/позиции, сырые байты ассетов.
  Никакого `memcpy(struct)` и зависимости от размера `int`/endianness/выравнивания.
- `firc_d2_ir_validate()` проверяет все поля, лимиты, порядок/уникальность позиций,
  слитость/непересечение портов, ограничения операций, ссылки на ассеты, SHA-256
  каждого ассета и непрерывность пула.
- `firc_d2_ir_canonicalize()` считает семантический canonical digest независимо от
  ABI-версии IR и snapshot; это тот же digest, что в `d2:` ID.
- `firc_d2_ir_encode()`/`decode()` — детерминированный LE-кодек с проверкой тела,
  ABI/schema, полного потребления и повторной валидацией; ошибка целостности — `PROTO`,
  структурная/форматная — `INVAL`, превышение — `LIMIT`.
- Максимальный размер одного IR — 256 KiB (`FIRC_D2_IR_MAX_BYTES`).

### 1.6 Версионируемый snapshot-контракт

Публичный заголовок `firc/strategy_snapshot.h` фиксирует бинарный контракт передачи
каталога и IR из `fircd` в `tunvless`; транспорт остаётся PR-2/PR-4. Реализованы
encode/decode/validate в `src/strategy/snapshot.c`.

Заголовок 56 байт (little-endian): magic `"FIRCSN01"`, `u16 snapshot ABI version (=1)`,
`u16 flags (=0)`, `u32 total_len`, `u32 entry_count`, `u32 d2_count`, SHA-256 тела.
Тело — записи строго по возрастанию ID: source/engine/valid/compatible, protocols,
id (len=67) + id_digest, unavailable_reason, name, description, tags, затем D1 handle
(`u8 d1_protocols`, `u8 d1_slot`) либо D2 (`u32 canonical_len + bytes`,
`u32 ir_len + encoded IR`). Decode проверяет magic/ABI/flags/длины/hash, сортировку,
UTF-8/control/NUL, соответствие ID и digest, для D1 — что дескриптор существует во
встроенной таблице, для D2 — `canonical` SHA-256, IR decode/re-validate, совпадение
IR с canonical и protocol/id digest.

**Три независимых версии/идентичности:**

1. `id` (`d1:`/`d2:` + SHA-256 semantics) — постоянный ключ конфигурации и статистики
   политики; не зависит от ABI и упаковки.
2. `IR schema version` — семантика схемы IR.
3. `snapshot ABI` и `IR wire ABI` — только упаковка/транспорт. Переупаковка IR без
   изменения поведения не должна менять `id`/`id_digest` и уничтожать статистику.

Жёсткие структурные лимиты:

- D1-записей: 71; внешних D2-документов: 32; всего записей: 103;
- один D2 JSON: 256 KiB; один IR: 256 KiB; canonical definition: 256 KiB;
- суммарный учитываемый размер каталога и snapshot: 2 MiB
  (`FIRC_STRATEGY_CATALOG_MAX_BYTES` / `FIRC_STRATEGY_SNAPSHOT_MAX_BYTES`);
- ассеты: 60 000 байт на ассет, 131 072 байт суммарно на документ, до 64 ассетов.

### 1.7 Provenance и лицензии

Зафиксировано в `docs/desync2/PR-1-PROVENANCE.md`: весь C-код PR-1 написан независимо
для FIRC (GPLv3). Никакие исходники, blob-ы, пресеты или тестовые векторы awgm-box,
sing-box, Flowseal/Zapret не копировались; семантика операций и лимиты основаны на
плане/аудите. D1-дескрипторы строятся из существующих GPLv3-исходников FIRC. Новых
зависимостей нет; cJSON уже используется `fircd`, в `tunvless` не линкуется.

---

## 2. Публичные интерфейсы для следующих PR

### 2.1 Для PR-2/3 (каталог, API, режимы туннеля)

Заголовок: `src/backend-c/include/firc/strategy.h` (не тянет cJSON в вызывающих).

```c
size_t firc_d1_builtin_count(void);
const firc_d1_descriptor_t *firc_d1_builtin_at(size_t index);
bool firc_strategy_protocol_covers(uint32_t strategy_protocols, uint32_t flow_protocol_bit);

firc_err_t firc_d2_strategy_compile(const char *body, size_t len,
                                    firc_d2_strategy_t **out,
                                    firc_strategy_error_t *err);
firc_err_t firc_d2_strategy_verify(const firc_d2_strategy_t *strategy,
                                   char *why, size_t why_cap);
void firc_d2_strategy_free(firc_d2_strategy_t *strategy);

firc_strategy_catalog_t *firc_strategy_catalog_new(void);
void firc_strategy_catalog_free(firc_strategy_catalog_t *catalog);
firc_err_t firc_strategy_catalog_add_builtin_d1(firc_strategy_catalog_t *catalog,
                                                firc_strategy_error_t *err);
firc_err_t firc_strategy_catalog_add_d2_json(firc_strategy_catalog_t *catalog,
                                             const char *body, size_t len,
                                             const char *source_name,
                                             firc_strategy_error_t *err);
firc_err_t firc_strategy_catalog_add_d2(firc_strategy_catalog_t *catalog,
                                        firc_d2_strategy_t *strategy,
                                        const char *source_name,
                                        firc_strategy_error_t *err);
size_t firc_strategy_catalog_count(const firc_strategy_catalog_t *catalog);
const firc_strategy_entry_t *firc_strategy_catalog_at(const firc_strategy_catalog_t *catalog,
                                                      size_t index);
const firc_strategy_entry_t *firc_strategy_catalog_find(const firc_strategy_catalog_t *catalog,
                                                        const char *id);
```

- Для запуска каталога PR-2 достаточно `catalog_new` → `add_builtin_d1` → для каждого
  внешнего JSON `add_d2_json(..., filename, &err)`; ошибки отдельных D2 не отменяют D1.
- Записи уже отсортированы по `id`; порядок обхода детерминирован. `valid/compatible`
  в PR-1 выставляются в `true` для принятых записей; `unavailable_reason` пуст.
  Runtime-совместимость/платформенные capability-гейты добавляются в PR-2/PR-4 без
  изменения формата записи.
- `handle` для D1 — `const firc_d1_descriptor_t *` (`protocols`, `slot`, `digest`);
  для D2 — `const firc_d2_strategy_t *`. Отдельного поля движка в конфиге нет: движок
  следует из валидной записи каталога по полному ID.
- D1 no-op записи присутствуют как полноценные кандидаты Auto и manual (slot 0 с
  раздельными ID для TCP/QUIC).
- `protocols`: не смешивать `FIRC_PROTO_QUIC` и `FIRC_PROTO_UDP`; для UI-строки
  «TCP/UDP» учитывать `desyncFallback` и точное покрытие `firc_strategy_protocol_covers`.
- Для ошибок используйте `firc_strategy_error_t { field, why }`; коды `INVAL`,
  `LIMIT`, `NOMEM`, `EXIST`, `PROTO` различают схему, лимит, дубликат и целостность.
- Snapshot не обязателен для API, но `firc_strategy_snapshot_encode()` можно
  использовать как версионируемый снимок при передаче в дочерний процесс (PR-4).

### 2.2 Для PR-4/5 (D2 executor, IR, snapshot transport)

```c
firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap);
firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir,
                                    uint8_t digest_out[32],
                                    uint8_t **canonical_out,
                                    size_t *canonical_len);
firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir,
                             uint8_t **out, size_t *out_len);
firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len,
                             firc_d2_ir_t *out, char *why, size_t why_cap);

firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         char *why, size_t why_cap);
firc_err_t firc_strategy_snapshot_decode(const uint8_t *data, size_t len,
                                         firc_snapshot_t *out,
                                         char *why, size_t why_cap);
void firc_snapshot_free(firc_snapshot_t *snapshot);
```

- `firc/strategy_ir.h` и `firc/strategy_snapshot.h` — чистые C11-заголовки без cJSON;
  IR не содержит указателей/путей/командных строк. `tunvless` должен повторно
  валидировать IR (`firc_d2_ir_validate`/`decode`) перед использованием.
- IR-семантика v1: один поток соответствует первому подходящему профилю по `network`
  (TCP), `ports` и `payload_mask`; `ports_count==0` — все порты; `payload_mask`:
  `ALL` или набор `TLS_CLIENT_HELLO`/`HTTP_REQ`/`UNKNOWN`. Порядок профилей и стадий
  сохраняется. `tlsrec` только первая стадия, `split` только последняя.
- `fake` требует `blob_asset >= 0`; `blob_asset` на `multisplit`/`multidisorder`
  означает fake-часть (аналогично D1/Zapret), при этом `NODROP` управляет остановкой
  цепочки; `seqovl` и `pattern_asset` — перекрытие/шаблон (по умолчанию нулевой байт
  при отсутствии pattern). `repeats` уже нормализован в 1..16, `delay_ms` 0..10000.
  Позиции — канонически отсортированы и уникальны; `sni` и `host` один токен.
- `firc_d2_ir_canonicalize()` считает семантический digest независимо от IR wire ABI.
  `firc_d2_ir_encode/decode()` — детерминированный little-endian формат; не передавать
  структуру IR как raw bytes между разными ABI/архитектурами.
- Snapshot: ABI `FIRC_STRATEGY_SNAPSHOT_ABI_VERSION=1`, заголовок 56 байт, записи
  отсортированы по ID. Декодер проверяет встроенные D1 дескрипторы и полную
  целостность D2; при несовпадении ABI/структуры возвращайте явную ошибку, не
  подменяйте стратегию. Транспорт/чтение файлов/control-канал остаются PR-2/PR-4.
- Для manual D2: используйте `firc_d2_strategy_t` из каталога/IR; поддерживаемые
  протоколы определяются по `protocols` (v1 только TCP). UDP/QUIC Desync2 в schema v1
  отсутствуют; D1 QUIC-слоты остаются отдельным движком.
- Ошибки исполнения/`not_applicable`/`local_error` и capability-пробы ядра в PR-1 не
  реализованы; IR лишь фиксирует необходимые поля и инварианты.

### 2.3 Для PR-6/7 (политика, память, общий learner)

- Стабильный `id` (`d1:`/`d2:` + SHA-256) — единственный ключ статистики/памяти
  политики. Не использовать slot, имя, путь файла или ABI-версию как ключ.
- D1-кандидаты: все 71 запись каталога, включая no-op slot 0 (TCP/QUIC), с
  `engine=desync1`, handle `firc_d1_descriptor_t` (protocols + legacy slot). D2-кандидаты:
  валидные внешние записи, `engine=desync2`, handle `firc_d2_strategy_t`; политика
  получает только дескрипторы/ID/IR-хэндл, не содержимое D1 blob-ов и не обязана знать
  JSON/cJSON.
- `firc_strategy_protocol_covers()` и бит `FIRC_PROTO_QUIC` отделяют QUIC-кандидатов от
  будущих UDP-кандидатов; не считать QUIC синонимом UDP.
- Snapshot/IR ABI можно менять/переупаковывать без смены `id`; это сохраняет
  накопленную статистику. ID, напротив, меняется при изменении операций/байтов ассетов.
- Лимиты каталога (32 внешних документа, 103 записи, 2 MiB) — жёсткие границы для
  загрузки/снимка; политика должна учитывать отсутствие D2-ID после удаления файла как
  отсутствие кандидата, не ломая D1.
- Импорт `.desync`, формат `.policy`, learner, анти-голодание новых кандидатов и
  lifecycle clear/downgrade не реализованы в PR-1; для них уже доступны стабильные ID
  и D1 slot-дескрипторы.

---

## 3. Изменения сборки, CI и потенциальные конфликты

- Изменён только `src/backend-c/Makefile`:
  - `HOSTCC ?= cc` и генератор `gen_d1_descriptors` (сборка из реальных D1-исходников);
  - новый `STRATEGY_SRCS` в `LIB_SRCS`/`LIB_OBJS`;
  - правило `fuzz_d2_strategy` и увеличенный `max_len` для него;
  - новые unit-тесты и fuzz автоматически подхватываются существующими wildcard
    (`TEST_SRCS`, `FUZZ_SRCS`), sanitize/ASan-цели тоже.
- `.github/workflows/check-c.yml` не изменялся; новый golden-тест и fuzz запускаются
  существующими шагами `make test`, `make sanitize`, `make fuzz` и mips-QEMU CI.
- PR-0 изменяет `.github/workflows/check-c.yml`, `src/tunvless/Makefile`,
  `docs/desync2/PR-0-BASELINE.md` и tunvless-тесты/фикстуры. Пересечения с PR-1 по
  изменённым файлам нет; ожидаемый merge-конфликт — отсутствует, если PR-0 не начнёт
  менять `src/backend-c/Makefile` (или новые `src/backend-c/src/strategy/*`). Новый
  `docs/desync2/PR-1-PROVENANCE.md` — отдельный файл, не конфликтует с PR-0-документом.
- `tunvless` не изменялся; cJSON/libyaml/компилятор в `tunvless` не линкуются.

---

## 4. Проверка и результаты

Локально (macOS, clang 21, cJSON 1.7.18 из исходников в temp-каталоге) собраны и
пройдены все новые unit-тесты с `-Wall -Wextra -Wpedantic -Wconversion -Wshadow
-Wformat=2 -Wundef -Wstrict-prototypes -Wmissing-prototypes -Werror`:

- `test_strategy_json` — 10 тестов, 213 assert-проверок:
  - golden D2 ID, строгая схема, все негативные cJSON-случаи (дубликаты, регистр,
    escaped NUL, invalid UTF-8, control, глубина, trailing data, числа/границы int32,
    `-0`, экспоненты/дроби, лимиты, ассеты/пути/base64/hex, коллизии/целостность);
- `test_strategy_ir` — 4 теста, 91 assert:
  - golden SHA-256/hex IR, roundtrip encode/decode, канонический digest = SHA-256
    canonical, мутационная проверка всех полей/инвариантов IR, отказ decode на bad
    magic/ABI/schema/length/body hash/структурных ошибках;
- `test_strategy_catalog` — 5 тестов, 4541 assert:
  - 71 D1 дескриптор (46 TCP + 25 QUIC, включая no-op 0), уникальность, golden ID,
    сверка с `desync1-descriptors.golden.txt`, объединённый каталог D1+D2, сортировка,
    дубликаты/коллизии/повреждения, лимит 32 D2-документов/103 записей, разделение
    UDP/QUIC;
- `test_strategy_snapshot` — 2 теста, 1362 assert:
  - header/snapshot roundtrip 73 записей (71 D1 + 2 D2), IR/canonical/metadata,
    детерминированность, отказ на bad magic/ABI/flags/length/hash/limits/tamper.

Дополнительно:

- ASan+UBSan+float-cast-overflow прогон всех четырёх тестов — pass;
- случайный ASan/UBSan fuzz-driver (20 000 мутированных входов) — pass;
- fuzz-цель `tests/fuzz/fuzz_d2_strategy.c` компилируется с `-Werror`; в CI она
  запускается существующим `make fuzz` (libFuzzer, ASan/UBSan); seed
  `tests/fuzz/seeds/fuzz_d2_strategy/minimal.json`;
- полный `make test` backend-c локально не запускался из-за отсутствия на macOS
  Linux-зависимостей (`libmnl`, `libyaml`, системный `libcjson`); целевые стратегические
  тесты собраны с реальным cJSON 1.7.18. В CI Ubuntu/mips-QEMU они входят в общий
  `make test`; endianness/ABI-независимость обеспечена явной byte-сериализацией и
  golden-проверками, которые выполняются и под big-endian MIPS.

## 5. Что сознательно не входит в PR-1

- runtime-интеграция D2/политики в `tunvless`, `desync2_dialer`, raw/TCP executor,
  capability-пробы ядра, fallback-маршрутизация потоков;
- API `/api/v1/strategies`, UI, загрузка/CRUD/watcher/hot-reload;
- обучатель, ranking, `.policy`, импорт `.desync`, миграция памяти;
- транспорт snapshot/файловый скан каталога в `fircd` (PR-2/PR-4);
- D2 UDP/QUIC и расширенные операции (`hostfakesplit`, `oob`, `disoob`, `tcpseg` и т.д.).

## 6. Соответствие замечаниям аудита

- **R-03:** D1-каталог включает no-op slot 0 отдельно для TCP и QUIC; всего 71
  дескриптор; единственный источник — существующие встроенные таблицы, генерация на
  сборке + golden-манифест в CI.
- **R-04:** канонический D1-отпечаток включает семантические параметры и байты/длину
  ассетов; slot/name/family исключены; D2 аналогично использует digest-ы ассетов.
- **R-06:** определён и реализован версионируемый бинарный snapshot-контракт; введены
  жёсткие лимиты документов/IR/каталога/snapshot; семантический ID отделён от
  транспортного ABI.
- **R-14:** UDP-транспорт и QUIC-применимость разделены отдельными битами и helper-ом;
  D1 QUIC не рекламируется как generic UDP.
- **R-18:** provenance и лицензирование зафиксированы в
  `docs/desync2/PR-1-PROVENANCE.md`; внешние исходники/векторы не копировались.

## 7. Финальный аудит перед публикацией

### 7.1 Архитектуры, endianness и ABI

- Добавлен standalone-тест `src/backend-c/tests/strategy_archmatch.c` без cJSON/POSIX
  зависимостей: SHA-256, D1 no-op и синтетический D1-отпечаток, golden D2 canonical
  digest, golden IR wire bytes/SHA-256, decode roundtrip, отказ на неизвестный IR ABI и
  повреждённое тело.
- В CI (`tunvless_cross`, matrix `aarch64`, `mipsel`, `mips`) этот тест собирается
  кросс-компилятором и выполняется под `qemu-*` на всех трёх архитектурах. На
  big-endian MIPS также выполняется весь backend `make test` (включая четыре
  `test_strategy_*` и golden-манифест D1).
- Все ID и wire-форматы (D1 fingerprint, D2 canonical, IR, snapshot) считаются по
  явным byte-операциям с фиксированной endianness; сырые структуры не сериализуются.
- Исправлено потенциальное 32-битное предупреждение `-Wtype-limits` от сравнения
  `size_t` с `0xffffffffu` в `ir.c`/`snapshot.c` (границы уже ограничены 256 KiB / 2 MiB).

### 7.2 Переполнения, повреждения, дубликаты, лимиты и версии

- Числа: точные int32 без double-насыщения, `-0`/дроби/экспоненты/ведущие нули
  отвергаются; проверены границы int32 и >2^53.
- Дубликаты ключей и эквивалентные escaped-ключи отвергаются на всех уровнях,
  включая top-level/stage/assets/metadata; escaped NUL (`\u0000`), сырой NUL, BOM,
  invalid UTF-8, control-символы и comments отвергаются до/после cJSON.
- Лимиты: 32 профиля, 16 стадий, 16 позиций, 64 порта, 4 payload, 16 тегов, 128/1024/32
  байт metadata, 64 ассета, 60000/131072 байт ассетов, 256 KiB JSON/IR/canonical,
  32 D2-документа, 103 записи и 2 MiB каталога/snapshot. Добавлены тесты на
  превышение лимитов и повреждённые/усечённые/переполненные snapshot/IR с
  пересчитанным body-hash.
- Неизвестные версии: `format`/`schema`/`engine` D2, IR ABI/schema, snapshot ABI/flags
  отвергаются явно; повреждённый body/hash, неотсортированные/дублирующиеся ID,
  неизвестный D1-дескриптор в snapshot, несоответствие canonical↔IR и ID↔digest
  дают `INVAL`/`PROTO`.
- D1: проверены все 71 сгенерированных дескриптора (46 TCP включая slot 0, 25 QUIC
  включая slot 0): уникальность digest, покрытие слотов 0..45/0..24, golden ID,
  совпадение с `desync1-descriptors.golden.txt`; no-op fingerprints независимо
  пересчитаны и совпадают.

### 7.3 Оценка пикового потребления памяти

Измеренные размеры структур (64-битная сборка; все поля 4-байтово выровнены, на
32-bit размеры те же): `firc_d2_ir_t` = 219 952 B, `firc_d2_strategy_t` = 220 104 B,
`firc_strategy_entry_t` = 352 B, `firc_snapshot_entry_t` = 408 B.

Максимальный каталог (71 D1 + 32 D2):

- D1-записи и строки: ~40–60 KiB + статическая таблица 71×34 B = 2.4 KiB.
- 32 D2-стратегии: 32 × 220 104 B ≈ **7.04 MB** (фиксированный inline IR-пул
  128 KiB на стратегию) + учитываемые бюджетом metadata/canonical/IR-wire до
  **2.00 MB** (лимит каталога) + 32 записи каталога ~11 KiB.
- Итого steady-state каталог: **≈ 9.1–9.3 MB** heap.
- Пик `snapshot_encode` (каталог + выходной snapshot + временный IR одного entry):
  **≈ 11.3–11.6 MB**.
- Автономный `snapshot_decode` (вход до 2 MiB + 32 декодированных IR по 220 KiB +
  canonical/metadata): **≈ 11.2 MB**.
- Абсолютный пик при одновременном хранении каталога, snapshot-буфера и decoded
  snapshot: **≈ 22 MB**; при загрузке документа transient cJSON DOM для
  adversarial 256 KiB JSON может добавлять несколько MB, но освобождается до
  добавления следующего документа. Для PR-2/4 рекомендуется не держать одновременно
  каталог и полный decoded snapshot без необходимости; лимит 32 D2-документов
  является основным рычагом снижения памяти.

### 7.4 Совместимость с PR #78 и аудиторские исправления

- Проверено `git merge-tree --write-tree --messages` для PR #78
  (`refs/pull/78/head` = `743eff32b69763525c57c6ad89f45d6b5d751fd0`): конфликтов нет,
  `check-c.yml` сливается автоматически; итоговое дерево
  `c39106f167cbecea5c4390830f9bf025bce13e89`. Обратный порядок аргументов даёт то же
  дерево. Файлы и фикстуры PR-0 не изменялись.
- Аудиторские исправления вынесены отдельными коммитами:
  `fix(desync): avoid 32-bit size_t comparison warning` и
  `test(desync): verify IR/ID bytes across arches and corrupt snapshots`.
- После публикации ветки в fork запускается полный `check-c.yml` (host tests,
  sanitizers, static analysis, fuzz, cross-build, big-endian MIPS QEMU, а также новая
  проверка IR/ID на aarch64/mipsel/mips); upstream PR не открывается.
