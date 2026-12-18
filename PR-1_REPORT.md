# Desync2 PR-1 — отчёт о реализации

**Ветка:** `desync2/pr-1-strategy-registry`  
**Исходный commit PR-1:** `b69e6c1d7c84102d2c77be320cf31a8afa5c2e25` (на нём независимый аудит вынес NO-GO по I-01/I-02/I-04/I-05; исправления — в коммитах поверх него)
**База ветки:** `35b939840e8fd603d0f5b5aadd01d72fd989c6bb`; upstream `origin/main` в момент проверки `fd1c3439a8c7b612b3b4effb2fc4b67376c44fa7` (merge/rebase не выполнялся)
**Worktree:** `/Users/damistic/Projects/Firc by hoaxisr/wt-desync2-pr1`
**PR-0:** ветка `desync2/pr-0-baseline` / `743eff32b69763525c57c6ad89f45d6b5d751fd0` (включает `853580bad1aec987f9f3e1036bc49021eb0d8ee7`) не изменялась и не
вливалась в эту ветку. Ни один файл/фикстура PR-0 не тронут: SHA-256 `desync1-baseline.txt`,
`desync1-memory-v3.bin`, `desync1-auto-ref.txt` совпадают с PR-0, golden-тесты PR-0
(`dsybaseline`, `dsymemgolden`, `dsyautoref`) перепрогнаны совместно с PR-1 и проходят.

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
канонический `base64:`; пути запрещены. Лимит одного ассета 60000 байт, до 64 ассетов;
документ не более 2 MiB (суммарный объём ассетов дополнительно ограничен 64 KiB
resident на стратегию).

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
- D2 handle: `const firc_d2_strategy_t *` (владеет каталог; внутри — компактный
  `firc_d2_ir_t *ir`, canonical bytes и точные metadata-строки).
- Невалидный D2-документ в каталог не добавляется, D1-записи не затрагивает.
- Дубликат идентичного D2 ID — `FIRC_ERR_EXIST`; коллизия/повреждение целостности —
  `FIRC_ERR_PROTO`; при ошибке владение `strategy` остаётся у вызывающего.
- `firc_strategy_catalog_add_builtin_d1()` полностью атомарен: сначала проверяются все
  71 дескриптор, коллизии, metadata-бюджет и лимит записей; затем записи и новая таблица
  указателей строятся в приватной памяти и публикуются заменой указателя. Любая ошибка
  (включая `NOMEM` на любом шаге) освобождает всё построенное и оставляет каталог и его
  accounting без изменений.
- `firc_strategy_catalog_add_d2()` проверяет целостность (`verify`), дубликаты, лимиты
  32 D2-документов/103 записей, per-strategy ≤64 KiB, D2-set ≤512 KiB и metadata-бюджет
  до выделения записи; ошибка не публикует запись и не меняет каталог.
  `firc_strategy_catalog_add_d2_json()` при ошибке компиляции/добавления освобождает
  стратегию и не оставляет частичного состояния.
- Учёт резидента ведётся по фактическим запрошенным размерам аллокаций, а не по длине
  wire: `firc_d2_strategy_resident_bytes()` = struct + точные metadata-строки/массив
  тегов + canonical + компактный IR; `firc_strategy_catalog_d2_resident_bytes()` =
  D2-стратегии + выделенные D2-записи каталога (включая копии metadata); общий
  `resident_bytes` включает и D1-записи.
- Metadata (`name`, `description`, `tags`) полностью валидируется
  `firc_strategy_metadata_valid()` (UTF-8, control-символы, длины, уникальность тегов)
  перед каждым использованием — в compile, verify, каталоге, snapshot encode/decode;
  строки копируются точным размером (`firc_strategy_dup_text()`).
- Протоколы разделены явно: `FIRC_PROTO_TCP` (TCP-транспорт), `FIRC_PROTO_UDP`
  (обычный UDP-транспорт, будущие D2 UDP-профили), `FIRC_PROTO_QUIC` (применимость
  только к QUIC Initial). D1 QUIC имеет только `FIRC_PROTO_QUIC`, не `FIRC_PROTO_UDP`;
  `firc_strategy_protocol_covers()` не выводит один бит из другого.

### 1.5 Типизированный IR (компактный, I-01)

Публичный pointer-free заголовок `firc/strategy_ir.h` (без cJSON) описывает компактный
 in-memory IR, enum-константы, центральные лимиты и wire-кодек:

- `firc_d2_ir_t` — маленький pointer-free заголовок (~88 байт) с ABI/schema version,
  protocols, counts, `id_digest[32]`, `total_size` и byte-offset-ами пулов. Сам IR —
  **один** malloc-блок точного размера: заголовок + компактные пулы `firc_d2_profile_t`
  (до 32), `firc_d2_stage_t` (до 16 на профиль), `firc_d2_pos_t` (до 16 на стадию),
  `firc_d2_port_range_t` (до 64 на профиль), `firc_d2_asset_t` (до 64) и пул сырых
  байтов ассетов в конце. Фиксированных массивов ~220 KiB на стратегию и больших
  стековых массивов больше нет; размер пропорционален реальному содержимому.
- Доступ к пулам — только bounds-checked аксессоры `firc_d2_ir_profile/stage/pos/port/
  asset/asset_data()`; `firc_d2_ir_resident_bytes()` возвращает `total_size`,
  `firc_d2_ir_free()` освобождает блок.
- Внутренний builder `firc_d2_ir_build_t` (`src/strategy/internal.h`) накапливает только
  реально присутствующие записи и в `firc_d2_ir_build_finish()` собирает один exact-size
  блок; IR стратегии ограничен 64 KiB resident.
- Операции: `FIRC_D2_OP_SPLIT/TLSREC/FAKE/MULTISPLIT/MULTIDISORDER`.
- Позиции: `NUM`, `SNI`, `MIDSLD`, `SNIEXT`, `ENDHOST`, `EXTLEN` (SNI/HOST
  нормализованы в `SNI`).
- Профиль: network (v1 TCP), `payload_mask`, слитые порты, стадии.
- Стадия: kind, flags (`NODROP`, `TCP_MD5`), repeats 1..16, delay_ms, seqovl,
  tcp_seq/tcp_ts, индексы blob/pattern ассетов (-1 если нет), позиции.
- Wire-формат IR **не изменён**: заголовок 92 байта (`"FIRCIR01"`, ABI, schema,
  total_len, protocols, counts, `asset_data_len`, `id_digest`, SHA-256 тела) + тело
  явным little-endian: таблица ассетов, профили/стадии/позиции, сырые байты ассетов.
  Никакого `memcpy(struct)` и зависимости от размера `int`/endianness/выравнивания;
  golden IR bytes/SHA-256 (`b335cd8a...`) и split ID (`d2:57673181...`) сохранены.
- `firc_d2_ir_validate()` проверяет все поля, лимиты, порядок/уникальность позиций,
  слитость/непересечение портов, ограничения операций, ссылки на ассеты, SHA-256
  каждого ассета, непрерывность пула и точное соответствие offset/layout.
- `firc_d2_ir_canonicalize()` считает семантический canonical digest независимо от
  ABI-версии IR и snapshot; это тот же digest, что в `d2:` ID; при запросе возвращает
  exact-size копию canonical bytes.
- `firc_d2_ir_encode()` — детерминированный LE-кодек с проверкой, точным выходным
  буфером и повторной валидацией; `firc_d2_ir_decode(const uint8_t *, size_t,
  firc_d2_ir_t **out, char *, size_t)` строго декодирует в один компактный heap-блок
  (освобождать `firc_d2_ir_free()`) с проверкой magic/ABI/schema/полной длины/body SHA,
  границ counts, layout и повторной валидацией. Ошибка целостности — `PROTO`,
  структурная/форматная — `INVAL`, превышение — `LIMIT`, нехватка памяти — `NOMEM`.
- Центральные проверки лимитов — `firc/strategy_limits.h` / `limits.c`; максимальный
  resident IR/стратегии — 64 KiB (`FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES`).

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

Единый ресурсный контракт (`firc/strategy_limits.h`, `src/strategy/limits.c`, I-02):

- D1-записей: 71; внешних D2-документов: 32; всего записей: 103.
- Serialized data (JSON-документ, canonical bytes, IR wire, snapshot wire) — ≤ 2 MiB
  (`FIRC_STRATEGY_SERIALIZED_MAX_BYTES`); metadata каталога учитывается отдельным
  счётчиком с тем же лимитом 2 MiB и проверяется до мутации.
- Resident: ≤ 64 KiB на одну D2-стратегию (struct + точные metadata-строки/теги +
  canonical + компактный IR; считаются фактические размеры аллокаций) и ≤ 512 KiB на
  D2-набор в каталоге и в каждом декодированном snapshot (записи + metadata + canonical
  + компактный IR). Отдельных лимитов 256 KiB для Auto/JSON/IR/canonical и отдельного
  суммарного лимита 131072 байт ассетов больше нет.
- Ассеты: до 64 штук, ≤ 60 000 байт каждый; структурные границы: 32 профиля, 16 стадий,
  16 позиций, 64 диапазона портов, 16 тегов, metadata 128/1024/32 байт.
- Превышение любого лимита и любая ошибка аллокации отклоняют операцию атомарно,
  сохраняя предыдущее валидное состояние (каталог/снимок); тихого отбрасывания
  кандидатов нет. Decode snapshot при ошибке освобождает все частичные аллокации и
  обнуляет выход; encode возвращает точный по размеру буфер.
- Полная валидация metadata перед каждым использованием и проверка целостности
  canonical/IR/metadata в snapshot encode/decode; OOM внутри verify/canonicalize
  возвращается как `NOMEM`, а не маскируется под `PROTO`.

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
bool firc_strategy_metadata_valid(const char *name, const char *description,
                                  char *const *tags, size_t n_tags);

firc_err_t firc_d2_strategy_compile(const char *body, size_t len,
                                    firc_d2_strategy_t **out,
                                    firc_strategy_error_t *err);
firc_err_t firc_d2_strategy_verify(const firc_d2_strategy_t *strategy,
                                   char *why, size_t why_cap);
void firc_d2_strategy_free(firc_d2_strategy_t *strategy);
size_t firc_d2_strategy_resident_bytes(const firc_d2_strategy_t *strategy);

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
size_t firc_strategy_catalog_d2_resident_bytes(const firc_strategy_catalog_t *catalog);
size_t firc_strategy_catalog_resident_bytes(const firc_strategy_catalog_t *catalog);
```

- Для запуска каталога PR-2 достаточно `catalog_new` → `add_builtin_d1` → для каждого
  внешнего JSON `add_d2_json(..., filename, &err)`; ошибки отдельных D2 не отменяют D1.
  `add_builtin_d1` атомарно откатывает уже добавленные записи при любой ошибке;
  `add_d2`/`add_d2_json` при ошибке не меняют каталог и не забирают владение `strategy`.
- Записи уже отсортированы по `id`; порядок обхода детерминирован. `valid/compatible`
  в PR-1 выставляются в `true` для принятых записей; `unavailable_reason` пуст.
  Runtime-совместимость/платформенные capability-гейты добавляются в PR-2/PR-4 без
  изменения формата записи.
- `handle` для D1 — `const firc_d1_descriptor_t *` (`protocols`, `slot`, `digest`);
  для D2 — `const firc_d2_strategy_t *` (владеет каталог; `strategy->ir` — компактный
  heap-блок, освобождается только `firc_d2_strategy_free`). Отдельного поля движка в
  конфиге нет: движок следует из валидной записи каталога по полному ID.
- `firc_strategy_metadata_valid()` — единая проверка name/description/tags (длины,
  UTF-8, control-символы, уникальность тегов) перед использованием metadata в API/UI;
  каталог и snapshot уже проверяют её при добавлении/кодировании/декодировании.
- D1 no-op записи присутствуют как полноценные кандидаты Auto и manual (slot 0 с
  раздельными ID для TCP/QUIC). Отдельного лимита 256 KiB «Auto» нет: действует общий
  контракт `firc/strategy_limits.h` (32 D2-документа/103 записи/2 MiB serialized,
  64 KiB на D2-стратегию и 512 KiB на D2-набор).
- `protocols`: не смешивать `FIRC_PROTO_QUIC` и `FIRC_PROTO_UDP`; для UI-строки
  «TCP/UDP» учитывать `desyncFallback` и точное покрытие `firc_strategy_protocol_covers`.
- Для ошибок используйте `firc_strategy_error_t { field, why }`; коды `INVAL`,
  `LIMIT`, `NOMEM`, `EXIST`, `PROTO` различают схему, лимит, дубликат и целостность.
- Snapshot не обязателен для API, но `firc_strategy_snapshot_encode()` можно
  использовать как версионируемый снимок при передаче в дочерний процесс (PR-4).

### 2.2 Для PR-4/5 (D2 executor, IR, snapshot transport)

```c
const firc_d2_profile_t *firc_d2_ir_profile(const firc_d2_ir_t *ir, uint32_t profile_index);
const firc_d2_stage_t *firc_d2_ir_stage(const firc_d2_ir_t *ir,
                                        uint32_t profile_index, uint32_t stage_index);
const firc_d2_pos_t *firc_d2_ir_pos(const firc_d2_ir_t *ir, uint32_t profile_index,
                                    uint32_t stage_index, uint32_t pos_index);
const firc_d2_port_range_t *firc_d2_ir_port(const firc_d2_ir_t *ir,
                                            uint32_t profile_index, uint32_t port_index);
const firc_d2_asset_t *firc_d2_ir_asset(const firc_d2_ir_t *ir, uint32_t asset_index);
const uint8_t *firc_d2_ir_asset_data(const firc_d2_ir_t *ir);
size_t firc_d2_ir_resident_bytes(const firc_d2_ir_t *ir);
void firc_d2_ir_free(firc_d2_ir_t *ir);

firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap);
firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir,
                                    uint8_t digest_out[32],
                                    uint8_t **canonical_out,
                                    size_t *canonical_len);
firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir,
                             uint8_t **out, size_t *out_len);
firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len,
                             firc_d2_ir_t **out, char *why, size_t why_cap);

firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         char *why, size_t why_cap);
firc_err_t firc_strategy_snapshot_decode(const uint8_t *data, size_t len,
                                         firc_snapshot_t *out,
                                         char *why, size_t why_cap);
void firc_snapshot_free(firc_snapshot_t *snapshot);
size_t firc_snapshot_d2_resident_bytes(const firc_snapshot_t *snapshot);
size_t firc_snapshot_resident_bytes(const firc_snapshot_t *snapshot);
```

- `firc/strategy_ir.h` и `firc/strategy_snapshot.h` — чистые C11-заголовки без cJSON;
  IR не содержит указателей/путей/командных строк, адресация пулов — только offset/
  индекс через bounds-checked аксессоры. `firc_d2_ir_decode()` возвращает один
  компактный heap-блок (`*out`), освобождать `firc_d2_ir_free()`. `tunvless` должен
  повторно валидировать IR (`firc_d2_ir_validate`/`decode`) перед использованием.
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
  структуру IR как raw bytes между разными ABI/архитектурами. Размер IR/стратегии
  ограничен 64 KiB resident; при превышении — `LIMIT`, при OOM — `NOMEM` с сохранением
  предыдущего состояния/владельческих указателей.
- Snapshot: ABI `FIRC_STRATEGY_SNAPSHOT_ABI_VERSION=1`, заголовок 56 байт, записи
  отсортированы по ID. Декодер проверяет magic/ABI/flags/длины/hash, сортировку,
  metadata, встроенные D1 дескрипторы, `canonical` SHA-256, IR decode/re-validate,
  совпадение IR с canonical и protocol/id digest, а также лимиты 64 KiB на D2-запись и
  512 KiB на D2-набор; при ошибке/лимите/`NOMEM` освобождает все частичные аллокации и
  обнуляет `out`. При несовпадении ABI/структуры возвращайте явную ошибку, не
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
- Лимиты каталога (32 внешних документа, 103 записи, 2 MiB serialized/metadata,
  64 KiB на D2-стратегию, 512 KiB на D2-набор) — жёсткие границы для загрузки/снимка;
  политика должна учитывать отсутствие D2-ID после удаления файла как отсутствие
  кандидата, не ломая D1.
- Импорт `.desync`, формат `.policy`, learner, анти-голодание новых кандидатов и
  lifecycle clear/downgrade не реализованы в PR-1; для них уже доступны стабильные ID
  и D1 slot-дескрипторы.

---

## 3. Изменения сборки, CI и потенциальные конфликты

- Изменён `src/backend-c/Makefile`:
  - `HOSTCC ?= cc` и генератор `gen_d1_descriptors` (сборка из реальных D1-исходников);
  - новый `STRATEGY_SRCS` в `LIB_SRCS`/`LIB_OBJS`, включая центральные
    `src/strategy/limits.c` и `src/strategy/metadata.c`;
  - правило `fuzz_d2_strategy` (с `limits.c`/`metadata.c`), `max_len=8192` для fuzz;
  - правило `test_strategy_alloc` с `-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,
    --wrap=strdup,--wrap=free` (тест и остальные unit-тесты автоматически попадают в
    `TEST_SRCS`/`TEST_BINS`, sanitize/ASan-цели тоже);
  - зависимость `gen_d1_descriptors` от `strategy_limits.h`.
- Изменён `.github/workflows/check-c.yml`: в cross-архитектурный шаг
  `Desync2 IR and ID byte-order check` добавлен `limits.c` в список TU для
  `strategy_archmatch` (иначе `ir.c` не линкуется на aarch64/mipsel/mips); остальные
  шаги (`make test`, `sanitize`, `fuzz`) подхватывают новые файлы автоматически.
- PR-0 также меняет `.github/workflows/check-c.yml`, `src/tunvless/Makefile`,
  `docs/desync2/PR-0-BASELINE.md` и tunvless-тесты/фикстуры. Проверка
  `git merge-tree` для PR-0 (`743eff32...`) и PR-1: конфликтов нет, `check-c.yml`
  сливается автоматически (`Auto-merging .github/workflows/check-c.yml`). Временное
  совместное дерево PR-0+PR-1 собрано и прогнано (см. раздел 4); PR-0-фикстуры и
  golden-тесты не изменялись. `src/backend-c/Makefile` PR-0 не меняет.
  `docs/desync2/PR-1-PROVENANCE.md` — отдельный файл, не конфликтует с PR-0-документом.
- `tunvless` не изменялся; cJSON/libyaml/компилятор в `tunvless` не линкуются.
  Desync1 runtime и чужие `DESIGN.md` не затронуты.

---

## 4. Проверка и результаты

### 4.1 Unit-тесты и fault injection

Host macOS (clang 21, cJSON 1.7.18 из исходников в temp-каталоге), strict flags
`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wundef
-Wstrict-prototypes -Wmissing-prototypes -Werror`:

- `test_strategy_json` — 10 тестов, 223 assert-проверки: golden D2 ID, строгая схема,
  все негативные cJSON-случаи, ассеты/пути/base64/hex, лимиты 2 MiB/per-strategy
  resident, коллизии/целостность;
- `test_strategy_ir` — 4 теста, 102 assert-проверки: `sizeof(firc_d2_ir_t) < 256`,
  компактный resident < 1024 B, golden SHA-256/hex IR и split ID, roundtrip encode/
  decode в точный heap-блок, канонический digest = SHA-256 canonical, мутационная
  проверка всех полей/инвариантов/offset-layout, отказ decode на bad magic/ABI/schema/
  length/body hash/структурных ошибках;
- `test_strategy_catalog` — 5 тестов, 4541 assert: 71 D1 дескриптор (46 TCP + 25 QUIC,
  включая no-op 0), golden ID, сверка с `desync1-descriptors.golden.txt`, объединённый
  каталог D1+D2, сортировка, дубликаты/коллизии/повреждения, лимит 32 D2-документов/
  103 записей, разделение UDP/QUIC;
- `test_strategy_snapshot` — 2 теста, 1369 assert: header/roundtrip 73 записей
  (71 D1 + 2 D2), IR/canonical/metadata, детерминированность, отказ на bad magic/ABI/
  flags/length/hash/limits/tamper (включая усечение с пересчитанным hash).

Alpine aarch64 VM (gcc 14.2, musl, system libcjson 1.7.19) собраны и пройдены те же
четыре теста и новый `test_strategy_alloc` (11 тестов, 69 434 assert; сборка `-O2` и
`-O0`), слинкованный с `-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,
--wrap=free`:

- для **каждого** индекса аллокации (fail-all-from) проверяются compile, IR encode,
  IR decode, `add_builtin_d1`, `add_d2`, `add_d2_json`, snapshot encode, snapshot
  decode; на отказе проверяются `*out == NULL`/`out_len == 0`, обнулённый snapshot `out`,
  неизменные count/resident/metadata ранее добавленных записей каталога, отсутствие
  утечек (live bytes/count равны исходным) и отсутствие частичной публикации;
- проверяется, что OOM в verify/canonicalize возвращается как `NOMEM` (а не маскируется
  под `PROTO`); `add_builtin_d1` при отказе освобождает все частичные записи и не
  оставляет увеличенной емкости/новых записей;
- проверяются лимиты и измерения: для 1/16/32 минимальных стратегий resident < 1 KiB
  на стратегию и snapshot roundtrip; для boundary-документа с максимальными metadata
  (name 128, description 1024, 16 тегов по 32 байта) + asset 11 983 байта все 1/16/32
  помещаются в 512 KiB D2-set (на 64-bit 32-й набор ровно заполняет 512 KiB resident,
  snapshot decoded set ≤ 512 KiB); для maximal-документа 60 000 байт asset один
  экземпляр ≤ 64 KiB resident и snapshot сохраняет все 60 000 байт, а набор из 16/32
  таких документов атомарно отклоняется на 9-м документе (`FIRC_ERR_LIMIT`, loaded=8,
  состояние и accounting не меняются); 32 минимальных + 33-й отклоняется атомарно;
- проверяется полная metadata-валидация (`firc_strategy_metadata_valid` + tamper name/
  description/tags в стратегии и в записи каталога/handle до snapshot encode).

### 4.2 Санитайзеры, fuzz, static analysis

- Host ASan+UBSan+float-cast-overflow (`clang`, `UBSAN_OPTIONS=halt_on_error=1`) прогон
  `test_strategy_json/ir/catalog/snapshot` — pass. ASan поймал тестовый overread в
  `test_strategy_ir` (`memcpy(bad, enc, len + 1)` читал лишний байт из `enc`); тест
  исправлен на копирование `len` байт + явный trailing byte, после чего ASan чист.
  `test_strategy_alloc` на macOS не линкуется (ld не поддерживает `--wrap`), поэтому
  его fault-injection прогон выполняется в Alpine VM; исходник компилируется host
  strict-флагами без предупреждений.
- Fuzz-driver (20 000 мутированных входов, ASan/UBSan) — pass; `tests/fuzz/
  fuzz_d2_strategy.c` обновлён под новый `firc_d2_ir_decode`/`firc_d2_ir_free` и
  компилируется с `-Werror`; libFuzzer-цель собирается с `limits.c`/`metadata.c`.
- `strategy_archmatch` собран и пройден на host (`strategy arch check ok`); для
  MIPSEL/MIPS big-endian все strategy TU и archmatch собраны strict-флагами
  `clang 20.1.8 --target=mipsel-linux-gnu` / `mips-linux-gnu` с 32-битным MIPS
  shim-заголовком (см. 7.1/7.3). `clang-tidy` по всем семи strategy TU — без
  замечаний; `cppcheck` — только informational `normalCheckLevelMaxBranches`.
- В Alpine VM полный `make test` совместного временного дерева PR-0 + PR-1 (merge
  `743eff32...` + текущие коммиты, с обходом пре-существующих musl-предупреждений
  `-I/tmp/vm-compat`/`compat.o`) собрал **159** тестовых бинарников: все прошли, кроме
  пре-существующего segfault `test_tunnels_api` (rc=139 на Alpine/musl; тот же
  segfault воспроизведён на чистом PR-0 `743eff3` — не исправлялся намеренно).
  В этом же прогоне прошли все пять `test_strategy_*` (включая `test_strategy_alloc`)
  и golden-манифест 71 D1.
- PR-0 golden-тесты в совместном дереве: `dsybaseline` — 4/4, `dsymemgolden` — 38/38,
  `dsyautoref` — 1/1, все pass. SHA-256 фикстур PR-0 совпадают с
  `desync2/pr-0-baseline` (`desync1-baseline.txt` `9bbee573...`, `desync1-memory-v3.bin`
  `5a3aed79...`, `desync1-auto-ref.txt` `12772ae1...`); golden-манифест D1
  `4c73efc0...` не изменён. Desync1 runtime и чужие `DESIGN.md` не затрагивались.

Before/after измерения памяти, fault-injection и stack-cost — в разделах 7.3 и 7.1.

## 5. Что сознательно не входит в PR-1

- runtime-интеграция D2/политики в `tunvless`, `desync2_dialer`, raw/TCP executor,
  capability-пробы ядра, fallback-маршрутизация потоков;
- API `/api/v1/strategies`, UI, загрузка/CRUD/watcher/hot-reload;
- обучатель, ranking, `.policy`, импорт `.desync`, миграция памяти;
- транспорт snapshot/файловый скан каталога в `fircd` (PR-2/PR-4);
- D2 UDP/QUIC и расширенные операции (`hostfakesplit`, `oob`, `disoob`, `tcpseg` и т.д.).

## 6. Соответствие замечаниям аудита

### 6.1 Независимый аудит PR-1: I-01 / I-02 / I-04 / I-05

- **I-01 (компактный IR, пропорциональный содержимому):** `firc_d2_ir_t` стал
  маленьким pointer-free заголовком с byte-offset/индексами; весь IR — один точный
  malloc-блок из компактных пулов профилей/стадий/позиций/портов/ассетов + пула данных
  ассетов. Удалены фиксированные массивы ~220 KiB на стратегию и большие стековые
  буферы; добавлены builder, bounds-checked аксессоры, exact-size encode/canonical и
  heap decode с `firc_d2_ir_free`. Wire-формат version 1 LE, golden IR bytes/SHA-256,
  split ID и D2 ID complex не изменились. Измерения 1/16/32 — в 7.3, stack costs на
  ARM64/MIPSEL/big-endian MIPS — в 7.1.
- **I-02 (единые лимиты):** `firc/strategy_limits.h` + `limits.c` централизуют все
  проверки: ≤32 внешних D2, ≤71 D1, ≤103 записей, 2 MiB serialized data и отдельный
  2 MiB бюджет catalog metadata, ≤64 KiB resident на D2-стратегию, ≤512 KiB resident
  D2-set в каталоге и snapshot; старые 256 KiB Auto/JSON/IR/canonical и 131072 total
  asset лимиты удалены. Over-limit/OOM отклоняются атомарно с сохранением предыдущего
  состояния; учитываются фактические размеры/емкости аллокаций (struct + точные строки/
  теги + canonical + IR), а не длина wire.
- **I-04 (полная валидация metadata до каждого использования):**
  `firc_strategy_metadata_valid()` (UTF-8/control/длины/уникальность тегов) вызывается
  в compile, verify, каталоге (через verify/добавление), snapshot encode и decode;
  строки metadata копируются точным размером `firc_strategy_dup_text()`. Тесты
  покрывают некорректные name/description/tags и подмену metadata в стратегии/записи
  каталога до snapshot encode.
- **I-05 (allocator fault-injection):** `test_strategy_alloc.c` с `--wrap=malloc/calloc/
  realloc/strdup/free` перебирает каждый индекс отказа для compile, IR encode/decode,
  каталога (`add_builtin_d1`, `add_d2`, `add_d2_json`) и snapshot encode/decode;
  проверяются откат/отсутствие частичной публикации, неизменность ранее валидного
  каталога, нулевые утечки (live bytes/count) и корректные коды ошибок. Дополнительно
  исправлено прокидывание `NOMEM` из verify/snapshot canonicalize.

### 6.2 Замечания предыдущих раундов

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

### 7.1 Архитектуры, endianness, ABI и стоимость стека

- `src/backend-c/tests/strategy_archmatch.c` обновлён под компактный IR: golden IR
  wire bytes/SHA-256, split ID/canonical digest, decode→compact→canonical→encode
  roundtrip, проверка `firc_d2_ir_resident_bytes(ir) < 1024`, отказ на неизвестный
  IR ABI и повреждённое тело. В CI (`tunvless_cross`, matrix `aarch64`, `mipsel`,
  `mips`) он собирается кросс-компилятором с добавленным `limits.c` и выполняется под
  `qemu-*` на всех трёх архитектурах; на big-endian MIPS также выполняется весь
  backend `make test` (включая `test_strategy_*` и golden-манифест D1).
- Все ID и wire-форматы (D1 fingerprint, D2 canonical, IR, snapshot) считаются по
  явным byte-операциям с фиксированной endianness; сырые структуры не сериализуются.
  Компактный in-memory IR выравнивается статическими assert-ами, padding обнуляется
  (`calloc`/`memset`), а `firc_d2_pos_t` остаётся zero-padded (сохранён фикс
  `9236c2f`). Golden split IR SHA-256
  `b335cd8a84b50bc6c961d3f215982c58a3a4ad780fd604d520a9a165c9968b44`, split ID
  `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` и complex ID
  не изменились; host-прогон archmatch — pass, strict-компиляция всех strategy TU под
  `mipsel-linux-gnu`/`mips-linux-gnu` — pass.
- Стоимость стека (`-fstack-usage`, `-O2`) для всех strategy TU (`json_strict`,
  `limits`, `metadata`, `d2`, `ir`, `catalog`, `snapshot`):

| Архитектура | Компилятор | Максимальные static frames (байт) | Dynamic/alloca |
|---|---|---|---|
| ARM64 (aarch64 Alpine) | gcc 14.2.0 | `firc_d2_strategy_compile` 1760; `firc_strategy_catalog_add_builtin_d1` 1024; `snapshot_encode` 432; `snapshot_decode` 400; `ir_encode` 400; `validate_ir` 352 | нет |
| MIPSEL | clang 20.1.8 `--target=mipsel-linux-gnu` | `parse_definition` 1296; `add_builtin_d1` 576; `snapshot_encode` 392; `validate_ir` 360; `ir_encode` 328; `compile` 328 | нет |
| MIPS big-endian | clang 20.1.8 `--target=mips-linux-gnu` | `parse_definition` 1296; `add_builtin_d1` 576; `snapshot_encode` 392; `validate_ir` 360; `ir_encode` 328; `compile` 328 | нет |

  Максимальный кадр < 2 KiB (вместо inline IR/массивов ~220 KiB на стратегию);
  MIPS-замеры сделаны clang cross-target с 32-битным MIPS shim-заголовком (GCC-cross
  toolchain в локальной Alpine VM отсутствует; в CI используется GCC cross QEMU).
  Динамических стековых аллокаций (`alloca`/VLA) в strategy TU нет.

### 7.2 Переполнения, повреждения, дубликаты, лимиты и версии

- Числа: точные int32 без double-насыщения, `-0`/дроби/экспоненты/ведущие нули
  отвергаются; проверены границы int32 и >2^53; `bb_i32`/`rd_i32` не имеют UB на
  `INT32_MIN`.
- Дубликаты ключей и эквивалентные escaped-ключи отвергаются на всех уровнях,
  включая top-level/stage/assets/metadata; escaped NUL (`\u0000`), сырой NUL, BOM,
  invalid UTF-8, control-символы и comments отвергаются до/после cJSON; ручное
  копирование полей в `json_strict.c` сохранено.
- Лимиты: 32 профиля, 16 стадий, 16 позиций, 64 диапазона портов, 4 payload, 16 тегов,
  128/1024/32 байт metadata, 64 ассета, 60 000 байт на ассет; 2 MiB serialized data
  (JSON/canonical/IR/snapshot) и отдельные 2 MiB catalog metadata; 32 D2-документа,
  71 D1/103 записи; 64 KiB resident на D2-стратегию и 512 KiB resident на D2-набор в
  каталоге/snapshot. Отдельных 256 KiB Auto/JSON/IR/canonical и 131072 total asset
  лимитов нет.
- Лимиты проверяются центральными функциями `firc/strategy_limits.h` до мутации/
  выделения; over-limit/OOM отклоняются атомарно, без частичной публикации; fault-
  injection подтверждает отсутствие утечек и сохранение предыдущего каталога на
  каждом индексе аллокации. Decode snapshot при ошибке освобождает все частичные
  аллокации и обнуляет `out`; encode возвращает exact-size буфер; OOM не маскируется
  под `PROTO`.
- Неизвестные версии: `format`/`schema`/`engine` D2, IR ABI/schema, snapshot ABI/flags
  отвергаются явно; повреждённый body/hash, неотсортированные/дублирующиеся ID,
  неизвестный D1-дескриптор в snapshot, несоответствие canonical↔IR, ID↔digest и
  metadata дают `INVAL`/`PROTO`.
- D1: проверены все 71 сгенерированный дескриптор (46 TCP включая slot 0, 25 QUIC
  включая slot 0): уникальность digest, покрытие слотов 0..45/0..24, golden ID,
  совпадение с `desync1-descriptors.golden.txt`; no-op fingerprints независимо
  пересчитаны и совпадают.

### 7.3 Измерения резидента и пиков (до/после)

Методика: Alpine aarch64 VM, `measure.c`, линковка с `--wrap=malloc,--wrap=calloc,
--wrap=realloc,--wrap=strdup,--wrap=free`; учитываются фактические запрошенные размеры
аллокаций (не RSS). `catalog_live` — live после загрузки n D2-стратегий (включая
контейнер каталога/массив записей/стратегии/IR/canonical/metadata); `peak_load` —
пик во время загрузки (включая временный разбор JSON/build); `snap_len` — длина
snapshot; `peak_encode` — пик при encode; `peak_decode`/`decoded_live` — пик и live
после decode. Системный `libcjson.so` общий; его внутренние аллокации DOM не
перехватываются одинаково в before и after. Все прогоны: `LEAKS live_after_free=0
live_n=0`.

Минимальные документы (`max=0`, split pos):

| n | catalog_live до | после | peak_load до | после | peak_encode до | после | peak_decode до | после | decoded_live до | после |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 224 728 | 910 | 228 340 | 4 588 | 232 920 | 9 231 | 453 350 | 6 066 | 220 430 | 618 |
| 16 | 3 593 140 | 11 812 | 3 596 879 | 15 617 | 3 605 428 | 25 186 | 7 132 314 | 31 050 | 3 526 886 | 9 894 |
| 32 | 7 186 260 | 23 588 | 7 189 999 | 27 393 | 7 206 740 | 50 290 | 14 260 522 | 57 866 | 7 053 782 | 19 798 |

Maximal single-asset документ (`max=1`: 60 000-байтный base64 asset, 80 000 символов):

| n | loaded до/после | catalog_live до | после | peak_load до | после | snap_len до | после | peak_encode до | после | peak_decode до | после | decoded_live до | после |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 / 1 | 224 728 | 60 973 | 304 461 | 220 278 | 60 442 | 60 442 | 355 800 | 220 278 | 514 821 | 186 289 | 220 461 | 60 681 |
| 16 | 16 / 8 | 3 593 140 | 486 496 | 3 673 002 | 706 718 | 966 238 | 483 144 | 4 707 252 | 1 493 928 | 8 173 194 | 1 459 281 | 3 527 382 | 485 448 |
| 32 | 32 / 8 | 7 186 260 | 486 496 | 7 266 122 | 706 718 | 1 932 430 | 483 144 | 9 348 948 | 1 493 928 | 16 342 282 | 1 459 281 | 7 054 774 | 485 448 |

Для `max=1` при запросе 16/32 после 8-го документа 9-й отклоняется атомарно
(`rejected_at=9 why=D2 resident set exceeds 524288 bytes`): 8×60 973 = 486 496 B
каталога (D2 resident set ≤ 512 KiB), состояние/учёт предыдущих 8 сохраняются. Это
следствие нового контракта 512 KiB на D2-набор; до исправления такие наборы
занимали ~7.19 MB. Уменьшение minimal n=32: 7 186 260 → 23 588 B (≈305×),
`peak_decode` 14 260 522 → 57 866 B; для maxdoc n=1: 224 728 → 60 973 B.

Дополнительно (тот же VM-harness) для boundary/maximal документов с максимальными
metadata (name 128, description 1024, 16 тегов × 32):

| Документ / запрос | loaded | catalog_live | peak_load | snap_len | peak_encode | peak_decode | decoded_live |
|---|---:|---:|---:|---:|---:|---:|---:|
| boundary (asset 11 983 B, n=1) | 1 | 16 568 | 48 674 | 14 119 | 49 195 | 49 350 | 14 470 |
| boundary (n=16) | 16 | 262 328 | 294 563 | 225 064 | 749 536 | 723 105 | 231 520 |
| boundary (n=32) | 32 | 524 600 | 556 835 | 450 072 | 1 498 960 | 1 441 905 | 463 040 |
| maximal (asset 60 000 B, n=1) | 1 | 64 585 | 223 820 | 62 136 | 223 820 | 193 401 | 62 487 |
| maximal (n=16/32) | 8 | 515 392 | 739 156 | 496 696 | 1 536 376 | 1 516 177 | 499 896 |

Для boundary n=32 D2 resident set ровно 524 288 B (32×16 384 B) — граница 512 KiB
достигнута без превышения (catalog_live 524 600 включает контейнер 56 B и массив
указателей 256 B вне D2-set); decoded D2-set 463 040 B ≤ 512 KiB. Для maximal n=1
per-strategy resident 62 239 B ≤ 64 KiB (catalog entry 64 401 B), snapshot decoded
62 487 B ≤ 64 KiB; при n=16/32 9-й документ отклоняется атомарно (loaded=8).

### 7.4 Совместимость с PR #78/PR-0 и аудиторские исправления

- Проверено `git merge-tree --write-tree --messages` для PR #78/PR-0 head
  `743eff32b69763525c57c6ad89f45d6b5d751fd0`: конфликтов нет, `.github/workflows/
  check-c.yml` сливается автоматически (`Auto-merging .github/workflows/check-c.yml`)
  в обоих порядках аргументов. Временное совместное дерево собрано; полный backend
  `make test` — 159 бинарников, все pass кроме пре-существующего Alpine segfault
  `test_tunnels_api` (тот же segfault на чистом PR-0 `743eff3`); PR-0 golden
  `dsybaseline`/`dsymemgolden`/`dsyautoref` — pass; фикстуры PR-0 и 71-D1 golden
  манифест не изменены. Desync1 runtime и чужие `DESIGN.md` не затронуты.
- Аудиторские исправления разнесены на отдельные логические коммиты поверх
  `b69e6c1d7c84102d2c77be320cf31a8afa5c2e25`:
  `0c36fb9` — компактный IR, единые лимиты, metadata-валидация и атомарный rollback;
  `9fbc070` — allocator fault-injection и resident-limit тесты;
  финальный docs-коммит — этот отчёт.
- Сохранены исправления `9236c2f`/`b69e6c1`: ручные path builders без
  format-truncation, zeroed padding `firc_d2_pos_t`, sign/width fixes IR и ручное
  копирование полей в `json_strict`.
- После публикации ветки в fork запускается полный `check-c.yml` (host tests,
  sanitizers, static analysis, fuzz, cross-build, big-endian MIPS QEMU, а также
  проверка IR/ID на aarch64/mipsel/mips); upstream PR не открывается. Push только
  существующей ветки `desync2/pr-1-strategy-registry` без force.
---

## 8. Аудит B-1/B-2/B-3: единый resident-учёт, bounded decode и атомарная загрузка

Раздел дополняет отчёт по третьему независимому аудиту (B-1–B-3); числа §7.3 по
«точным» старым формулам заменены единой консервативной моделью ниже.

### 8.1 B-1 — единая модель resident-учёта (compile → catalog → snapshot)

Единый владелец формул — `include/firc/strategy_limits.h` + `src/strategy/limits.c`
(публичные функции в `include/firc/strategy.h`):

- `firc_d2_metadata_alloc_bytes(name, desc, tags, n_tags)` — точные запрошенные байты
  одной копии metadata (NUL-строки name/description, массив указателей тегов при
  `n_tags>0`, строки тегов);
- `firc_d2_strategy_accounted_bytes(meta, canonical_len, ir_resident)` —
  `sizeof(firc_d2_strategy_t) + max(sizeof(firc_strategy_entry_t), sizeof(firc_snapshot_entry_t)) + 2*meta + canonical_len + IR`;
  metadata считается консервативно дважды (копия стратегии + копия записи каталога),
  поэтому одно и то же число является верхней границей для compile, catalog-entry и
  decoded-snapshot представления без недосчёта;
- `firc_d2_strategy_resident_bytes(strategy)` — это же unified-число для стратегии;
  `firc_d2_set_accounted_bytes(d2_count, sum)` — unified D2-set = сумма стратегий +
  один раз `FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES=2048` (контейнеры registry,
  pointer-массивы и выравнивание 32/64-bit); `0` для пустого набора;
- `firc_strategy_catalog_d2_resident_bytes` и `firc_snapshot_d2_resident_bytes`
  возвращают одинаковое unified D2-set значение для одного и того же D2-содержимого
  (включая контейнеры); `firc_strategy_catalog_resident_bytes` включает корень
  каталога, ёмкость массива указателей, все D1-записи и unified-учёт D2;
  `firc_snapshot_resident_bytes` включает корень snapshot, массив записей и все
  динамические metadata/canonical/IR;
- лимит 64 KiB на стратегию (`DOC_LIMIT`) и 512 KiB на D2-набор (`SET_LIMIT`)
  проверяются по этим unified-числам в compile (до аллокации canonical/стратегии),
  `add_d2`, batch-load, snapshot encode/decode и zero-allocation snapshot estimate;
- публичный reserve-estimate primitive для B-4/PR-4/5:
  `firc_strategy_snapshot_estimate(data, len, &firc_snapshot_reserve_t, err)` —
  zero-allocation preflight, возвращает `resident_bytes`, `d2_resident_bytes`,
  `entries`, `d2_documents`, `serialized_bytes`.

Граничные тесты (новый `tests/unit/test_strategy_boundary.c`, переносимый между
32/64-bit, размеры документов подбираются под фактический accounting):
`test_strategy_boundary` — 7 тестов, 1307 assert:
- D1-only, D1+D2, minimal/complex/boundary/max-asset (60 000 байт), наборы 1/16/32:
  compile → catalog → snapshot encode → snapshot decode → estimate; для одного и того
  же набора `catalog_d2_resident == decoded_snapshot_d2_resident == estimate.d2`;
- ровно 64 KiB per-strategy: документ с accounted=65 536 проходит compile, `add_d2`,
  encode/estimate/decode; +1 байт (65 537) отклоняется compile с `FIRC_ERR_LIMIT`,
  `kind=DOC_LIMIT`, выход NULL, каталог не меняется;
- ровно 512 KiB D2-set: 32 документа по 16 320 B accounted + 2048 B контейнера =
  524 288 B проходят batch load (71 D1 + 32 D2 = 103 записи), encode/estimate/decode
  дают ровно 524 288 B; вариант с одним документом 16 321 B (set 524 320) отклоняется
  атомарно single add и batch load в прямом/обратном порядке с `kind=SET_LIMIT`;
  структурно валидный snapshot с таким over-limit набором (собран из одиночных
  snapshot) отклоняется estimate и decode с `FIRC_ERR_LIMIT`/`SET_LIMIT` без
  выделения output; max-asset 60 000 B: 1 документ roundtrip, 8 последовательных
  помещаются, 9-й и batch 16/32 отклоняются атомарно `SET_LIMIT`;
- tracked-allocation тесты (`test_strategy_alloc`): `strategy_resident >= live
  delta compile`, `catalog_resident >= live delta каталога`, `snapshot_resident >=
  live delta decode`; D2-set каталога == D2-set decoded snapshot.

### 8.2 B-2 — проверки до аллокаций, bounded decode workspace, peak-тесты

- `firc_js_parse` проверяет длину входа (≤2 MiB) до копии и cJSON DOM; compile
  проверяет metadata/asset/IR layout против 64 KiB до роста builder-пулов, получает
  canonical digest+длину zero-allocation preflight-проходом
  (`firc_d2_ir_canonicalize(..., canonical_out=NULL, ...)` = 0 аллокаций) и проверяет
  прогнозируемый unified-accounted размер до аллокации canonical-буфера и стратегии.
- `firc_d2_ir_inspect_wire` (публичный, zero-allocation) проверяет magic/ABI/schema/
  полную длину/body SHA/счётчики/структурные границы/таблицу ассетов (включая
  layout/лимит resident≤64 KiB) и возвращает точный размер компактного IR; decode
  валидирует всё это до единственной точной аллокации IR-блока.
- `firc_d2_ir_canonicalize` и `firc_d2_ir_encode` пишут сразу в точный выходной буфер
  (без bytebuf + копии); сравнение canonical в `verify`/snapshot decode идёт
  потоково zero-allocation (`firc_d2_ir_canonical_check`); предел canonical —
  `FIRC_D2_CANONICAL_MAX_BYTES=96 KiB` (выведен из структурных лимитов).
- `firc_strategy_snapshot_encode` за один валидационный проход считает точную длину
  wire и проверяет все лимиты (entries/D2/512 KiB set/2 MiB serialized) до одной
  точной аллокации; IR пишется прямо в выход (`firc_d2_ir_encode_into`), без
  временной копии snapshot/IR.
- `firc_strategy_snapshot_decode` делает zero-allocation preflight (header/hash/
  структура/текст metadata/ID-digest/known D1/canonical SHA/IR inspect + per-entry
  64 KiB и aggregate 512 KiB budget) до аллокации массива записей; затем выделяет
  только возвращаемые объекты. `FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES = 0`:
  временного heap-workspace нет. `firc_strategy_snapshot_estimate` использует тот же
  preflight и ничего не аллоцирует.
- Allocator-instrumented тесты (`test_strategy_alloc`, Alpine aarch64 VM, `--wrap`):
  15 тестов, 69 931 assert, `-O2` и `-O0` pass (включая новый kind-контракт
  API-аргументов/NOMEM и batch per-source NOMEM == overall OTHER). Валидный decode набора из 32
  boundary-документов: `peak_delta == live_delta_после_decode <=
  firc_snapshot_resident_bytes`, transient workspace = 0; encode peak == длине
  snapshot; estimate peak = 0; IR decode peak == `firc_d2_ir_resident_bytes`; IR
  encode peak == wire length; canonicalize(NULL) peak = 0, с буфером peak =
  canonical_len. Отказы: truncated/trailing/header count 104/oversized >2 MiB/
  attacker-declared canonical_len=0x00ffffff с пересчитанным hash/bad IR — все
  отклоняются в preflight с peak delta = 0 и без утечек; также добавлен
  fault-injection batch-load (все индексы аллокаций → NOMEM, каталог/учёт/байты
  неизменны, утечек нет) и zero-alloc отказ compile при входе >2 MiB.

### 8.3 B-3 — структурированные DOC_LIMIT/SET_LIMIT и атомарная полная загрузка

- В `firc_strategy_error_t` добавлены `firc_strategy_error_kind_t kind`
  (`NONE`, `DOC_LIMIT`, `SET_LIMIT`, `DUPLICATE`, `OTHER`) и
  `firc_strategy_error_kind_str`; `firc_err_t` коды сохранены (`INVAL`/`LIMIT`/
  `EXIST`/`PROTO`/`NOMEM`). `why`/`field` остаются человекочитаемыми; вызывающие
  ветвятся по `kind`/коду. Классификация compile разделена явно: schema/parse/
  структурные и per-document-limit ошибки — `DOC_LIMIT` (включая non-NULL пустой
  документ), все `NOMEM`-пути (копия JSON-входа, asset decode/parse, metadata
  tags/строки, IR builder включая ранее неклассифицированный путь
  `parse_profile`→`add_profile`, canonicalize-аллокация, strategy calloc) —
  `OTHER`; невалидные API-аргументы (`out == NULL`, `body == NULL` при любом
  `len`) — `INVAL`/`OTHER` (контракт зафиксирован в `strategy.h`). Single add:
  per-strategy/структура — `DOC_LIMIT`, 32 D2/103 entries/512 KiB set/2 MiB
  serialized-metadata — `SET_LIMIT`, дубликат/коллизия — `DUPLICATE`, OOM/
  аргументы — `OTHER`; snapshot encode/decode/estimate используют те же классы
  (сигнатуры encode/decode принимают `firc_strategy_error_t *err`).
- В batch-load `source_result_kind()` дополнительно принудительно маппит код
  `NOMEM` в `OTHER` для `results[i].kind` (fallback от кода), а общий `err.kind`
  берётся из выбранной source-ошибки и согласован с кодом; обычная документная
  ошибка (`INVAL`/схема) остаётся `DOC_LIMIT`. Для mixed duplicate+collision
  общий `why` использует ID коллизионной группы (`first_collision_id`), а не
  первой duplicate-группы; выбор детерминирован сортировкой staging. Это
  исправление блокера B-3 и не-блокирующих замечаний аудита выполнено коммитом
  `c2218d822eaf42f1e2c16c88ed7334e3411652c6` поверх
  `52ce8704bd068da56547a2f1f64dcec7d81b7d9c`.
- Добавлен атомарный API полной загрузки
  `firc_strategy_catalog_load_d2_batch(catalog, sources, source_count, results, err)`
  и типы `firc_strategy_d2_source_t` / `firc_strategy_source_result_t`: все источники
  компилируются/проверяются в приватном staging (не более 32), сортируются по
  ID/digest, дубликаты/коллизии определяются детерминированно (все участники группы
  получают `DUPLICATE`/`EXIST`/`PROTO` и детерминированный `why`), каждый источник
  получает явный `results[i]` (`valid`, `staged`, `error`, `kind`, `field`, `why`,
  `id`) без silent skip. Любая per-document ошибка (`DOC_LIMIT`/схема/duplicate/
  collision) или `SET_LIMIT` (32 D2, 103 entries, 512 KiB unified set, 2 MiB
  aggregate metadata/serialized) отклоняет весь batch; каталог (включая D1 и ранее
  опубликованные записи) и его accounting не меняются, staged-стратегии
  освобождаются; при успехе все записи публикуются одной заменой массива.
  Приоритет общего результата: `SET_LIMIT` > `DUPLICATE` > `DOC_LIMIT`, коды/why
  независимы от порядка источников.
- Тесты в `test_strategy_boundary` (7 тестов, 1307 assert, включая обновлённый
  прогон): порядок A,B vs B,A даёт идентичный каталог/учёт и ownership; невалидный
  документ на позициях 0/1/2 — атомарный откат, `DOC_LIMIT/INVAL`, одинаковые
  overall kind/code/why, явный результат по каждому источнику; batch duplicate
  (A,A и существующий ID) — `DUPLICATE/EXIST` для всех участников, каталог
  неизменён; коллизия существующего ID с другим canonical — `DUPLICATE/PROTO`,
  `why` содержит «collision»; mixed duplicate+collision batch называет в общем
  `why` ID коллизионной группы; 33 валидных + невалидный в разных позициях —
  `SET_LIMIT` имеет приоритет и одинаков независимо от порядка; 32 boundary
  документов с +1 байтом: на каталоге с 31 существующим D2 проверяется
  doc-count-ветка (32 документа), а на свежем каталоге тот же forward/reverse
  batch проверяет именно 512 KiB resident-set-ветку (`why` содержит 524288/
  resident set) с атомарным откатом; каталог/учёт неизменны. Snapshot kind-тесты:
  malformed/truncated/hash — `DOC_LIMIT` (`INVAL`/`PROTO`), header count 104/D2
  33/over-set — `SET_LIMIT` (`LIMIT`), `why` непустой; `test_strategy_json`
  дополнительно проверяет `kind==DOC_LIMIT` на каждом отказе compile.
- Тесты kind-контракта в `test_strategy_alloc` (под `--wrap`): `compile out==NULL`
  и `body==NULL` -> `INVAL/OTHER`; non-NULL пустой документ и schema error остаются
  `DOC_LIMIT`; инъекция NOMEM в compile -> `NOMEM/OTHER` out=NULL без утечек;
  каждый NOMEM-индекс compile/add_d2_json проверяется как `OTHER`; batch с
  инъекцией NOMEM -> `results[0/1].error=NOMEM` и `kind=OTHER`, overall
  `NOMEM/OTHER`, каталог/учёт/байты неизменны; нормальный невалидный документ в
  batch остаётся `DOC_LIMIT/INVAL` (нет чрезмерно широкой переклассификации).

### 8.4 Проверки этого этапа (фактические команды/результаты)

- Хост (macOS arm64, Apple clang 21, strict flags `-std=c11 -O2 -Wall -Wextra
  -Wpedantic -Wconversion -Wshadow -Wformat=2 -Wundef -Wstrict-prototypes
  -Wmissing-prototypes -Werror`, стратегические TU + тесты): `test_strategy_json`
  10/10 (223 assert), `test_strategy_ir` 4/4 (102), `test_strategy_catalog` 5/5
  (4541), `test_strategy_snapshot` 2/2 (1369), `test_strategy_boundary` 7/7 (1307)
  — pass; `tests/strategy_archmatch.c` (собран с `limits.c`, `d1_fingerprint.c`,
  `ir.c`, `sha256.c`, `bytebuf.c`, `err.c`) — `strategy arch check ok`;
  `fuzz_d2_strategy.c` компилируется strict `-Werror`. `--wrap` на macOS ld64
  недоступен, поэтому `test_strategy_alloc` и fault-injection запускались в VM.
- Хост ASan+UBSan+float-cast-overflow (`clang -O1 -g -fsanitize=address,undefined,
  float-cast-overflow`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`):
  `test_strategy_json/ir/catalog/snapshot/boundary` — все pass (те же 10/4/5/2/7
  тестов; 223/102/4541/1369/1307 assert). ASan leak detection на macOS
  недоступен; утечки покрыты wrapped allocator в VM.
- Alpine aarch64 VM (`lima-firc`, gcc 14.2.0 musl, `-O2` strict `-Werror` и
  отдельно `-O0` для alloc): те же пять тестов + `test_strategy_alloc` 15/15
  (69 931 assert) с `-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,
  --wrap=free` — all pass, `-O2` и `-O0`; встроенные sanitizer-runtime в VM
  отсутствуют (gcc/clang не имеют libasan/libubsan/libclang_rt), поэтому
  sanitizer-прогон выполнен только на хосте. На финальном коммите
  `c2218d822eaf42f1e2c16c88ed7334e3411652c6` все шесть strategy-тестов
  пересобраны и перепрогнаны в VM на `-O2` и `-O0` (json 10/10 223, ir 4/4 102,
  catalog 5/5 4541, snapshot 2/2 1369, boundary 7/7 1307, alloc 15/15 69 931),
  плюс host ASan/UBSan `boundary` 7/7 1307.
- Полный backend `make test` в VM: `make -j4 BUILD=vm-aarch64
  CFLAGS_EXTRA="-I/tmp/vm-compat" LDFLAGS_EXTRA="/tmp/vm-compat/compat.o" test`
  на коммите `52ce8704bd068da56547a2f1f64dcec7d81b7d9c` собрал все тестовые
  бинарники (включая новый `test_strategy_boundary`) и успел прогнать 141/160
  бинарников с 0 `FAIL:` (в том числе все шесть `test_strategy_*`: alloc 14/14
  69 812 assert, boundary 7/7, catalog 5/5, ir 4/4, json 10/10, snapshot 2/2 —
  pass); прогон был остановлен по таймауту на длительном `test_tunrun` (логи
  `network change settled`/retry 60 s), поэтому оставшиеся 19 бинарников не
  проверены. После коммита `c2218d8` полный `make test` не перезапускался;
  перезапущены все шесть strategy-тестов (см. выше).
- Ограничения: cross-MIPS/QEMU и полный CI-workflow в этом этапе не
  перезапускались (изменения используют только явные LE/byte-операции и
  `sizeof`-accounting, переносимый между 32/64-bit; граничные тесты подбирают
  размеры динамически под accounting текущей ABI). Формулы §7.3 ранее считались по
  старым раздельным формулам и заменены §8.1.
