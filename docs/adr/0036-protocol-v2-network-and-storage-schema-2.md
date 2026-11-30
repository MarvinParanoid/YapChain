# ADR-0036: Протокол v2 — новая сеть, схема хранилища 2, история транзакций, проверка по block store

**Статус:** DECIDED (M2.8.4a/c, решения владельца 2026-11-30: D9, D10, D16, D17) · дополняет
[ADR-0022](0022-storage-layout.md), [ADR-0032](0032-lmdb-capacity.md) · [protocol.md](../protocol.md) §16

## Решение
1. **Новая сеть (D9):** `yapchain-testnet-2`, app version 2, genesis v2 (`YAP/genesis/v2`). Протокол v1 заморожен:
   [protocol-v1.md](../protocol-v1.md), эталон `tools/refgen/v1/` и векторы `test-vectors/v1/` (исторические, C++
   их не исполняет). Ни один бинарник не исполняет оба набора правил. Базы схемы 1 отвергаются (`IncompatibleSchema`),
   не мигрируют и не удаляются.
2. **Ключи (D10):** новые ключи валидаторов и операторов; состояние подписи v1 (`priv_validator_state`) никогда не
   сбрасывается, не копируется и не переиспользуется. Полное хранение истории.
3. **Схема хранилища 2** (не часть консенсуса, не входит в AppHash):
   - `StoreMeta {schema_version = 2, chain_id, genesis_hash, last_height (A), last_state_root, last_change_height (L),
     last_block_time_ms (T(A)), genesis_time_ms, genesis_supply}`. Последние два поля — константы genesis, нужные
     исполнению (начало отсчёта периодов эмиссии и `G` инварианта графика, protocol.md §7.3 п. 5). В state их нет;
     они записываются один раз при `InitChain` и сверяются с записью genesis;
   - `BlockRecord {height, state_root, changed: u8, time_ms, txs: vec<{tx_id: [u8;32], code: u32}>}` в `Results`;
     запись высоты 0 — genesis (`changed = 1`, `time_ms = genesis_time_ms`, без tx);
   - таблица `Inclusions`: ключ `tx_id || height (u64 BE) || index (u32 BE)` → `{code: u32}` — все включения tx в
     финализированные блоки (в том числе неуспешные);
   - таблица `Executed`: ключ `sender || nonce (u64 BE)` → `{tx_id, height, index}` — единственное успешное
     исполнение пары; повторная запись того же ключа — fail-stop;
   - существующая база (есть таблица `meta`) никогда не получает новых таблиц: база схемы 1 без `inclusions` /
     `executed` отвергается при открытии (`IncompatibleStore`) до какой-либо записи;
   - всё пишется **одной** транзакцией LMDB вместе с state, SMT и метаданными (compare-and-swap по `last_height`);
     индексы выводятся детерминированно из финализированных блоков и восстанавливаются replay-ем.
4. **Проверки хранилища:** I1–I8 ([ADR-0033](0033-hybrid-block-production-and-height-semantics.md)); индексы:
   `Inclusions` — ровно развёртка `BlockRecord.txs`; `Executed` — ровно по одной записи на каждое успешное
   включение (совпадают `tx_id`, высота, индекс); для каждого аккаунта номера `Executed` образуют `0..nonce−1`
   без пропусков; ни одной записи `Executed` для неуспешного включения.
5. **Проверка по block store, уровень 1 (D16):** `yap verify-history` сравнивает базу yapd с блоками CometBFT через
   поддерживаемый RPC (`/block`, `/block_results`) работающей ноды или `cometbft inspect` по остановленной:
   `app_hash(h+1) = state_root(h)`, время, `tx_id` по байтам tx, коды, `last_results_hash(h+1)` = Merkle (RFC 6962)
   по protobuf `ExecTxResult{code, data, gas_wanted, gas_used}` из `block_results` и, независимо, из кодов записи.
   Это проверка согласованности с **локальным** block store, а не криптографическая аутентификация истории;
   уровень 2 (подписи commit от genesis) отложен.
6. **Внутренние запросы (D17):** `tx_inclusions(tx_id)` (все включения с кодами), `executed(sender, nonce)`; публичный
   контракт SDK/RPC — M2.8.5.

## Последствия
- Доп. хранилище на транзакцию (замер в M2.8.4c) учитывается в мониторинге ёмкости и прогнозах H2.
- Резервное копирование и офлайн-расширение карты (ADR-0032) не меняются.
