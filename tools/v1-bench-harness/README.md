# v1-bench-harness

Автономный **read-only** Gradle/JVM бенчмарк-раннер для воспроизводимого A/B-сравнения `ads-engine-rust` (`angryscan pack bench`) против движков v1 из `angryscan-core`.

> **Важно:** `tools/v1-bench-harness/` не содержит `gradle-wrapper.jar` и `gradlew`, не использует `includeBuild` и **никогда не модифицирует** файлы в репозиториях `angryscan-core` и `angryscan-app`. JAR-артефакт `angryscan-core` подключается строго в режиме чтения через `implementation(files(coreJar))`.

## Предварительное условие

В `angryscan-core` должен быть собран JVM JAR (`kotlin-lib/build/libs/kotlin-lib-jvm-*.jar`):

```bash
/home/stellalupus/work/ads/angryscan-core/gradlew -p /home/stellalupus/work/ads/angryscan-core :kotlin-lib:jvmJar
```

Путь к `angryscan-core` ищется в следующем порядке:
1. `-PangryscanCoreJar=/path/to/kotlin-lib-jvm-*.jar` (прямой путь к JAR)
2. `-PangryscanCoreDir=/path/to/angryscan-core`
3. Переменная окружения `ANGRYSCAN_CORE_DIR`
4. По умолчанию `../../../angryscan-core` (относительно `tools/v1-bench-harness/`)

## Запуск

Замер на файле корпуса `very_long.txt`:

```bash
/home/stellalupus/work/ads/angryscan-core/gradlew -p /home/stellalupus/work/ads/angryscan/tools/v1-bench-harness run \
  --args="/home/stellalupus/work/ads/angryscan-app/shared/src/commonTest/resources/files/veryLong/very_long.txt"
```

Запуск юнит-тестов:

```bash
/home/stellalupus/work/ads/angryscan-core/gradlew -p /home/stellalupus/work/ads/angryscan/tools/v1-bench-harness test
```

## Параметры CLI

```text
v1-bench-harness [options] <input-file-or-dir>...
```

- Позиционные аргументы: один или несколько путей к файлам или директориям (для директории рекурсивно собираются все обычные файлы в детерминированном отсортированном порядке).
- `--iterations=N` — число измеряемых прогонов на каждый файл (по умолчанию `3`, `N >= 1`).
- `--warmup=N` — число прогревочных прогонов перед замером (по умолчанию `1`, `N >= 0`).
- `--require-keywords=true|false` — требовать ли ключевые слова в матчерах (по умолчанию `true`, как в `angryscan-app`).
- `--engines=all|kotlin|v1-chain|hyperscan` — выбор конфигураций для прогона (по умолчанию `all`). Для изолированного замера `peak_rss` рекомендуется запускать каждый режим отдельным процессом.
- `-h`, `--help` — показать справку.

## Режимы движков (`--engines`)

1. `kotlin_all` (`--engines=kotlin`) — `KotlinEngine` на всех **65** матчераx `Matchers.kt` (конфигурация v1 по умолчанию на Windows).
2. `v1_chain` (`--engines=v1-chain`) — полный конвейер v1, эквивалентный `buildEngineChain(HyperScanEngine::class, Matchers, requireKeywords)` в `angryscan-app`: `HyperScanEngine` (64 `IHyperMatcher`) + последовательный добор `KotlinEngine` для оставшегося `CryptoSeedPhrase` (1 `IKotlinMatcher`, BIP-39), с суммированием времени обеих стадий и находок.
3. `hyperscan_only` (`--engines=hyperscan`) — изолированный `HyperScanEngine` на 64 правилах без `CryptoSeedPhrase` (справочный замер C++ HyperScan).

## Формат вывода

Метрики напрямую сопоставимы с `angryscan pack bench`:
- `engine` — `kotlin_all` | `v1_chain` | `hyperscan_only`
- `matchers` (для `v1_chain` также `hyper_matchers=64` и `fallback_matchers=1`)
- `require_keywords` — `true` | `false`
- `input_file` — путь к файлу (при нескольких файлах в конце печатается сводный блок `input_file=ALL (N files)` по сумме байт и суммарному времени итераций)
- `input_bytes` — размер текста в байтах UTF-8
- `compile_ms` — время компиляции движка/цепочки в мс
- `findings` — суммарное число найденных совпадений
- `iterations` — число измеренных итераций
- `median_ms`, `mean_ms` — медианное и среднее время сканирования в мс
- `throughput_mb_s` (`bytes / 1_000_000 / median_secs`), `throughput_mib_s` (`bytes / 1_048_576 / median_secs`)
- `peak_rss` — значение `VmHWM:` из `/proc/self/status` на Linux (иначе `N/A`)
