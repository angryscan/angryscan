# m2-ab-bench

Воспроизводимый опциональный локальный A/B-стенд для сквозного файлового сканирования (`TXT + CSV + XLSX + DOCX + ZIP + 256 MiB` файл) `angryscan` **M2** (`ads-cli`) против read-only эталона **v1** (`angryscan-app`).

> **Важно (read-only инвариант):**
> `tools/m2-ab-bench/v1-file-runner/` не содержит `gradle-wrapper.jar` и `gradlew`, не использует `includeBuild` и **никогда не модифицирует** файлы в `angryscan-app` или `angryscan-core`. Предсобранные JAR-артефакты v1 подключаются строго в режиме чтения через `fileTree(...)` из `angryscan-app/desktop/build/compose/binaries/main/app/AngryDataScanner/lib/app`.

## Методика замера

1. **Единый смешанный корпус (`generate_corpus.py`):**
   - `sample.txt` (UTF-8 текст с ПДн);
   - `records.csv` (RFC 4180 CSV с ПДн);
   - `spreadsheet.xlsx` (валидный OOXML с `xl/sharedStrings.xml` и `xl/worksheets/sheet1.xml`);
   - `document.docx` (валидный OOXML `word/document.xml`);
   - `bundle.zip` (ZIP-архив со вложенными `TXT` и `CSV`);
   - `large_256mib.txt` (потоково сгенерированный файл `256 MiB` с валидными ПДн в начале, середине и конце).
   Все ПДн (10/12-значный ИНН, СНИЛС, карты с контрольной суммой Луна, телефон, email) генерируются детерминированно с валидными контрольными суммами и ключевыми словами.
2. **Паритет потоков (`--threads N`):** одинаковое фиксированное число рабочих потоков для M2 (`angryscan scan --threads N`) и v1 (`v1-file-runner --threads=N`, по умолчанию `min(4, cpu_count)`).
3. **Прогрев и медиана:** `1` warmup-прогон + `5` измеряемых итераций (`--warmup 1 --iterations 5`). Для M2 каждая итерация запускается в чистом временном `--workspace` с реальным `ScanStore` (`WAL` + индекс). Итоговая метрика — **медиана** времени (мс) и пропускной способности (`MB/s` и `MiB/s`), плюс пиковый RSS (`VmHWM` / `ru_maxrss`).

## Предварительные условия

- **M2:** Rust toolchain (для сборки `cargo build --release -p ads-cli`) и каталог с `.adspack` (по умолчанию автопоиск `../angryscan-detectors/dist`).
- **v1 (опционально):** локальная копия `angryscan-app` с собранным read-only дистрибутивом:
  ```bash
  /home/stellalupus/work/ads/angryscan-app/gradlew -p /home/stellalupus/work/ads/angryscan-app :desktop:createDistributable
  ```
  Если `angryscan-app` отсутствует, `run_ab_bench.py` выведет предупреждение и корректно завершится (`exit 0`) с результатами только для M2.

## Команды запуска

### 1. Сгенерировать корпус отдельно (опционально)

```bash
python3 tools/m2-ab-bench/generate_corpus.py --out-dir /tmp/m2-ab-corpus --large-mb 256
```

### 2. Полный A/B-прогон (M2 vs v1, 1 warmup + 5 итераций)

```bash
./tools/m2-ab-bench/run_ab_bench.py \
  --threads 4 \
  --warmup 1 \
  --iterations 5 \
  --large-mb 256 \
  --json-out /tmp/m2-ab-report.json
```

### 3. Прогон только M2 (в чистом окружении без `angryscan-app`)

```bash
./tools/m2-ab-bench/run_ab_bench.py \
  --skip-v1 \
  --packs /path/to/packs \
  --pubkey /path/to/official.pub
```

### 4. Прямой запуск `v1-file-runner` (read-only к `angryscan-app`)

```bash
/home/stellalupus/work/ads/angryscan-app/gradlew \
  -p tools/m2-ab-bench/v1-file-runner \
  -g "${GRADLE_USER_HOME:-$HOME/.gradle}" \
  -PangryscanAppDir=/home/stellalupus/work/ads/angryscan-app \
  run --args="--threads=4 --warmup=1 --iterations=5 --engine=v1-chain /tmp/m2-ab-corpus"
```
