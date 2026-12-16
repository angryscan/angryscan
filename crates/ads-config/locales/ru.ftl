# Angry Data Scanner — Русская локализация

# Предупреждения CLI, сводка, подсказки и ошибки
cli-warning-untrusted-pack = Предупреждение: загружен недоверенный пак '{ $pack_id }' из { $path } (key_id: { $key_id }).
cli-summary-title = Сводка сканирования
cli-summary-scan-id = ID скана
cli-summary-status = Статус
cli-summary-objects-total = Всего объектов
cli-summary-objects-affected = Объектов с находками
cli-summary-objects-clean = Чистых объектов
cli-summary-objects-skipped = Пропущено объектов
cli-summary-objects-errored = Объектов с ошибками
cli-summary-findings-total = Всего находок
cli-summary-distinct-values = Уникальных значений
cli-summary-duration = Длительность
cli-hint-resume-scan = Скан приостановлен; продолжите его командой --resume <SCAN_ULID> или экспортируйте без --group-by value.
cli-hint-reveal-on-export = Сырые значения не сохранялись в этом скане; передайте --reveal-on-export с доступным мастер-ключом для повторного извлечения.
cli-hint-allow-break-signatures = Документ содержит цифровую подпись OOXML; передайте --allow-break-signatures, чтобы снять подпись и выполнить маскирование.
cli-hint-stream-export-post-scan = Потоковый вывод поддерживает только jsonl, csv и sarif; для html или xlsx используйте `angryscan export` после завершения скана.
cli-error-config-invalid = Ошибка конфигурации: { $reason }
cli-error-pack-untrusted = Отклонён недоверенный пак { $path }: неизвестный ключ подписи Ed25519 (передайте --allow-untrusted-packs в режиме разработки).
cli-error-pack-invalid-signature = Проверка подписи пака { $path } не пройдена: некорректная подпись Ed25519.
cli-error-no-packs-found = Файлы .adspack не найдены ни в одном из настроенных каталогов паков.
cli-error-missing-passphrase = Для провайдера ключа по парольной фразе требуется пароль во время запуска.
cli-error-workspace-init = Не удалось инициализировать рабочее пространство: { $reason }
cli-error-credential-required = Требуются учётные данные: { $reason }
cli-error-plaintext-secret = Открытый секрет отклонён: { $reason }
cli-error-ephemeral-vault = Изменение хранилища секретов secrets/vault.enc запрещено при использовании эфемерного ключа.
cli-error-vault-key-mismatch = Мастер-ключ не подходит для secrets/vault.enc; укажите соответствующий мастер-ключ или выполните ротацию хранилища.
cli-error-secret-not-found = Секрет '{ $key }' не найден в secrets/vault.enc.
cli-error-connection-not-found = Профиль подключения '{ $id }' не найден.
cli-error-connector-not-installed = Коннектор '{ $plugin_id }', требуемый подключением '{ $connection_id }', не установлен.

# Статусы скана
scan-status-running = Выполняется
scan-status-paused = Приостановлен
scan-status-interrupted = Прерван
scan-status-completed = Завершён
scan-status-cancelled = Отменён
scan-status-failed = Ошибка

# Статусы объектов
object-status-affected = С находками
object-status-clean = Чисто
object-status-skipped = Пропущен
object-status-errored = Ошибка

# Уровни серьёзности
severity-low = Низкий
severity-medium = Средний
severity-high = Высокий
severity-critical = Критический

# Метаданные отчётов и листы XLSX
report-title = Отчёт Angry Data Scanner
report-scan-ulid = ULID скана
report-generated-at = Сформирован
report-scan-profile = Профиль сканирования
report-read-plan = План чтения
report-sheet-summary = Сводка
report-sheet-affected-objects = Затронутые объекты
report-sheet-distinct-values = Уникальные значения
report-sheet-findings = Находки
report-distinct-paused-note = Уникальные значения недоступны: скан приостановлен, и партиции distinct не финализированы. Завершите скан через --resume.

# Заголовки колонок отчётов
report-col-object = Объект
report-col-object-id = ID объекта
report-col-format = Формат
report-col-detector = Детектор
report-col-detector-key = Ключ детектора
report-col-category = Категория
report-col-jurisdiction = Юрисдикция
report-col-severity = Серьёзность
report-col-count = Количество
report-col-preview = Превью
report-col-value = Значение
report-col-status = Статус
report-col-locator = Локатор
report-col-path = Путь
report-col-encoding = Кодировка
report-col-reveal-status = Статус раскрытия
report-col-value-hmac = HMAC значения

# KPI-карточки HTML-отчёта
report-kpi-total-objects = Всего объектов
report-kpi-affected-objects = Затронуто объектов
report-kpi-clean-objects = Чистых объектов
report-kpi-skipped-objects = Пропущено объектов
report-kpi-errored-objects = Объектов с ошибками
report-kpi-total-findings = Всего вхождений
report-kpi-distinct-values = Уникальных значений
