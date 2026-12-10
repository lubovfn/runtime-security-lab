# Runtime Security — Container Escape Detection

## 1. Назначение

Проект представляет собой отдельный лабораторный стенд
для обнаружения признаков выхода из контейнера
(Container Escape — MITRE ATT&CK T1611),
анализа событий безопасности и изоляции
потенциально скомпрометированных контейнеров.

Решение не требует развертывания SIEM.

## 2. Архитектура

- Ubuntu Server — операционная система.
- K3s — Kubernetes-кластер.
- containerd — контейнерный runtime.
- Tetragon — мониторинг и защита на уровне Linux Kernel.
- Flux CD — управление конфигурацией через GitOps.
- GitHub — хранение политик, скриптов и корреляций.
- GitHub Actions — автоматизированная проверка кода.
- Python — классификация событий безопасности.
- Kubernetes NetworkPolicy — сетевая изоляция Pod.
- Trivy — проверка образов на наличие уязвимостей.

## 3. Принцип работы

Tetragon использует eBPF для мониторинга системных
вызовов, процессов, файловых операций и сетевых
подключений на уровне ядра Linux.

При срабатывании политики формируется Raw Event
в формате JSON, содержащий:

- идентификатор процесса и родительского процесса;
- имя исполняемого файла;
- UID пользователя;
- Kubernetes namespace;
- Pod и Container ID;
- image digest;
- аргументы системного вызова;
- результат выполнения операции;
- имя политики и время события.

События передаются на классификацию и анализ.

## 4. Runtime Security Policies

| ID | Политика | Назначение |
|---|---|---|
| CE-001 | Namespace Access | Мониторинг setns |
| CE-002 | Suspicious Mount | Мониторинг mount |
| CE-003 | Pivot Root | Изменение корневой файловой системы |
| CE-004 | Runtime Socket | Подключения к runtime sockets |
| CE-005 | Namespace File Access | Доступ к namespace-файлам |
| CE-006 | Block Setns | Политика предотвращения namespace operations |

CE-001 — CE-005 работают в режиме мониторинга.

CE-006 поддерживает блокировку системного вызова
через Tetragon Override с возвратом EPERM.

После выявления False Positive при kubectl exec
политика CE-006 переведена в monitor mode.
Повторное включение enforcement требует tuning
и регрессионного тестирования.

## 5. Корреляция событий

Реализованы две модели корреляции:

- CORR-T1611-001 — анализ отдельных событий setns.
- CORR-T1611-002 — multi-signal корреляция
  нескольких Runtime Security Events.

Временное окно корреляции: 120 секунд.
Окно дедупликации: 600 секунд.

При анализе учитываются:

- Container ID и Pod UID;
- процесс и родительский процесс;
- тип и результат системного вызова;
- целевой namespace или socket;
- легитимные операции контейнерного runtime;
- дополнительные признаки подозрительной активности.

Одиночное срабатывание политики не считается
подтвержденным Container Escape.

Полноценная multi-signal корреляция представлена
псевдокодом. Python-классификатор реализует
первичный анализ отдельных событий.

## 6. Risk Scoring

| Сигнал | Баллы |
|---|---:|
| Namespace Access | 30 |
| Suspicious Mount | 20 |
| Pivot Root | 35 |
| Runtime Socket Access | 40 |
| Namespace File Access | 10 |
| Успешная подозрительная операция | +15 |
| Неуспешная операция | -15 |

| Score | Severity |
|---|---|
| 0–29 | Low |
| 30–49 | Medium |
| 50–79 | High |
| 80–100 | Critical |

Модель является эвристической и не отражает
математическую вероятность успешной атаки.

## 7. False Positive Management

При тестировании выявлены реальные сценарии
легитимной активности:

- операции containerd и runc;
- настройка oom_score_adj;
- чтение /proc/self/status;
- обычные IPv4-соединения K3s;
- операции с namespaces при kubectl exec.

Политика CE-005 оптимизирована для сокращения
избыточных файловых событий.

Для CE-004 учитывается socket family AF_UNIX
и целевой путь runtime socket.

Отсутствие Kubernetes metadata требует
дополнительного обогащения события.

Подавление алертов не должно приводить
к удалению оригинальных Raw Events.

## 8. Блокировка и изоляция Pod

Для реагирования предусмотрено два механизма.

### Runtime Enforcement

Tetragon может блокировать определенные
системные вызовы непосредственно на уровне ядра.

Политика CE-006 ограничена namespace runtime-lab
и Pod с меткой:

    security.runtime/enforcement=enabled

На текущем этапе CE-006 работает в monitor mode
для предотвращения блокировки легитимных
операций container runtime.

### Pod Quarantine

NetworkPolicy runtime-pod-quarantine применяется
к Pod с меткой:

    security.runtime/quarantine=enabled

Политика ограничивает входящий и исходящий трафик.
Pod продолжает работать, что позволяет сохранить
данные для последующего расследования.

Изоляция выполняется скриптом:

    bash scripts/quarantine-pod.sh runtime-test

Снятие карантина:

    bash scripts/release-pod.sh runtime-test

Проверка сетевой изоляции:

    bash scripts/test-quarantine.sh

Карантин выполняется вручную либо автоматически
через Response Controller после получения
подтвержденного incident record.

NetworkPolicy не заменяет изоляцию Kubernetes Node
при подтвержденном Container Escape.

## 9. Vulnerability Management

Trivy используется для проверки контейнерных
образов в GitHub Actions.

При обнаружении Critical CVE с доступным
исправлением security workflow завершается
с ошибкой.

Для предотвращения развертывания непроверенных
образов необходим обязательный CI status check
перед merge в основную ветку.

Наличие CVE само по себе не является основанием
для автоматической остановки работающего Pod.

При подтвержденной активной эксплуатации
предусмотрена изоляция Pod.

## 10. GitOps

Все Runtime Security Policies хранятся в GitHub.

Процесс изменения политик:

1. Изменение YAML-конфигурации.
2. Git commit и Pull Request.
3. Проверка через GitHub Actions.
4. Merge в main.
5. Синхронизация через Flux CD.
6. Загрузка политики в Tetragon.
7. Проверка состояния сенсора.

Rollback выполняется через Git revert
и повторную синхронизацию Flux CD.

Ручной карантин является операционным действием
Incident Response, а не изменением GitOps policy.

## 11. Проверка решения

Проверка Runtime Policies:

    kubectl exec -n kube-system ds/tetragon \
      -c tetragon -- tetra tracingpolicy list

Получение Raw Events:

    kubectl exec -n kube-system ds/tetragon \
      -c tetragon -- tetra getevents -o json

Проверка GitOps:

    flux get all -A

Запуск unit tests:

    python3 -m unittest discover \
      -s tests -p 'test_*.py' -v

## 12. Результаты и ограничения

- Tetragon развернут и работает.
- Шесть Runtime Security Policies загружены.
- GitOps синхронизация подтверждена.
- Получены реальные события хоста и контейнеров.
- Реальные False Positive Events проанализированы.
- Первоначальные семь unit tests успешно пройдены.
- NetworkPolicy для карантина развернута.
- Обнаружен и устранен блокирующий сценарий CE-006.
- Успешный Container Escape не выполнялся.
- Полноценная stateful корреляция описана псевдокодом.
- Automated Response Controller развернут через GitOps.
- Автоматическое применение quarantine label подтверждено.
- Обработан симулированный инцидент Container Escape.
- Полнота покрытия всех сценариев требует тестирования.

## 13. Automated Response Controller

Контроллер реализован на Python и развернут
в Kubernetes через Flux CD.

Функциональность:

- Получение подтвержденного incident record.
- Проверка типа инцидента.
- Проверка namespace и Pod UID.
- Проверка актуальности события.
- Проверка разрешения на автоматическое реагирование.
- Защита от повторной обработки последнего инцидента.
- Автоматическое применение quarantine label.
- Формирование JSON Audit Events.

Контроллер использует отдельный ServiceAccount
и ограниченный Kubernetes RBAC.

Поддерживаемые типы инцидентов:

- CONTAINER_ESCAPE_CONFIRMED
- ACTIVE_EXPLOITATION_CONFIRMED

### Результаты тестирования

- Response Controller: Running.
- Simulated Container Escape incident: Processed.
- Automatic quarantine action: Successful.
- GitOps deployment: Successful.
- Observed response time: approximately 11.9 seconds.

### Ограничения

Контроллер получает подтвержденные incident records
через Kubernetes ConfigMap.

Автоматическая передача событий из Tetragon
и stateful correlation engine требует интеграции.

Реальная эксплуатация Container Escape не выполнялась.
Тест подтверждает механизм автоматического реагирования,
а не успешный выход из контейнера.
