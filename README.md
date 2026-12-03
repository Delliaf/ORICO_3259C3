# ORICO 3259C3 — NAS Edition / Firmware Research

Обратное проектирование оригинальной прошивки JMicron JMS561U (маркировка со слов владельца), project 0565, версия 105.1.0.7, USB 152D:0561. Цель: надёжное хранение данных, корректная идентификация HDD/SSD, сохранение UASP и двух независимых LUN.

**Статус: исследование. Не прошивать.** Ни один модифицированный образ не утверждён для установки. Не использовать диски с личными данными для испытаний.

## Навигация

- [AGENTS.md](AGENTS.md) — обязательные правила для всех агентов.
- [STATUS.md](STATUS.md) — состояние работ, блокеры, следующие шаги.
- [ROADMAP.md](ROADMAP.md) — независимые направления и критерии завершения.
- [CHANGELOG.md](CHANGELOG.md) — история изменений проекта.
- [docs/findings/INDEX.md](docs/findings/INDEX.md) — реестр находок по постоянным ID.
- [docs/audit/REPORT_RU.md](docs/audit/REPORT_RU.md) — исходный технический аудит 0.1.
- [docs/architecture.md](docs/architecture.md) — карта адресов и соглашения.
- [docs/workflow.md](docs/workflow.md) — параллельная работа и передачи задач.
- [docs/validation.md](docs/validation.md) — тестирование и критерии допуска.
- [firmware/baseline.json](firmware/baseline.json) — эталонный SHA-256 и параметры.
- [tools/README.md](tools/README.md) — воспроизведение анализа.
- [GitHub Issues](https://github.com/Delliaf/ORICO_3259C3/issues) — рабочая очередь.

Документация на русском; стабильные идентификаторы, код и имена файлов — ASCII. Репозиторий является единственным источником актуального состояния. Исходные образы и личные логи хранятся локально вне Git.

## Cross-stream coordination (2026-12-02)
- [WORKSTREAMS.md](WORKSTREAMS.md) — dated index of current research PRs, pinned commits, next steps.
- [ARTIFACTS.md](ARTIFACTS.md) — owner-local input inventory, never upload originals.
- [Shared evidence indexes](shared/README.md) — versioned partial register/symbol/ABI references.
- [Coordination manifest and check](coordination/README.md) — reproducible research snapshots; no release approval.

## Current research checkpoint (2026-12-03)
- [Current inventory](coordination/current.json) — five active PRs, accepted historical research and remaining issues.
- [Physical board](hardware/BOARD-20261203.md) — W06 identification; wiring and physical validation deferred.
- Historical integration snapshot and resource archive are not release branches. No approved firmware image.

## Governance and recovery package (ADR-0003)
- [Architect strategic index](docs/architect/README.md) — project DNA, technical model, strategy, risks and handoff.
- [Governance](docs/architect/GOVERNANCE.md), [role bootstrap](docs/management/roles.json), [permanent roles](docs/management/ROLES.md), [memory and chat recovery](docs/management/MEMORY.md).
- [Process](docs/management/PROCESS.md), [knowledge architecture](docs/management/KNOWLEDGE.md), [canonical source plan](docs/management/SOURCE_PROJECT.md), [metrics](docs/management/METRICS.md), [transition](docs/management/TRANSITION.md).
Design activated by acceptance in main and explicit ownership handoff; existing work continues. No firmware or hardware authorization.
