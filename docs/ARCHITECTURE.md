# Карта кода NASFS

[README](../README.md) · [Инструкции проекта](../AGENTS.md) · [Анализ](../ANALYSIS.md) · [Открытые замечания](AUDIT.md)

| Участок | Где начать |
| --- | --- |
| CLI и клиентский API | [client/src/main.c](../client/src/main.c) разбирает команды и окружение. [nasfs_client.h](../client/include/nasfs_client.h) объявляет `nasfs_client_run`, сессию чтения, операции, результаты и callbacks. [client/src/client.c](../client/src/client.c) ведёт соединение и очередь, шифрует PUT и проверяет, расшифровывает и публикует GET |
| Запуск сервера | [server/src/main.c](../server/src/main.c) читает конфиг, загружает ключи, отделяет демон, открывает каталог версий и запускает listener. [daemon.c](../server/src/utils/daemon.c) реализует fork и подтверждение готовности |
| TCP-сессия | [session.c](../server/src/network/session.c) владеет TCP, буфером приёма, handshake и AUTH. `session_on_read → process_session_frames → protocol_parse_frame → session_dispatch_frame` приводит к `nasfs_file_service_dispatch` |
| Файловый сервис | [file_service.c](../server/src/file_service.c) открывает версии, проверяет записи PUT, планирует файловые запросы и передаёт GET. Контекст [file_service.h](../server/include/file_service.h) входит в серверную сессию |
| Каталог и контейнеры | [version_store.c](../server/src/version_store.c) владеет SQLite, staging, квотой, контрольными точками и публикацией. [storage.c](../server/src/storage.c) разбирает сетевые имена |
| Общий код | [protocol.c](../common/src/protocol.c) кодирует кадры и строки индекса. [version.c](../common/src/version.c) описывает заголовок, доказательство и раскладку контейнера. [handshake.c](../common/src/handshake.c), [auth.c](../common/src/auth.c), [pake.c](../common/src/pake.c), [crypto_engine.c](../common/src/crypto_engine.c) и [ecc.c](../common/src/ecc.c) обслуживают защищённый канал, вход и файловые операции |

CMake строит `nasfs_server` и `nasfs_client` с общей статической библиотекой `nasfs_common`. Клиентская реализация входит в статическую цель `nasfs_client_api`. Autotools компилирует CLI и его API в один бинарник и использует общую `libnasfs_common.a`. ECC входит в общий код обеих сборок и вызывается при передаче. Отдельная цель `test_ecc` зарегистрирована в CMake. [CMake](../CMakeLists.txt), [клиент Autotools](../client/Makefile.am), [общий код Autotools](../common/Makefile.am), [тесты Autotools](../tests/Makefile.am).

- [Протокол](PROTOCOL.md) описывает handshake, AUTH, кадры и переходы сессии.
- [Передача и хранение](TRANSFERS.md) показывает вызовы PUT/GET, формат контейнера, публикацию и владение ресурсами.
- [Версионные передачи](VERSIONED_TRANSFERS.md) описывают команды, диапазоны, возобновление, ECC и стенд для измерений.
- [Кэш чтения](READ_CACHE.md) описывает LRU, лимит памяти и замеры.
- [Эксплуатация](OPERATIONS.md) описывает сборку, запуск и зарегистрированные проверки.
- [Doxygen и Pages](DOXYGEN.md) описывает сборку справки и публикацию версий.
