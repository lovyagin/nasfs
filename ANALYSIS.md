# Анализ C-кода NASFS

Команды выполняются из корня. Для обзора реализации см. [карту кода](docs/ARCHITECTURE.md), для замечаний по проекту — [открытые замечания](docs/AUDIT.md).

## База компиляции и навигация в Codex

```sh
scripts/analyze/setup.sh
clangd --check=server/src/network/session.c --enable-config --tweaks=ExpandAutoType
```

`setup.sh` конфигурирует и собирает локальный Release в `build-lint`. `.clangd` и анализаторы по умолчанию используют `build-lint/compile_commands.json`. Корневая `compile_commands.json`, если нужна инструменту, может быть локальной ссылкой на ту же базу. Serena использует clangd для C. Повторяй настройку после изменения целей CMake и при переносе рабочего дерева между системами. Для отдельного профиля анализаторов задавай `NASFS_ANALYSIS_BUILD`. Для разовой проверки clangd с другой базой передай `--compile-commands-dir`.

Указание `--tweaks=ExpandAutoType` ограничивает проверку действий редактора в разовом `clangd --check`. Без него проверка может завершиться ошибкой `SwapBinaryOperands` из-за пересекающихся правок при раскрытии системных макросов. Обычная сборка и настройки фонового LSP-индекса используют свои стандартные параметры.

`.serena/project.yml` выбирает `cpp` и даёт ссылки на инструкции проекта. В сессии Codex сначала вызови `initial_instructions`, затем используй `s.lsp.find_symbol`, `s.lsp.find_referencing_symbols` и `s.lsp.get_symbols_overview` через `serena_repl`, если доступен REPL. Для диагностики локальной регистрации используй `codex mcp get serena`. При необходимости фоновый индекс можно подготовить командой `serena project index .`. [Инструкция Serena](https://oraios.github.io/serena/02-usage/020_running.html)

## Повторяемые прогоны

```sh
scripts/analyze/static.sh
scripts/analyze/sanitizers.sh
scripts/analyze/sanitizers.sh --thread
scripts/analyze/quick.sh
```

- `static.sh` последовательно запускает Cppcheck, clang-tidy с существующим набором правил CI и Clang Static Analyzer с компиляторными флагами из базы. Результаты лежат в `out/analysis`. Для Clang Static Analyzer там есть отдельный каталог с HTML-трассами. `CLANG` и `CLANG_TIDY` задают конкретные исполняемые файлы при необходимости. Ненулевой статус означает замечания, сбой или отсутствующий инструмент. Cppcheck может перечислять кандидатов на мёртвый код из сторонних заголовков и публичных API. Сверяй их с CMake-целями и ссылками на символ.
- `sanitizers.sh` собирает Debug с `ENABLE_DEBUG=ON`. По умолчанию запускаются модульные тесты. Чтобы пройти весь CTest, передай `-R '^(unit_|integration_)'`. Штатные сетевые тесты используют временные каталоги, динамические порты loopback и завершают свой сервер по PID. Часть fault injection работает только на Linux. Отдельный тест systemd использует порт 5252 и временный префикс. Для TSan передай `--thread`. Переменная `NASFS_SANITIZERS_BUILD` позволяет выбрать общий родительский каталог для отдельных сборок `asan-ubsan` и `tsan`. На Apple Clang запускай ASan с `ASAN_OPTIONS=detect_leaks=0`. Проверку утечек проводи в Linux-профиле.
- `quick.sh` запускает статический анализ и модульные тесты с ASan/UBSan, затем возвращает общий статус. Linux CI продолжает использовать собственный workflow.
- Для команд можно задать `NASFS_ANALYSIS_OUT`. Инструменты берутся из `PATH` или из локального `.cache/analyze/tools` (подкаталоги `bin`, `joern-cli`, `codeql`). Скрипты фиксируют ошибки в stdout/stderr и логах. Артефакты анализа и установленные пакеты игнорируются Git.

## Граф кода Joern

```sh
scripts/analyze/joern.sh update
scripts/analyze/joern.sh functions
scripts/analyze/joern.sh callers protocol_parse_frame
scripts/analyze/joern.sh callees session_dispatch_frame
scripts/analyze/joern.sh files
scripts/analyze/joern.sh inspect session_dispatch_frame
```

Команда `update` передаёт C-фронтенду снимок выбранной базы CMake через `--compilation-database`. Граф привязан к пути и содержимому базы, а также к содержимому исходников и заголовков проекта в области разбора. Если граф отсутствует или входы изменились, запросы требуют `update`. `inspect` выводит AST, рёбра CFG и пути от параметров к аргументам вызовов. Запросы выполняются в отдельных рабочих каталогах с логами. В графе есть прямые вызовы и узлы ссылок на функции. Вызов callback из планировщика libuv нужно связывать по месту регистрации и подтверждать кодом. Модель препроцессора Joern и разрешение внешних функций могут отличаться от Clang даже при одинаковой базе компиляции.

CLI с подготовленными Scala-запросами покрывает текущие задачи. Если понадобится MCP-обёртка, разумный интерфейс — фиксированные read-only запросы к готовому CPG по имени функции и относительному пути. Исполнение произвольной Scala и построение графа можно оставить в CLI. [Установка Joern](https://docs.joern.io/installation/), [Scala CLI](https://docs.joern.io/interpreter/), [data flow](https://docs.joern.io/cpgql/data-flow-steps/).

## Периодический анализ CodeQL

```sh
scripts/analyze/codeql.sh
```

Используй официальный платформенный bundle с совместимыми C/C++ query packs. В каждом прогоне с нуля создаются отдельный Ninja build и база CodeQL в каталоге `codeql.*`. Заранее созданная база компиляции не нужна. Запрос `compiled-files.ql` выгружает наблюдавшиеся единицы трансляции, скрипт сверяет уникальные пути с новой базой CMake. Стандартная suite `cpp-security-extended.qls` проверяет, в частности, память и потоки данных до файловых и других системных операций. Сохраняются CSV покрытия, SARIF результатов и диагностика извлечения. Переменная `CODEQL` задаёт путь к CLI. Дополнительные аргументы идут в CMake. Прогон предназначен для периодической проверки. [Установка и условия CodeQL](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli).

В этой рабочей копии проверенный прогон выполнялся на Ubuntu 24.04 ARM64 в отдельном профиле Colima `nasfs-analysis`. Зависимости в гостевой системе установлены проектным `.github/scripts/install-ubuntu-deps.sh`. Из корня NASFS в гостевой системе:

```sh
export NASFS_ANALYSIS_BUILD="$PWD/build-linux-analysis"
export NASFS_ANALYSIS_OUT="$PWD/out/analysis/linux"
export CODEQL="$PWD/.cache/analyze/tools/linux-arm64/codeql/codeql"
cmake -S . -B "$NASFS_ANALYSIS_BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DNASFS_INSTALL_SYSTEMD=OFF
scripts/analyze/codeql.sh
```

На macOS ARM64 CLI через Rosetta запускался. Под трассировкой стандартные инструменты Xcode CLT дали ошибку архитектуры `libxcrun`. При явных путях к arm64-компилятору, архиватору и линкеру сборка завершилась, но CodeQL захватил ноль исходников. Для глубокого анализа на этой машине используется Linux.

## Версии и происхождение инструментов

| Инструмент | Проверяемый запуск |
| --- | --- |
| CMake 4.4.4, Ninja 1.13.2 | `cmake --version`, `ninja --version`, конфигурация выше |
| Apple clangd 21.0.0, clangd 19.1.2 в Serena | `clangd --version`, `clangd --check=…`, `serena project index .` |
| Serena 2.1.0, Codex CLI 0.171.0 | `serena --version`, `codex mcp get serena` |
| Cppcheck 2.22.0 | `cppcheck --version` из каталога инструментов или `PATH`, `static.sh` |
| Apple Clang 21.0.0, Homebrew clang-tidy 23.1.3 | `clang --version`, `clang-tidy --version`, `static.sh` |
| Joern 4.0.689, OpenJDK 23.0.2 | `java -version`, `joern.sh update` и запросы выше |
| ShellCheck 0.11.0 | `shellcheck -x scripts/analyze/*.sh` |
| CodeQL bundle 2.27.5 | `codeql version` из каталога инструментов или `PATH`, `codeql.sh` |

На этой машине Cppcheck распакован из проверенных Homebrew bottles с tinyxml2 11.0.0 в `.cache/analyze/tools/bottles`. Для локального запуска перенастроена ссылка Mach-O на библиотеку в распакованном каталоге, выполнена ad hoc подпись, `cfg` доступен рядом с исполняемым файлом. На Linux годится пакет дистрибутива. Joern и CodeQL распакованы из архивов официальных релизов после сверки опубликованных контрольных сумм. Локальный `greadlink` для Joern на macOS указывает на системный `readlink` с поддержкой `-f`. [Cppcheck](https://cppcheck.sourceforge.io/), [Joern v4.0.689](https://github.com/joernio/joern/releases/tag/v4.0.689), [CodeQL bundle 2.27.5](https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.5).

## Проверки сборки

Запускай полный CTest и `make check` по [инструкции эксплуатации](docs/OPERATIONS.md#варианты-сборки). Для интеграций нужен отдельный CLI `openssl`. На macOS перед прогоном проверь порядок `PATH` и версию OpenSSL. Штатные проверки Ubuntu определены в [CI](.github/workflows/ci.yml). Сценарий systemd запускается отдельно с Linux user manager.

[История анализа](docs/history/ANALYSIS.md) · [Архив ревью](docs/history/AUDIT.md)
