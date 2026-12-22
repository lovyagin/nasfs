# Справка Doxygen и публикация Pages

[Карта кода](ARCHITECTURE.md) · [Эксплуатация](OPERATIONS.md)

Doxygen собирает HTML из README, действующих Markdown-глав, C-исходников и заголовков `common/`, `client/` и `server/`. Исторические отчёты доступны по ссылкам из действующих глав.

Для отдельной сборки нужны CMake, Doxygen 1.18.0 и Python 3.8 или новее. Обычная сборка программ и CTest не требуют этих инструментов документации.

```sh
cmake -S . -B build-docs -DNASFS_DOCS_ONLY=ON
cmake --build build-docs --target docs
```

Открой `build-docs/docs/html/index.html`. Цель `docs` проверяет локальные ссылки, якоря и ресурсы. Ссылки на файлы вне индекса, включая архив ревью, ведут в репозиторий. Для версий Pages они используют SHA проверенного коммита. Предупреждения Doxygen останавливают сборку. Mermaid загружается с jsDelivr при открытии страницы. Опция `-DNASFS_DOCS_GRAPHVIZ=ON` включает дополнительные графы и требует `dot`.

## Источники версий

CI собирает и проверяет HTML. Для push в `main`, `develop` и для поддерживаемых релизных тегов `vMAJOR.MINOR.PATCH` он сохраняет проверенный HTML и SHA коммита. После успешного CI workflow **Documentation Pages** сверяет актуальность ref, добавляет HTML к ранее опубликованным снимкам из ветки `pages-snapshots` и проверяет собранный сайт перед развёртыванием. Снимки соответствуют каталогам `main/`, `dev/` и `versions/<tag>/`. Переключатель показывает версии с готовым HTML и открывает соответствующую страницу либо главную страницу выбранной версии. После развёртывания workflow записывает обновлённый снимок обратно в `pages-snapshots`.

Для локального просмотра переключателя можно извлечь существующие снимки через `git archive` в отдельный каталог. Добавь туда локальный HTML как `dev/`, затем из корня проекта выполни команды.

```sh
python3 .github/scripts/render-pages.py /path/to/preview
python3 docs/check-html.py /path/to/preview
```

Для публикации на GitHub в **Settings → Pages → Build and deployment → Source** выбери **GitHub Actions**. Среда `github-pages` должна разрешать публикацию с используемых веток и тегов.
