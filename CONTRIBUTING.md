# Contributing to NASFS

1. Build NASFS and run the tests and lint checks in [Operations](docs/OPERATIONS.md#локальные-проверки).
2. Update the relevant guide and header contracts in the same PR as any behavior
   change. Keep operational examples in the guides and API contracts next to
   their declarations.
3. Use English Conventional Commit subjects with an imperative summary,
   for example `docs: explain version checkpoints`.

The local HTML build uses CMake, Python 3.8 or later, and
[Doxygen 1.18.0](https://github.com/doxygen/doxygen/releases/tag/Release_1_18_0).

```sh
cmake -S . -B build-docs -DNASFS_DOCS_ONLY=ON
cmake --build build-docs --target docs
```

Open `build-docs/docs/html/index.html`. Mermaid renders in the browser and
loads from jsDelivr. Set `-DNASFS_DOCS_GRAPHVIZ=ON` at configure time if you
have Graphviz and want additional source graphs.
