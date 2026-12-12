# AGENTS.md

lmnet is a statically linked Linux network toolbox in one executable (embedded iputils `ping`/`tracepath`, iperf3, plus structured `dns`, `dig`, `route`, `scan`, ... commands) and an `lmcode` host for lmscript.

## Relationships

```repo-map
repo: lmctl-ai/lmnet
depends_on: lmctl-ai/lmcode-cpp   # sdk.lock pin
```

## Start here

- Read `durable-memory/index.md` first (project memory).
- `README.md` documents the CLI; `schema/` holds the host declaration; `cpp/` the sources; `tests/` and `test.sh` the checks.

## Build and test

```sh
scripts/sync-iputils.sh && scripts/sync-iperf3.sh   # pinned upstream sources into third_party/ (git-ignored)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build                                 # produces build/lmnet
./test.sh
```

The SDK header is pinned by `sdk.lock` (`scripts/sync-sdk.sh`); upstream pins are in `iputils.lock` and `iperf3.lock`.

## Rules for agents

- Do not commit `third_party/` or build output.
- Keep the schema, `test.sh` parity checks and README in step with CLI changes.
- Never print or commit secrets. Do not touch `.github/workflows/` unless the task is CI.
- Update `durable-memory/` when behaviour changes; Markdown only, no emoji.
