#!/usr/bin/env bash
# 运行仓库全部静态检查与单元测试（需传入主仓库路径或设置 SOLEN_CORE_DIR 以注入最新 solen_plugin.py）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export UV_PYTHON="${UV_PYTHON:-3.12}"

SOLEN_CORE="${SOLEN_CORE_DIR:-}"
if [ -z "$SOLEN_CORE" ]; then
  if [ -f "$ROOT/../solen/crates/plugin/src/solen_plugin.py" ]; then
    SOLEN_CORE="$ROOT/../solen"
  elif [ -f "$ROOT/../hs-dlx/crates/plugin/src/solen_plugin.py" ]; then
    SOLEN_CORE="$ROOT/../hs-dlx"
  else
    echo "请设置 SOLEN_CORE_DIR 指向 solen-app/solen 检出目录" >&2
    exit 1
  fi
fi

mkdir -p "$ROOT/build/sdk"
cp "$SOLEN_CORE/crates/plugin/src/solen_plugin.py" "$ROOT/build/sdk/solen_plugin.py"

uv sync --locked
bash scripts/check_no_suppression.sh
uv run --no-sync ruff format --check scripts tests plugins examples
uv run --no-sync ruff check scripts tests plugins examples
uv run --no-sync mypy --config-file pyproject.toml scripts tests
for plugin_dir in plugins/* examples/*; do
  if [ -d "$plugin_dir" ] && compgen -G "$plugin_dir/*.py" > /dev/null; then
    uv run --no-sync mypy --config-file pyproject.toml "$plugin_dir"
  fi
done
uv run --no-sync basedpyright
uv run --no-sync python scripts/plugin_review.py

# TypeScript SDK（@solen/plugin-sdk）严格类型检查、构建、单测与示例单文件打包一致性核验
(
  cd "$ROOT/packages/plugin-sdk"
  if [ ! -d node_modules ] || [ package-lock.json -nt node_modules/.package-lock.json ]; then
    npm ci --no-audit --no-fund
  fi
  npm run typecheck
  npm run build
  ./node_modules/.bin/tsc -p "$ROOT/examples/ts-multi-instance/tsconfig.json" --noEmit
  node bin/solen-plugin-build.mjs check \
    --entry "$ROOT/examples/ts-multi-instance/src/index.ts" \
    --out "$ROOT/examples/ts-multi-instance/main.js"
  npm test
)

if [ -z "${SOLEN_QJS_BIN:-}" ]; then
  if [ -x "$SOLEN_CORE/third_party/runtime/dist/qjs" ]; then
    export SOLEN_QJS_BIN="$SOLEN_CORE/third_party/runtime/dist/qjs"
  elif [ -x "$SOLEN_CORE/third_party/runtime/dist/qjs.exe" ]; then
    export SOLEN_QJS_BIN="$SOLEN_CORE/third_party/runtime/dist/qjs.exe"
  fi
fi

uv run --no-sync pytest
