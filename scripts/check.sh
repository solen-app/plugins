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
  if [ -d "$plugin_dir" ]; then
    uv run --no-sync mypy --config-file pyproject.toml "$plugin_dir"
  fi
done
uv run --no-sync basedpyright
uv run --no-sync python scripts/plugin_review.py
uv run --no-sync pytest
