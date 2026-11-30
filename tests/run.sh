#!/bin/bash
# Runs the tests against a throwaway Home Assistant that uv builds in a temporary folder. No real lock, adapter or
# Home Assistant is touched. Needs uv (https://docs.astral.sh/uv/). Usage: bash tests/run.sh [pytest args]
# HA_VERSION and PYTHON pick the Home Assistant and Python to test against.
set -euo pipefail
cd "$(dirname "$0")/.."
# The default is the Home Assistant that the newest pytest-homeassistant-custom-component pins. With any other,
# uv falls back to a years-old test kit that fails on Python 3.14.
ha="homeassistant==${HA_VERSION:-2026.10.4}"
py="${PYTHON:-3.14}"

# Home Assistant installs an integration's requirements at run time, so the Bluetooth stack this integration
# depends on has to be asked for by name. check_imports.py reads the list from Home Assistant's own manifests.
withs=()
while IFS= read -r req; do
  [ -n "$req" ] && withs+=(--with "$req")
done < <(uv run --no-project --python "$py" --with "$ha" python -I tests/check_imports.py --requirements)

PYTHONDONTWRITEBYTECODE=1 uv run --no-project --python "$py" --with "$ha" "${withs[@]}" \
  --with pytest-homeassistant-custom-component \
  python -m pytest -q "$@"
