"""Imports every module of the integration against a real Home Assistant.

hassfest and HACS only read the manifest, so neither can notice that the code asks Home Assistant for something it
doesn't have. This can: the entity descriptions are built at import, so a wrong device class or entity category fails
here.

    python tests/check_imports.py --requirements   # what Home Assistant's Bluetooth integrations need
    python tests/check_imports.py
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "custom_components.tuya_ble_lock"


def bluetooth_requirements() -> list[str]:
    """Home Assistant installs these per integration at run time, so a bare pip install lacks them."""
    import homeassistant.components

    components = Path(homeassistant.components.__file__).parent
    manifest = json.loads((ROOT / "custom_components" / "tuya_ble_lock" / "manifest.json").read_text())
    seen: set[str] = set()
    wanted: list[str] = list(manifest.get("requirements", []))
    todo = ["bluetooth", *manifest.get("dependencies", [])]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        found = json.loads((components / name / "manifest.json").read_text())
        wanted += found.get("requirements", [])
        todo += found.get("dependencies", []) + found.get("after_dependencies", [])
    return sorted(set(wanted))


def main() -> int:
    if "--requirements" in sys.argv:
        print("\n".join(bluetooth_requirements()))
        return 0
    sys.path.insert(0, str(ROOT))
    modules = sorted((ROOT / "custom_components" / "tuya_ble_lock").rglob("*.py"))
    failed = 0
    for path in modules:
        parts = path.relative_to(ROOT / "custom_components" / "tuya_ble_lock").with_suffix("").parts
        name = ".".join([PACKAGE, *[p for p in parts if p != "__init__"]])
        try:
            importlib.import_module(name)
        except Exception as err:  # noqa: BLE001 - every failure gets reported, not just the first
            failed += 1
            print(f"FAILED {name}: {type(err).__name__}: {err}")
        else:
            print(f"ok     {name}")
    if not modules or failed:
        print(f"{failed} of {len(modules)} modules failed to import")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
