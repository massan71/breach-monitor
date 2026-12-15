"""Red Pill connectors. Built-in connectors live in the modules below; any other .py file in this
folder is loaded as a drop-in plugin (see README.md). Status of every connector: core.REGISTRY."""
import importlib, os, pkgutil, sys
from . import core, ransomware, vulns, feeds, iocs, breaches, ai, groupintel, isc, patchday, supplychain, exposure  # noqa: F401  (built-in connectors)

BUILTIN = {"core", "ransomware", "vulns", "feeds", "iocs", "breaches", "ai", "groupintel", "isc", "patchday", "supplychain", "exposure"}

def load_plugins():
    """Import every other module in this folder; their @source(..., output=...) connectors register themselves."""
    loaded = []
    for m in pkgutil.iter_modules([os.path.dirname(__file__)]):
        if m.name in BUILTIN or m.name.startswith("_"):
            continue
        try:
            importlib.import_module(f"{__name__}.{m.name}")
            loaded.append(m.name)
        except Exception as e:  # a broken plugin never stops the update
            core.errors.append(f"plugin {m.name}: {e}")
            print(f"[error] plugin {m.name}: {e}", file=sys.stderr)
    return loaded
