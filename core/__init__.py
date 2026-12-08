# PortWatch core exports
"""Public names from the core package.

These are resolved lazily on first access. That matters at startup: the
launcher has to ask `core.netinfo` which network it is on *before* it decides
which database to open, and `config` computes the database path when it is
imported. Eager imports here would pull `config` in early and pin the wrong
database, so nothing is imported until someone actually asks for a name.
"""
import importlib

_EXPORTS = {
    "authorize_target": (".gate", "authorize_target"),
    "GateError": (".gate", "GateError"),
    "GATE_REJECTIONS": (".gate", "GATE_REJECTIONS"),
    "parse_nmap_xml": (".parser", "parse_nmap_xml"),
    "check_conformance": (".conformance", "check_conformance"),
    "RISKY_SERVICES": (".conformance", "RISKY_SERVICES"),
    "classify_severity": (".classifier", "classify_severity"),
    "classify_device": (".classifier", "classify_device"),
    "get_base_risk": (".classifier", "get_base_risk"),
    "SERVICE_RISK": (".classifier", "SERVICE_RISK"),
}

__all__ = list(_EXPORTS)


def __getattr__(name):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value