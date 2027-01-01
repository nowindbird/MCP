# -*- coding: utf-8 -*-
"""mcp_audit - offline, dependency-free MCP tool-poisoning audit Skill core."""
__version__ = "1.0.0"


def __getattr__(name):
    """Lazily expose ``audit`` without eagerly importing submodules.

    Eager imports here would pre-load ``mcp_audit.capabilities`` into
    ``sys.modules`` before ``python -m mcp_audit.capabilities`` runs, which
    produces a runpy warning for reviewers. All internal code imports from the
    concrete submodules directly, so nothing else depends on this shortcut.
    """
    if name == "audit":
        from .audit import audit as _audit
        return _audit
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
