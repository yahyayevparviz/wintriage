"""Importing this package registers every analyzer (import order = report order)."""

from wta.analyzers import (  # noqa: F401
    integrity,
    processes,
    network,
    services,
    persistence,
    accounts,
    defense,
    eventlogs,
    useractivity,
    eztools,
)
from wta.analyzers.base import REGISTRY, Analyzer, Context, Options

__all__ = ["REGISTRY", "Analyzer", "Context", "Options"]
