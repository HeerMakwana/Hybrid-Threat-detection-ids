"""Compatibility entry point for the repository's CSV live-traffic replay.

The implementation intentionally lives in simulation.py. This module preserves
the historical CLI/function name used by existing scripts and tests.
"""

from simulation import run_live_simulation

__all__ = ["run_live_simulation"]

