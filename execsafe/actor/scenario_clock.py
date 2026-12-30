"""Compatibility alias exposing actor_prompt for formal multi-harness runtime loaders."""
try:
    from .actor_input import actor_prompt
except ImportError:
    from actor_input import actor_prompt

__all__ = ["actor_prompt"]
