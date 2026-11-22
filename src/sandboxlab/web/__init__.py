"""Authenticated, dependency-free browser console for SandboxLab jobs."""

from .app import create_app, create_web_app

__all__ = ["create_app", "create_web_app"]
