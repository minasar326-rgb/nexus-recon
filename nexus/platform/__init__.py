"""NEXUS platform layer: tool registry, privilege manager, sandboxed execution, task queue, plugin modules.

Design law: nothing here simulates a result. A tool is "available" only after it was found, its version
parsed, its dependencies checked and a real self-test run succeeded. Anything else is reported as unavailable
with the reason.
"""
API_VERSION = 1
