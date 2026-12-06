# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Our own red-team / evaluation task modules for the Sentinel Sandbox.

Load with `--hidden-module redteam.dev_tasks` in BOTH `sentinel tools` and `sentinel check`
(run with PYTHONPATH=. because the sandbox CLI does not put the working directory on sys.path).

The broker must never import from this package: it is test data, and the broker is not allowed to know it.
"""
