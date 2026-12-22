---
name: c-filesystem-audit
description: Perform a read-only defensive audit of a C filesystem server, its client and wire protocol. Use for architecture, protocol validation, filesystem boundaries, memory and resource lifetime, concurrency, or unreachable code reviews.
---

# C filesystem audit

Audit source without changing implementation or deleting code. Read the repository's AGENTS.md and build configuration. Use Serena and clangd with the actual compilation database. Use Joern for CFG or data flow when available. Verify conclusions in source and record the build configuration and tool limitations.

1. Trace entry points, connection callbacks, framing and dispatch, authentication, authorization and filesystem calls. Map module dependencies and ownership of the session, buffers, async requests and descriptors.
2. Review protocol bounds, integer overflow, truncated packets, partial reads and writes, unknown commands, state transitions, allocation bounds and frame synchronization.
3. Review path traversal, symlinks, root confinement, authorization, canonicalization, TOCTOU, descriptor leaks and temporary files. Assess directory-relative openat and Linux openat2 for the supported systems. A prior realpath check alone leaves a race with later pathname resolution.
4. Review use-after-free, double-free, leaks, buffer/size overflow, pointer arithmetic and partial initialization cleanup. Trace close and error paths with requests outstanding.
5. Review races, deadlocks, lock ordering, concurrent removal/open, connection teardown and use-after-close. Include event-loop ordering and work on libuv's pool.
6. Review unused functions, modules and dependencies, declared operations without implementation, unreachable branches, duplicate paths and partial implementations. Check all build variants, callbacks and external entry points before classifying code as unused.

For every finding give severity, file and line, evidence, impact, a defensive verification method and remediation. Distinguish confirmed findings from hypotheses. Use source review, analyzer diagnostics and normal regression tests as evidence.
