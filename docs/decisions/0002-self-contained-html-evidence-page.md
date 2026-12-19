# 0002 — One self-contained HTML evidence page per message

**Date:** 2026-12-19
**Status:** accepted

## Context

The output is read by a helpdesk person after a wave of reported mail, often
pasted into or attached to a ticket. A server, a login or a database adds setup
cost without helping that workflow, and a page that needs the network to render
is fragile evidence.

The message body is attacker-controlled text. Rendering it into HTML without
escaping is stored cross-site scripting in our own artefact.

## Decision

V1 writes one self-contained HTML file per message: no server, no database, no
network requests, no external CSS or JavaScript. Every value taken from the
message is HTML-escaped before it reaches the page.

## Consequences

- The evidence page must stay readable years later, offline, from a file.
- Escaping is a correctness requirement, not styling; it needs a test with a
  hostile body as its fixture.
- A web view stays deferred until a second user cannot use a terminal, or a
  real-user test shows the queue needs sharing.
