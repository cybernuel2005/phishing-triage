# 0001 — Keep raw bytes and trust only the top-most Authentication-Results

**Date:** 2026-12-19
**Status:** accepted

## Context

Two facts about email decide how this tool parses a message:

- DKIM signatures cover the exact original bytes. Python's `email` package
  normalises headers and line endings, so a parsed-and-reserialised message can
  no longer be checked against its signature.
- `Authentication-Results` is a header any sender can add. When a message
  carries several, only the one written by the provider that actually received
  and checked it can be trusted — the top-most one.

## Decision

Read each file as bytes and parse from those bytes. Never re-serialise a
message before anything verifies its signature. When reading recorded results,
use the top-most `Authentication-Results` and ignore any added below it.

## Consequences

- The parser must handle four measured real-world header shapes: no
  `authserv-id` (Microsoft style), several `Authentication-Results` fields, SPF
  recorded only in `Received-SPF`, and `dmarc=none` as the normal case on
  hostile mail.
- Evidence pages show the header block as received, not a normalised copy.