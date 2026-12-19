# 0003 — Three verdicts from a fixed truth table

**Date:** 2026-12-19
**Status:** accepted

## Context

A triage queue needs a verdict per message the recipient can act on, without
pretending deterministic header checks prove a message safe. A binary
phishing/clean verdict turns "no evidence" into "clean", and an evidence-only
page makes every reader re-derive the same judgement differently.

## Decision

Each message gets one deterministic verdict — `phishing`, `cannot tell`, or
`clean` — from a fixed table, first match wins:

1. Any positive signal → `phishing`: the trusted top-most
   `Authentication-Results` records `spf=fail`/`softfail`, `dkim=fail`, or
   `dmarc=fail`; a non-mailing-list `From`/`Return-Path`/`Reply-To` mismatch;
   or a confusable/punycode sender domain or URL host against the configured
   protected-domain list.
2. No positive signal, and a trusted top-most `Authentication-Results` exists
   on a parseable message → `clean`.
3. No positive signal, and auth evidence is absent, untrusted, or unparseable
   → `cannot tell`.

`clean` means the checks ran and nothing fired, never "safe". `dmarc=none`,
auth `pass`, and lower or forged `Authentication-Results` are neutral. The
Received chain, URL extraction and defanging are evidence only. The queue is
ordered `phishing` → `cannot tell` → `clean`, and no LLM is in the verdict
path.

## Consequences

- Absence of an authentication header never produces `phishing`.
- `Date:` is never a verdict input or sort key.
- The acceptance gate is ten frozen emails — four obvious phishing, four
  obvious clean, and two hard phishing (a lookalike sender with passing
  authentication; a legitimate sender with a lookalike URL host). Zero wrong
  verdicts on the eight obvious, at most one `cannot tell` on the hard pair,
  and never `clean` on a phishing sample.
- The lookalike check needs one configurable protected-domain list (the
  organisation's own domain plus a short brand list).
