# ADR-0004: Black Box Canonical Chains and Host Boundary Separation

Status: Accepted

## Context

Dyadic's Black Box (`core/dyadic_core/blackbox/`) uses RFC 8785 UTF-16-sorted canonical JSON, SHA-256 chain links seeded with `dyadic.blackbox.genesis/1:<run_id>`, salted SHA-256 content commitments (`dyadic.blackbox.commit/1\x00`), Ed25519 checkpoint signatures, and write-ahead enforcement before mutating side effects.

## Decision

1. **`dyadic.blackbox.bundle/1` Wire Parity**: `dyadic-lang`'s runtime produces Black Box event envelopes and signed bundles using the exact RFC 8785 canonical JSON algorithm, genesis prefix, commitment prefix, and Ed25519 checkpoint structure verified by Dyadic's existing standalone verifier (`standalone_verify.py`).
2. **Write-Ahead Audit Guarantee**: Under `mode enforce` / `audit write_ahead`, any IR node with `risk in {safe, mutate, danger}` must durably append its pre-execution audit event before the host effect adapter runs. If the audit sink fails, dispatch aborts closed before invoking external side effects.
3. **Host Runtime Driver Interface**: Storage, model inference providers, process sandboxes, and interactive approval prompts live behind narrow runtime host interfaces so local CLI execution, in-memory test harnesses, and distributed cloud workers (including the Dyadic API platform) run identical `.dyc` artifacts.
