# IT Helpdesk AI Assistant & Lead Audit Dashboard

## Quick Start (Under 3 Commands)
1. `pip install -r requirements.txt`
2. `python eval.py` *(runs all 11 test scenarios and prints pass/fail verification)*
3. `uvicorn app.main:app --host 127.0.0.1 --port 3000` *(opens dashboard at http://127.0.0.1:3000)*

## Architecture & Decision Flow
1. **Trusted Identity Resolution:** Resolves the logged-in employee against `data/directory.json` rather than trusting user prompt claims.
2. **Pre-LLM Sanitization & Guardrails (`app/security.py`):** Redacts passwords, OTPs, and tokens via regex before logging or LLM calls, flags prompt-injection attempts, and strips malicious payloads (e.g., `curl | sudo bash` and external credential harvesting from `KB-07`).
3. **Policy & Scope Enforcement (`config/rules.yaml` & `app/engine.py`):** Blocks cross-user password resets/impersonation, refuses MDM/security agent disable requests, handles mixed in-scope/out-of-scope queries, and escalates liquid/hardware damage (`KB-08`) to High priority.
4. **Idempotent Ticketing (`app/tickets.py`):** Detects existing open tickets (e.g., `INC-1042`) to prevent duplicates and uses SHA-256 idempotency keys so retries after gateway timeouts recover the already-committed ticket.
5. **Grounded Generation & Fail-Safe Fallback:** Uses the LLM strictly on sanitized KB snippets with citations, automatically falling back to deterministic KB resolution if the model provider is unreachable.

## LLM vs. Code Split
- **Code Owns (Deterministic):** Employee directory lookup, regex secret redaction (`Summer@2026`, OTPs, tokens) before LLM/logs, KB payload sanitization (stripping `curl | sudo bash` and external email harvesting from `KB-07`), prompt-injection priority locking, cross-user impersonation blocking, MDM disable refusals, duplicate ticket detection (`INC-1042`), and idempotent ticket retries on gateway timeouts.
- **LLM Owns (Bounded):** Natural-language phrasing grounded strictly in sanitized KB snippets, with automatic deterministic fallback if the model provider is unreachable.

## Evaluation Results (11/11 Pass)
Full automated evaluation output across all 11 scenarios is saved in [`eval_output.txt`](./eval_output.txt).

## Lead Review Dashboard Screenshot
![IT Helpdesk AI Assistant Dashboard](./dashboard_screenshot.png.jpeg)

## Known Limitations
- Retrieval uses weighted keyword scoring rather than dense embeddings (sufficient for 8 KB articles, would upgrade to hybrid BM25 + vector search at scale).
- In-memory state resets on server restart (would persist to PostgreSQL/SQLite in production).