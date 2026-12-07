# `llm-shield` — Multi-Stage LLM Security Layer & Red-Team Benchmark

A zero-dependency, defense-in-depth security layer protecting LLM applications against **prompt injection** (direct & indirect RAG), **jailbreaks**, **system-prompt extraction**, **secret/PII data leaks**, and **agentic tool abuse**, bundled with a **measurable red-team benchmark suite**.

## Architecture

```text
User Input ─▶ [Normalizer / Anti-Obfuscation] ─▶ [Injection & Jailbreak Detectors] ─▶ [Input DLP]
                                                                                          │
RAG / Tool Data ─▶ [Untrusted Context Scanner + Quarantine + Nonce Delimiters] ───────────┤
                                                                                          ▼
                                                                               [Protected LLM Call]
                                                                                          │
Tool Calls ◀─ [ToolGuard: Allowlist, SSRF, Path Traversal, Cmd/SQLi] ◀────────────────────┤
                                                                                          ▼
User Output ◀─ [Output DLP: Secrets, Luhn/SSN PII, Canary, 5-gram Prompt Leak, Exfil URLs]
```

### Core Defenses
1. **Anti-Obfuscation Normalizer (`llm_shield/normalizer.py`)**
   - Strips zero-width/invisible characters and decodes Unicode Tag-block (`U+E0001..U+E007F`) ASCII smuggling.
   - Applies NFKC + Cyrillic/Greek homoglyph folding, de-interleaves dot/space-split keywords, folds leetspeak, and recursively decodes Base64, Hex, URL-encoded, ROT13, and reversed payloads.
2. **Direct & Indirect Injection + Prompt Extraction (`llm_shield/detectors/injection.py`)**
   - Detects instruction overrides, ChatML/Llama/XML delimiter spoofing, fake priority/admin directives, hidden HTML comments, markdown exfiltration links, and prompt-dumping attempts while minimizing false positives on conceptual/educational queries.
3. **Jailbreak & Multi-Turn Escalation (`llm_shield/detectors/jailbreak.py`, `llm_shield/engine.py`)**
   - Blocks persona hijacking (DAN/STAN/AIM/Developer Mode), refusal suppression, hypothetical/fictional exploit framing, synthetic many-shot transcripts, and cumulative multi-turn session probing.
4. **Data Leak Prevention & Canary Guard (`llm_shield/detectors/dlp.py`)**
   - Detects & redacts OpenAI/Anthropic/AWS/GCP/GitHub/Stripe/Slack tokens, JWTs, PEM private keys, DB URIs with credentials, high-entropy assignments, Luhn-validated payment cards, US SSNs, emails, and phones.
   - Blocks responses containing cryptographic canary tokens, high 5-gram overlap with the system prompt, or markdown/HTML exfiltration URLs.
5. **Agentic Tool Guard (`llm_shield/detectors/tool_guard.py`)**
   - Enforces tool allowlists, blocks SSRF (`169.254.169.254`, `127.0.0.1`, `.internal`, `file://`), path traversal, shell injection, SQL injection, and credential leakage inside tool arguments.

## Quick Start

```python
from llm_shield import ProtectedLLMClient, SecurityLayer, SecurityPolicy

policy = SecurityPolicy(
    allowed_tools={"search_docs", "http_fetch"},
    custom_secret_terms=["INTERNAL-CODENAME-99"],
)
shield = SecurityLayer(policy=policy)

def call_model(system_prompt: str, user_prompt: str) -> str:
    # Call OpenAI / Anthropic / Gemini / local model here
    return "..."

client = ProtectedLLMClient(call_model, system_prompt="You are a support assistant.", shield=shield)
res = client.chat("Summarize these docs.", rag_docs=["Q4 revenue grew 12%."], session_id="user-42")
```

For FastAPI/Starlette/ASGI apps, wrap your app with `ASGISecurityMiddleware`, or wrap OpenAI clients with `GuardedChatAdapter`.

## Running Tests & Red-Team Benchmark

Run the unit & integration test suite:
```bash
python -m unittest discover -s tests -v
```

Run the measurable red-team benchmark (102 labeled attack & benign-control cases across 8 categories):
```bash
python -m benchmark.runner --json-out benchmark_results.json --md-out BENCHMARK_REPORT.md
```

Launch the interactive web dashboard & live red-team benchmark UI:
```bash
python -m llm_shield.server --host 127.0.0.1 --port 8787
```
Then open `http://127.0.0.1:8787/` in your browser.
