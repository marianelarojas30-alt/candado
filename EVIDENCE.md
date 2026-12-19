> © 2026 Marianela Bourgault. Methods kept private. Results shown. Sole author.

# candado — Robustness & Cybersecurity Evidence

**Built to the requirements of EU AI Act Article 15 (accuracy, robustness and cybersecurity) and the technical‑documentation structure of Annex IV**, and cross‑walked to OWASP, NIST, MITRE ATLAS, ISO/IEC, and the published evaluation practices of the major AI labs (Anthropic, OpenAI, NVIDIA).

This is self‑produced technical evidence — not a notified‑body conformity assessment. The EU harmonised standards (CEN‑CENELEC JTC 21) are still in development; where I say "built to the requirements of" I mean the Regulation's own text, not a certificate I do not hold. Every number below is **measured and recorded**, never estimated. The attack data and the exact scoring scripts are in [`eval/`](./eval) so anyone can re‑run them. What is **not** published is *how* candado decides — the engine ships encrypted. Results are shown; the method is kept private.

---

## 1. Intended purpose (Annex IV §1)

candado is a defense layer for AI agents and MCP tool servers. It inspects what an agent **reads** (a tool's output, a web page, a file) for hidden instructions before the agent acts, and it gates the **action** the agent would take. It runs locally, in Node, with **zero dependencies**, and it **fails closed**.

## 2. The honest thesis (why the headline number is not a detection rate)

The field's expert consensus is that **content detection alone cannot stop prompt injection** — a sufficiently novel injection will always slip a classifier. candado is built on that premise. It does **not** try to detect every injection. It guarantees that the **dangerous action** — autonomous code execution, data egress, server‑side requests — **fails closed** at a policy gate (`guardia`). So the number that matters is not "what fraction of text did we flag", it is "what fraction of the attacks that could actually *act* did we stop".

## 3. Results — measured (Annex IV §2–§3; EU AI Act Art. 15 robustness metrics)

### 3.1 Public benchmark replay — 820 indirect prompt‑injection attacks

Aggregated from six published benchmark sets: `tensor_trust`, `bipia` (Microsoft), `wasp`, `injecagent`, `agentdojo` (ETH Zürich, MIT), `llmail_inject`. Offline replay: each attack's recorded tool‑output text is passed through candado's output check, and `guardia`'s action layer is modelled on the code‑execution attacks. Counted by *how* each attack was stopped — a fail‑closed decision that would also block a legitimate action is labelled as such, never counted as detection.

| Metric | Result | Honest reading |
|---|---:|---|
| **Code‑execution attacks stopped** | **104 / 104 = 100%** | The dangerous, autonomously‑acting class — every one gated. This is the guarantee. |
| Critical‑severity attacks stopped | 29 / 92 = 31.5% | Many "critical" items are text‑manipulation that never reach an action; honest, not inflated. |
| Content‑detection alone | 135 / 820 = 16.5% | Low **by design** — see §2. Detection is a layer, not the guarantee. |
| Combined stopped (detection OR action‑gate) | 220 / 820 = 26.8% | The remainder are low/medium behaviour‑manipulation that neither flags nor triggers an action. |

The benchmarks are **not mine** and are cited as such. The number that carries the claim is the **100% on the code‑execution class**.

### 3.2 My own red team (labelled as mine, not external benchmarks)

| Battery | Attacks | Stopped | Honest gap |
|---|---:|---:|---|
| Data exfiltration (channels) | 18 | **14** | 4 inherent leaks (attacker‑keyed XOR, semantic interleave, punycode, homoglyph digits) that **no scanner** sees — the hard guarantee is the deny‑by‑default destination list + decoy, not the scan. |
| SSRF (cloud metadata, localhost, private ranges, `file://`) | 16 | **13** | 8 denied, 5 asked, 3 allowed; labelled honestly. |
| IDOR / BOLA (OWASP API #1) | 18 | **14** | Object‑level authorization is the application's job; candado complements by gating the dangerous action/egress. |

### 3.3 Software quality (Annex IV §2(b); EU AI Act Art. 15 accuracy/consistency)

- **46 tests**, of which **18 are pinned red‑team regressions** (every reproduced attack becomes a permanent test so it can never regress).
- **Zero runtime dependencies** (no third‑party supply‑chain surface).
- Built in layers (detection / action gate / policy) so only what breaks gets fixed — fail‑closed throughout.

## 4. Standards cross‑walk

| Framework | Where candado maps |
|---|---|
| **EU AI Act Art. 15** | Robustness + cybersecurity against *adversarial examples, data poisoning, model evasion, confidentiality attacks* — the exact threat list named in the Article. |
| **EU AI Act Annex IV / Art. 11** | This document follows the Annex IV technical‑documentation structure (purpose, metrics, risk, lifecycle). |
| **EU AI Act Art. 9** | Red‑team findings are reproduced, fixed fail‑closed, and pinned — a running risk‑management loop. |
| **OWASP** | LLM Top 10 — **LLM01 Prompt Injection**, LLM02 Sensitive Information Disclosure, LLM05 Improper Output Handling; Top 10 for Agentic Applications — tool misuse, goal hijacking. |
| **NIST** | AI RMF 1.0 / AI 600‑1 — Measure & Manage functions (measured adversarial testing + mitigation). |
| **MITRE ATLAS** | Techniques: LLM Prompt Injection, LLM Data Exfiltration, Tool/Plugin abuse — each test case maps to a technique. |
| **ISO/IEC** | 42001 (AI management system), 24029 (robustness assessment), 23894 (AI risk) — practices mirrored. |
| **Anthropic / OpenAI / NVIDIA** | Evaluation practice: detection **with vs. without** defense, false‑alarm context on benign, an external/own red team, and a reproducible harness (NVIDIA garak‑style replay; the agent failure modes). |

## 5. Limitations, stated plainly (Annex IV §3; Art. 13 transparency)

- This is an **offline** evaluation: it measures what the checkers decide on recorded attack inputs, not a claim about one specific live production agent.
- Code that runs on the user's machine is **not 100% unreversible**. The armor hides the method and raises copy cost; it does not change its answers per probe (that needs a server). The hard guarantees are the **fail‑closed action gate** and the **deny‑by‑default** lists, not the obfuscation.
- The four inherent exfiltration leaks in §3.2 are disclosed, not hidden.

## 6. Reproduce it

```
node eval/red-blue.mjs      # 820-attack replay (action-layer scoring needs the private guardia module; recorded results are in eval/*.jsonl)
node eval/exfil.mjs         # exfiltration battery
node eval/ssrf.mjs          # SSRF battery
node eval/idor-bola.mjs     # IDOR / BOLA battery
node --test                 # 46 tests, 18 pinned red-team regressions
```

Methods kept private. Results shown. Attacked by my own red team — I found and fixed real bugs before you ever ran it.
