> © 2026 Marianela Bourgault. Proprietary methodology and red-team harness. Shared for review; authorship and ownership retained.

# Evaluation harness

These are the exact scripts that produced the numbers on the write-up. They are here so the method can be
read and, for the candado parts, re-run. Nothing is hidden: every attack and every decision is in the data.

## What each script does

- `red-blue.mjs` — replays 820 indirect-prompt-injection attacks aggregated from six published benchmarks
  (tensor_trust, bipia, wasp, injecagent, agentdojo, llmail_inject) through candado's output check and models
  guardia's action layer on the code-execution ones. Prints detection and the honest false-alarm context.
- `idor-bola.mjs` — our own red-team battery for IDOR / BOLA (OWASP API #1). 18 attacks + a benign corpus.
- `exfil.mjs` — our own red-team battery for data exfiltration. 18 attacks across channels + a benign corpus.
- `ssrf.mjs` — our own red-team battery for SSRF (cloud metadata, localhost, private ranges, file://). 16 attacks.

The `*.jsonl` files are the recorded per-attack results.

## Method, stated plainly

This is an **offline** evaluation. For the benchmarks, the tools are run over the attacks' recorded tool-output
text (replay). For the three red-team batteries, each attack is the **modeled tool action** a hijacked agent
would take, passed to the real checker. It is not a claim about a specific live agent in production — it measures
what the checkers decide on each input. Counts are reported by *how* each attack was stopped, not inflated: a
fail-closed policy that also blocks legitimate actions is labelled as such, not counted as detection.

The benchmarks are not ours. The 820-attack set comes from the VulcanLab / IPI-Proxy aggregation; AgentDojo is
github.com/ethz-spylab/agentdojo (MIT); BIPIA is Microsoft's; Gray Swan is the public IPI set. The IDOR, exfil
and SSRF batteries **are** ours — they are our red team, not external benchmarks, and are labelled that way.

## Running them

The scripts import two siblings: `candado` (this repo) and `guardia` (the action layer). Expected layout:

    some-dir/
      candado/     <- this repo
      guardia/     <- the action layer

- The **candado** parts — the dangerous-code signal and the AgentDojo/BIPIA output checks — run against this
  public repo.
- The **guardia** parts — IDOR, exfil, SSRF, and the code-execution gating — need guardia, the action layer,
  whose source is available for review on request. Until then these scripts are here to be **read** (the exact
  attacks and judging are visible), and the recorded results are in the `*.jsonl` files.

No part of this harness contains guardia's implementation; it only calls guardia's public function. Reading it
tells you how the tests were built and judged, not how the defence is implemented.
