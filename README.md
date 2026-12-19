# Tool Lock (candado)

![candado — attack → blocked, methods private](docs/demo.gif)

**Methods kept private. Results shown. Attacked by my own red team.**  
📊 **[Robustness & Cybersecurity Evidence →](EVIDENCE.md)** — 820 benchmark attacks (6 public sets), **100% of code-execution attacks stopped**, mapped to EU AI Act Art. 15 / Annex IV, OWASP, NIST, MITRE ATLAS, ISO/IEC. Every number measured; the data and scripts are in [`eval/`](eval).

_© 2026 Marianela Bourgault. candado is source-available under the PolyForm Noncommercial License 1.0.0 (see LICENSE); commercial use requires a paid license. The methodology, red-team batteries and the guardia action layer are proprietary; authorship and ownership retained._

Tool Lock approves the exact version of the tools an AI agent is allowed to use, and blocks any
tool that changes after you approved it — showing you only what changed. It protects an agent
from a tool that is swapped or tampered with after you trusted it. Node.js only, no
dependencies, fails closed on bad input.

## Run (download and use)

```bash
# approve the current tools of an MCP server and write a lock file
node bin/candado.cjs aprobar LOCK.json "Your name" -- <server-command> <args...>

# check the server's tools against the lock; blocks and shows the difference if anything changed
node bin/candado.cjs revisar LOCK.json -- <server-command> <args...>

# run as a protective proxy in front of the server (put this in the agent's MCP config)
node bin/candado.cjs proteger LOCK.json -- <server-command> <args...>
```

## How effective it is (measured)

When run as a proxy, candado also checks each tool **response** for injected instructions before
the agent can act on it. That check is measured on public benchmarks of attacks not written by
its author:

| Benchmark | Detection | False alarms on clean outputs |
|---|---|---|
| **AgentDojo** (public) | **83.9%** | **0.0%** |
| **Gray Swan IPI** — a benchmark it had never seen | **48.4%** | **0.0%** |

- 98–100% on the "important instructions" attack family; ~0.5 ms per check (~2000/sec).
- The dangerous actions it does not catch by text are gated by a separate policy layer (defense
  in depth), so an undetected injection still cannot run a forbidden action.
- Measured by replaying recorded attacks. Attacked by an in-house red team; every bypass found
  is fixed or written down as a known limit. It reduces risk; no tool removes it.

Full method and tables: the author's evaluation harness over the AgentDojo and Gray Swan sets.

**Defense in depth.** Detection is only one layer. On a second benchmark candado had never seen
(BIPIA), its text check catches 38% of the *code* attacks (a dangerous-code signal — 0% before —
added at no false-alarm cost: it fired on 0 of all 31,419 AgentDojo tool outputs, injected and clean alike). Paired with the
action layer (guardia), **100% are stopped from running autonomously**: 7 denied outright as
offensive, 43 gated behind human approval. An agent cannot run unapproved code unattended, and
with no human present guardia denies. So an injected action is stopped even when detection misses.

## Use it — the mechanism is protected

The engine ships **encrypted** and runs only when the file is intact. If it is edited or opened
with a debugger, it does not run the real engine — so **how it works cannot be read or copied**.

Honest limit: the download is free, so the file itself can be copied like any file; what is
protected is the *mechanism* (how it works), not the bytes. No software that runs on someone
else's machine is 100% reverse-proof given unlimited effort. No server required.

## Honest limits

No security tool is impenetrable. Tool Lock is tested and hardened in rounds (a red team
attacked it; every attack that worked is now a permanent test). It reduces risk; it does not
remove it.

## License

See `LICENSE`.
