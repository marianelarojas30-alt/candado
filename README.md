# Tool Lock (candado)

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
