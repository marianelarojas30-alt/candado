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

## Use it, but you can't copy how it works

This download is an armored build. You can run it, but the inner workings are protected: the
real engine ships encrypted and runs only when the file is intact; editing it or opening it
with a debugger does not run the real engine; and it binds to its install, so a copied folder
stops working and you must download a fresh copy here.

Honest limit: no software running on someone else's machine is 100% reverse-proof given
unlimited effort — this makes casual copying and automated analysis fail, with no server needed.

## Honest limits

No security tool is impenetrable. Tool Lock is tested and hardened in rounds (a red team
attacked it; every attack that worked is now a permanent test). It reduces risk; it does not
remove it.

## License

See `LICENSE`.
