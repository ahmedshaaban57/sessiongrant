# 1. What it does and how it works

## What it does

**SessionGrant** gives one person, from one device, access to one service, for a limited time. When time is up, access closes
by itself.

Example: a maintenance engineer needs two hours on a plant server.

1. The engineer asks and writes the reason.
2. An administrator approves.
3. The door opens from the engineer's laptop only, to that server only.
4. After two hours it closes, even if nobody remembers.
5. If the work ends early, the administrator presses **Revoke**.

At any moment an administrator can answer: **who can reach what right now, and until when?**

## What is different about it

Many programs say "revoked" the moment you press the button, even while the door is still open. SessionGrant separates:

- **Control plane recorded**: the decision was saved.
- **Gateway confirmed**: the gatekeeper did it and said so.

It says "closed" only after the second.

## How it works

| Part | Job | Like |
|---|---|---|
| **Control plane** (controller) | Records decisions and signs them | The manager's office |
| **Gateway** (agent) | Stands in front of the service, opens and closes | The guard at the door |
| **Console** | The web page you use | The front desk |

```mermaid
sequenceDiagram
  participant A as Admin
  participant C as Control plane
  participant G as Gateway
  A->>C: Give access, 2 hours
  Note over C: Recorded
  G->>C: Anything new?
  C->>G: Signed grant
  Note over G: Opens the gate, starts its own countdown
  G->>C: Done
  Note over C: Confirmed
```

The gateway asks every two seconds and keeps the time **itself**, so the door closes on time even if the control plane is down.

## Simulated or real

| | Windows and macOS | Linux |
|---|---|---|
| Grant, revoke, see the log | ✅ | ✅ |
| Really blocks network traffic | ❌ **Simulated** | ✅ with WireGuard and nftables |

On Windows a yellow strip on every page says so. It is good for learning and showing, but **it protects nothing**.

Next: [2. Starting it](02-start.md)
