# 1. What the project is and what it does

This chapter explains the idea without heavy terms. If you read only one chapter, read this one.

**The name:** the project is called **SessionGrant**. The command, data folder and repo keep the short working name `pacp`
(private access control plane). They are the same thing.

## The problem

Picture a factory with an important server called the **historian**. It records machine readings (temperature,
pressure, speed) all day. It sits inside the factory network, and almost nobody should reach it.

One day a maintenance engineer, Sam, needs that server for **two hours**, from **their work laptop only**.

The old answer is a VPN account. That is like handing over the key to the whole building:

- It reaches far more than Sam needs.
- Nobody remembers to take the key back after two hours.
- A month later, "who gave Sam this access, and why?" has no clear answer.
- When an admin clicks "revoke", the screen says "revoked", but the admin cannot tell whether the door is
  **really closed** yet.

The last point is the heart of this project.

## The answer in one sentence

The project lets **one person**, on **one device**, reach **one service**, for a **limited time**. It takes the access
back on time even when the network is cut, and it does not say "revoked" as a fact until the guard at the door
confirms it.

## A picture we use throughout

Think of a building with a management office, and a guard standing at the door of an important room.

| In the building | In the project | What it does |
|---|---|---|
| Management office | **controller** | Writes and signs the passes, records everything |
| Guard | **agent** | Stands in front of the service and really opens and closes |
| Signed pass | **grant** | Says who, which device, which door, until when |
| Stamp | **signature** | Proves the office issued the pass and nobody changed it |
| Logbook | **audit log** | Everything that happened and who did it; never erased |
| The guard's stopwatch | **monotonic clock** | The guard knows time is up without calling the office |

## The key idea: "recorded" is not "confirmed"

When an admin clicks **Revoke**, two different things happen:

1. The office **writes** that the pass is cancelled. This is **recorded**.
2. The guard **hears about it and closes the door**. This is **confirmed**.

Time can pass between the two. If the line between office and guard is down, the guard does not know yet. The project
says so honestly: **REVOCATION PENDING**, together with the **latest time** the door can stay open.

When the guard answers "closed", the status becomes **REVOKED (agent confirmed removal)**.

When we tried a well-known tool, Headscale, it showed "Expired: yes" at once, even while the enforcing machine was
frozen and knew nothing. See [the REA chapter](07-rea.md).

## What it does exactly

- Gives temporary access (up to 8 hours at a time) to one person, device and service.
- Lets an engineer **ask** for access, and a **different** admin approve it. Nobody approves or grants for themselves.
- Ends access on time by itself, even if the controller is down, and even if the agent itself has died (in the real
  Linux version the kernel closes the door).
- Applies a revoke in under a second on a healthy network (measured: 0.83 to 0.95 s, with the agent syncing every
  second in that test).
- Offers **strict mode** for sensitive services: a guard that loses contact for a set time closes the door by itself.
- Lets you **retire** a stolen laptop: its access is revoked and its address is never given to another device.
- Records who did what, when, why, and what the guard confirmed.

## Real and simulated: know this well

This is the first thing someone may ask you about.

| System | Enforcement | Meaning |
|---|---|---|
| **Linux** with WireGuard and nftables, as root | **Real** | Packets are really dropped, inside the kernel |
| **Windows** and **macOS** | **Simulated** | The program computes "allowed" or "denied" and shows it, but blocks **nothing** on the network |

Everything else on Windows is real: the database, the signatures, requests, approvals and the log. Only the last step,
dropping packets, is simulated.

The real enforcement was tested in a **lab** (a virtual network inside one Linux machine), not in a real factory. Inside
that lab the tunnel, the kernel firewall and the TCP connections are real.

## Who could use it

1. A factory that gives a technician two hours on one server.
2. A company whose contractor needs one server for one working day.
3. A team where nobody touches the production database without a colleague's approval, and only briefly.
4. An auditor asking "who reached what last month, and who approved it?"
5. Anyone who lost a laptop and must know its access really stopped, not just on paper.

Today it is a working, heavily tested prototype. It is **not ready for a real factory** without more work;
[chapter 11](11-whats-missing.md) lists what is missing.

Next: [2. Every concept from zero](02-concepts.md)
