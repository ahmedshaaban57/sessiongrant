# 10. Questions you may be asked

The first sentence of each answer is the one to say. The rest is for follow-ups. Try answering aloud before reading.

## The idea

**What does it do, in one sentence?**
It lets one person on one device reach one service for a limited time, takes that back even when the network is cut, and
does not say "revoked" as a fact until the enforcement point confirms it.

**How is it different from a VPN?**
A VPN lets you into the network; this opens one door (address + port) for a set time. We use WireGuard, itself a VPN, only
as the pipe.

**Why not just use Tailscale or Teleport?**
For a company that needs something today, they are far more mature and the sensible choice. We focused on one narrow thing:
showing the admin, for each grant, the difference between recorded and applied, and the worst-case time. In the open tools we
read, we found none that shows an acknowledgement from the enforcement point that way.

**What is original and what is inspired?**
Inspired: local expiry (Tailscale), strict mode and access requests (Teleport). Ours: recorded and confirmed kept apart in
tables and screen, a monotonic deadline tied to the sending time, and a stated worst case. None of these alone is an
invention. The value is in combining and testing them.

## Failures

**What if the controller goes down?**
Existing access continues until its time, then closes. No new grants or revokes until it returns.

**What if the agent goes down?**
On Linux the kernel timeout closes the door, measured 0.12 to 0.14 s after the deadline. When the agent returns it starts
shut, asks, looks in the kernel, and confirms.

**What if the network is cut and an admin revokes?**
They see REVOCATION PENDING and the worst case. The door may stay open until the grant ends, or until `max_offline` on a
strict service. No system can deliver an order to an unreachable machine, so we set a limit and state it.

**What if someone changes the computer's clock?**
Backwards gains nothing, because we count on a stopwatch. Forwards can only end access early.

**What if the controller's own clock is wrong?**
The duration stays right, because we subtract two readings of the same clock. The written dates will be wrong. If the
agent's clock is far ahead, it may refuse or close early.

**Why count from when the request was sent?**
So that delay shortens access and never lengthens it.

## Security

**What if someone alters a grant on the way?**
The signature no longer matches and the agent refuses.

**What if someone replays an old answer?**
The agent sends a new nonce each time and requires it inside the signed answer. We really had this hole (B6), found it with
our own tests, and closed it.

**What if an agent is broken into?**
It cannot forge grants, holding only the public key, and cannot speak for other agents' services. It can lie about, or open,
the services it stands in front of. That is a known limit.

**An engineer has valid access and means harm. Can they break out?**
Over the network, no, in everything we tried: no other port, no other machine, no forged address, and nothing after a revoke or the
end of the time. We tried it on 4 machines, each with its own kernel.

**What if they become root on the server they entered?**
That is outside our role. We control who reaches the door, not what happens inside. Securing the server is separate work. Even as
root there, they cannot pass **through the gateway** to another protected service.

**Can they move to another server?**
Not through the gateway. If the two servers share a cable or a switch, yes, because that traffic never reaches us. So each server
should sit on its own network behind the gateway.

**Did that test find anything?**
Yes. A server behind the gateway could reach another service with no grant. We closed it, then found two cases the fix
had missed while the server is unreachable: the program restarting, and the whole machine restarting. We closed those too. What is
left is the time between the machine starting and the gateway's program starting, and before its first ever contact.

**What if the controller is broken into?**
That is the worst case: it holds the signing key and could create any grant. The stronger answer is keeping the key in a KMS
or HSM, which is not built.

**What if a copy of the database leaks?**
Private data is exposed, but it opens no door: tokens are stored as fingerprints and the signing key is in another file. A backup
file does hold everything, so it must be kept as safe as the server.

**Can restoring an old backup bring revoked access back?**
No. A restore closes everything: access is revoked, tokens stop, and the gateway drops what it holds. An administrator then gives
access again.

**What if the engineer's laptop is stolen?**
An admin retires it: its grants are revoked and its address never reused. Until then, whoever holds the unlocked laptop can
use live access, because we check the **device's key**, not who is sitting at it.

**What could a bad admin do?**
They cannot grant or approve for themselves, and everything is logged under their name. They could still give access to an
engineer who is in on it. With the database file itself they could remove the triggers.

**How are tokens stored?**
Only their SHA-256 in the database. The sample `seed.json` does hold tokens and keys in plain text, for trying things out,
so never share it.

**Why SHA-256 for tokens and not bcrypt?**
bcrypt is slow on purpose because human passwords are guessable. Our tokens are 32 random bytes, so guessing is hopeless and
a fast hash is enough.

**Why does the browser say the site is not safe?**
The certificate is self-signed: traffic is encrypted, but no known authority vouches for it. Expected for a program on your
own machine.

## Performance and size

**How many users can it take?**
We tested 600 grants and 300 revokes at once. We did not test more, so I cannot give a number. One known weak spot: each sync
walks through every grant of its services, old ones included.

**Why SQLite?**
One file, nothing to install, right for one controller. Several controllers would need Postgres.

## Real and simulated

**Does it really block?**
On Linux with WireGuard and nftables, yes, checked with real TCP connections. On Windows and macOS, no: it computes and shows
the decision, and the screen says so.

**Why not on Windows?**
Its firewall is completely different (WFP) and needs separate work.

**Was it tried on a real network?**
No. The closest we came is 4 virtual machines, each with its own kernel, with real WireGuard and a real firewall between them. All
four ran on one computer, not on a company network.

**Could a company use it tomorrow?**
Not yet. The two main reasons: no outside security review, and no trial between separate computers on a
real network. The full list is in [chapter 11](11-whats-missing.md).

## How the work was done

**Did you write the code?**
"No, Claude wrote most of it under my direction. I defined the problem and the acceptance test, required evidence and
independent tests, approved the phases and merges, and I can explain every decision." Say it like that. The commits say it
too, so anything else will be found out.

**How do you know it is right?**
349 checks, most judged by something other than our program. The first run exposed 8 bugs, and we published them. It is still
not full certainty: nobody outside has reviewed it.

**What was the most dangerous bug?**
B1: any agent could say "closed" about another agent's door, so the admin saw "confirmed" while it was open. Now the
controller checks that the grant belongs to a service of the agent that is speaking.

**What was hardest?**
Time and failure together: two different clocks, a cut network, and a screen that must still tell the truth.

**What would you do differently?**
Write the hard tests earlier, since they found the unsigned snapshot and the open reads late. And build the page for
adding people and devices early, since it came last.

**What did REA do exactly?**
It showed us how three competing tools behave and the cause of one problem of ours. For example, it revealed that Headscale
reuses a deleted device's address, so ours never repeat. 23 calls are saved as evidence.

## Test yourself

1. What is the difference between recorded and confirmed?
2. Why a monotonic clock?
3. Why no `established accept`?
4. What closes the door if the agent dies?
5. What does the nonce prevent?
6. What is real and what is simulated?
7. What is the biggest missing piece?
8. What can the program not stop after a permitted sign-in?

Answer all seven without looking and you understand the project.

Next: [11. What is missing](11-whats-missing.md)
