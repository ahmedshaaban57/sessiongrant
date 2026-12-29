# 8. Decisions: why this and not that

The hardest question in a discussion is not "what did you do" but "**why** that way". Every choice below has a price.

## 1. The agent asks, rather than the controller telling

**Chosen:** polling every 2 seconds. **Alternative:** push on every change.
**Why:** the gateway opens no door to the outside; each round carries the full picture, so a lost one does no harm; and a
completed sync proves the agent is alive.
**Price:** a revoke waits for the next round, and some requests carry nothing new.

## 2. Signed grants

**Chosen:** an Ed25519 signature on each grant. **Alternative:** rely on HTTPS alone.
**Why:** HTTPS protects the road. A signature protects the **content**, even if the road is broken.
**Price:** whoever steals the signing key can forge anything, so it was moved out of the
database into its own file, and `replace-key` can change it. A KMS or HSM would be stronger and is not built.

## 3. The monotonic clock

**Chosen:** count on the stopwatch, with the wall clock as a second check that can only **shorten**. **Alternative:** the
wall clock alone.
**Why:** wall clocks change, by accident or on purpose.
**Price:** the stopwatch resets on restart. A restarted agent forgets everything and stays shut until its first sync. If the
controller is down then, people with valid access are locked out. We chose safety over comfort.

## 4. "Pending" instead of a comforting lie

**Chosen:** show the admin an uncomfortable "not sure yet". **Alternative:** print "Revoked" at once.
**Why:** with a stolen laptop, the gap between "revoked" and "written as revoked" is everything.
**Price:** more code, and more states to explain.

## 5. Best effort by default, strict by choice

**Availability** (work goes on) pulls against **fast revocation**.
**Chosen:** stay open by default, with a strict limit per sensitive service.
**Why:** a one-minute network drop should not stop a factory. Teleport's default is the same.
**Price:** by default, a revoke to an unreachable agent may wait until the grant ends. The program states that time.

## 6. No exception for open connections

**Chosen:** check every packet. **Alternative:** the usual `established accept`, slightly faster.
**Why:** with that rule, whoever was already in stays in.
**Price:** a lookup per packet. Sets are built for fast lookups, but we did not measure throughput.

## 7. Key, address, and never reusing one

**Chosen:** WireGuard ties key to address, the firewall works on addresses, and addresses never repeat.
**Alternative:** reuse them, as DHCP does.
**Why:** a new device must not inherit an old one's access (finding A).
**Price:** addresses run out, so choose a big enough network at the start.

## 8. Park on expiry, remove on revoke

**Why different?** Expiry is routine and may be renewed a minute later. A revoke means there is a reason.
**Price:** a parked device can still complete handshakes for 10 minutes, though no data passes.

## 9. Nobody grants to themselves, with no emergency override

**Alternative:** a "break glass" button.
**Why not:** it is a way around separation of duties. It can be added if someone truly needs it.
**Price:** an admin needs a second admin to get access.

A fine point: an admin can give an **engineer** access directly, with no request and no second admin. The rule is "nobody
benefits themselves", not "two people every time".

## 10. SQLite and one controller

**Alternative:** Postgres and several controllers.
**Why:** a first version should start in a minute.
**Price:** while the controller is down nobody can grant or revoke. Running access continues and ends on time.

## 11. An append-only log, by triggers

**Stops:** mistakes and casual edits. **Does not stop:** someone holding the file, who can remove the triggers. So we call
it **append-only**, not tamper-proof. A chain of signed fingerprints was added on top: a change is still possible, but it **shows**
(decision 16).

## 12. Not trusting the agent fully either

An agent can be broken into. It holds only the public key, so it cannot create grants, and it is believed only about its own
services (B1). **Not solved:** a compromised agent can lie about **its own** service. Any system with an enforcer has this
limit.

## 13. No interface framework

One file and fewer libraries, at the price of more hand work ([chapter 6](06-technologies-and-tools.md)).

## 14. Publishing failures

`HARD_TESTS_REPORT.md` keeps the first 36 failures. The rule: no test is weakened to make it pass.

## 15. A protected service is reachable only through the tunnel

**Alternative:** check tunnel traffic only and leave the rest to whoever runs the network. That was the case until step 38.
**Why we changed it:** a compromised server behind the gateway could reach another service with no grant.
**Price:** a server that used to reach a protected service **through the gateway** without the tunnel is cut off. If two servers need
each other, give them another path on purpose.

## 16. The log shows changes; it does not prevent them

**Alternative:** send every entry to another server at once.
**Why:** no program can stop the owner of a machine from editing a file on it. What we can do is make the edit visible.
**Price:** you must keep the Head line away from the server to notice that the newest entries were cut. Whoever holds the signing key can
rewrite the whole log.

## 17. Replacing the key closes everything

**Alternative:** gateways accept both keys for a while.
**Why:** you replace the key when you think it was stolen. If the old one still worked, the thief could keep opening doors.
**Price:** every gateway needs a new file by hand, and people need their access given again.

## 18. One file per gateway

**Alternative:** one file for all gateways, as before.
**Why:** a stolen gateway exposes only itself.
**Price:** one more step for each gateway.

## 19. We say only what we can prove

If the agent cannot look, it stays silent and the status stays pending. **No answer is better than a wrong one.**
**Price:** you may see pending until somebody repairs the gateway, even if the door is in fact closed.

Next: [9. How it was tested](09-testing.md)
