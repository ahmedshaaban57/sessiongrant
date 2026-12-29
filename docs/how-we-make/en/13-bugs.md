# 13. The bugs we found, and their fixes

Every important problem in one place: what it did, how we found it, and the fix. Each fix has a test that fails if the problem
comes back.

## Bugs that could leave a door open

| Problem | How we found it | Fix |
|---|---|---|
| Time was counted from when the answer arrived, so delay added time | Code review, first night | Count from when the question was sent |
| Any agent could say "closed" about another's door (B1) | Hard tests | It is believed about its own services only |
| An old answer sent again could reopen revoked access (B6, B7) | Hard tests | The whole answer is signed and carries a nonce |
| A grant arriving at its exact end got "no end" (B5) | Hard tests | It is never installed |
| Strict mode closed after 11 s instead of 6 (B8) | Hard tests | A timer of its own, every 200 ms |
| A server behind the gateway could reach another service | Break-out test, 4 machines | The "only from the tunnel" rule |
| That rule was lost when the program restarted, then when the machine did | Review, and a test that cuts the power | Taken from the kernel, then from a file, then `pacp-guard` before the network |
| A service on the gateway machine itself was exposed | Last review | The block is also on the machine's own input |
| Another program wiped the firewall rules | Last review | Checked on every sync and put back |
| A gateway with many waiting reports never received a revoke | Last review | Reports go in batches |
| A broken-into service could connect back to the device from its own port | Review as a stranger | Only answers may leave through the tunnel |
| An offboarded person could return through company sign-in | Review as a stranger | A mark that keeps them out until a new token |
| The same person twice, in other letter case, could approve their own request | Review as a stranger | Letter case no longer matters |
| A device retired at the same moment could keep new access | Review as a stranger | Checked again inside the same transaction |
| A stolen gateway file could block the log | Review as a stranger | Limits on numbers, times and lengths |

## Bugs that made the screen say something wrong

| Problem | Fix |
|---|---|
| After an agent restart its reports were dropped as repeats, so a revoke stayed pending for ever | Numbering continues from the server's last number |
| A huge `max_offline` gave a wrong status (B4) | An upper limit |
| A grant that failed and then worked stayed REJECTED while open | The status follows the latest report |
| Closing was confirmed without the gateway looking | No confirmation without looking |

## Other bugs

| Problem | Fix |
|---|---|
| An engineer could read everybody's data (B2) | They see only their own |
| No limit on request size (B3) | 64 KB per request, 1 MB for an agent |
| The HTTPS certificate ended after a year | It renews itself with the same key |
| A website open on the gateway machine could ask the local API | Browsers and foreign names are refused |
| Every gateway needed a file with everybody's secrets | Each gateway has its own file |
| Syncs and the page slowed down with a long history | Indexes, and reading only what is needed |
| Many services did not fit in one message to the kernel | Sent in batches |

## What the list teaches

1. The most dangerous bugs were not in the cryptography. They were in **failures**: a restart, a cut network, another program
   changing something.
2. Each way of testing found a different kind: review, hard tests, attack, planted bugs. One alone is not enough.
3. Start again as an attacker, from the public copy only, and you see other things. The first proven hole was in a part that had passed every test.
4. Fixes have bugs too: the tunnel rule was fixed four times.

[Back to the index](../README.md)
