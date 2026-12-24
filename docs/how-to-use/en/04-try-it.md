# 4. Five things to try

From easy to hard. Together they make a full demonstration. The program must be running ([how](02-start.md)).

## 1. Give and revoke

1. On **Access**, press **Give access**. Choose `sam-maint-laptop`, `plant-historian`, **30 min**, write a reason, confirm.
2. The gate is amber (**Opening**), then green within a second or two.
3. Press **Revoke**, choose a reason, confirm.
4. It shows **Revoke pending**, then **Revoked and confirmed**.

**What to say:** "It did not claim to be revoked at once. It waited for the gateway."

## 2. Ask and approve

1. Sign out and sign in as `sam.engineer@example.com` ([how](02-start.md)).
2. Press **Ask for access**, fill it in, **Send request**.
3. Sign in again as `dana.admin@example.com`, open **Requests**, press **Approve**.
4. On **Access** the gate opens.

**What to say:** "The one who asks is not the one who approves."

## 3. Let time run out

Give access with **Other** and `1m`. Wait a minute. It becomes **Expired and confirmed**.

**What to say:** "Nobody closed it. The gateway has its own countdown."

## 4. Cut the network, then revoke (the important one)

This is what the whole project is for.

1. Give access for 30 minutes and wait for green.
2. Open PowerShell: Windows key, type `powershell`, Enter.
3. Cut the gateway off from the control plane:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8081/partition -Body '{"on":true}'
```

4. Back in the browser, press **Revoke**.
5. It stays on **Revoke pending** with a **Stops by** time: the latest moment the door can still be open.
6. Reconnect:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8081/partition -Body '{"on":false}'
```

7. Within a few seconds it is **Revoked and confirmed**.

On Linux or macOS: `curl -X POST http://127.0.0.1:8081/partition -d '{"on":true}'`

**What to say:** "When it isn't sure, it says so, and tells you the worst case."

## 5. The full demo without a browser

It runs every scenario on fake clocks in seconds. On Windows, open the folder with `pacp.exe`, click the address bar, type
`powershell`, press Enter, then:

```powershell
.\pacp.exe demo
```

It should end with `31 passed, 0 failed`.

Next: [5. Real use on Linux](05-real-use.md)
