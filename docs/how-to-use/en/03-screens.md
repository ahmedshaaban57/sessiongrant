# 3. Every page and button

The menu is on the left. Administrators see **Access**, **Requests**, **Setup**, **Activity** and **Guide**. Engineers see
**My access**, **My requests**, **Network** and **Guide**.

## Access: who can reach what

![The Access page](../../screenshots/access.png)

**The four boxes** count access that is active and confirmed, decisions waiting for the gateway, requests waiting for you, and
access that ended in the last 24 hours. Clicking one filters the list, or opens Requests.

**The live map** has devices on the left, services on the right, and **one gate per access** in the middle.

| Look | Meaning |
|---|---|
| Green, line reaches the service | Open and confirmed |
| Amber, dotted after the gate | Waiting for the gateway |
| Grey | Closed and confirmed; disappears after two minutes |

The ring around a gate shrinks with time. Click a gate for its details, or a device or service to open Give access with it
already chosen.

**The access list** has the filters **Now** (not ended), **Active**, **Waiting**, **Ended** and **All**, a search box, and
**Details** and **Revoke** on each row. Ended access has **Give again** instead (**Ask again** for engineers): it opens the form with the
same person, device and service already chosen. With hundreds of old entries the page loads the newest ones first; **Load everything**
at the bottom brings the rest.

## Give access

![The Give access window](../../screenshots/give-access.png)

Choose who, from which device, to which service and for how long: 30 minutes to 8 hours, or **Other** for a time such as `45m`
or `1h30m`. The reason is required and recorded. The blue box says in words what will happen; read it before you press.

Administrators are not listed under "Who needs access", because nobody may give access to themselves.

## Revoke

It asks for a reason and offers three ready ones. The state becomes **Revoke pending**, and a second or two later **Revoked and
confirmed**.

## Details: what exactly happened

![The details panel](../../screenshots/details.png)

Each step has its time and a label: **Control plane recorded** (blue) or **Gateway confirmed** (green). This is the page to show
when someone asks "how do you know it closed?". Below are **Technical details** and the **Full history**.

## Requests

![The Requests page](../../screenshots/requests.png)

An engineer presses **Ask for access**. An administrator presses **Approve** or **Refuse** (refusing needs a reason). Nobody can
approve their own request, and time starts at **approval**, not at the request. A request that nobody answers within 24 hours becomes
**Expired** and can no longer be approved.

## Setup: gateways, services, people and devices

For administrators. Engineers see the same place as **Network**, without the buttons.

![The Setup page](../../screenshots/setup.png)

**Gateways** are **In contact**, **Out of contact** or **Never connected**, and their blocking is **Simulated** or **Real**. If a gateway
had trouble in the last day, such as a firewall rule that it could not write, its card says so in red.

- **Add a gateway** asks for a name and gives **one file** to put on the gateway machine. The window shows the command to run there. The
  file is the gateway's identity: **it is shown once**, so download it before you close the window.
- **New gateway file** replaces a lost or leaked file. The old one stops working at once.
- **Remove** takes a gateway off the list, once no service uses it and everything on it is confirmed closed.

![The window with the gateway file](../../screenshots/gateway-file.png)

Press **Set the WireGuard address** once and type the gateway's public key and the address devices connect to,
such as `vpn.example.com:51820`. Without them there are no WireGuard files for devices.

**Services.** **Add a service** asks for a name, an address with port such as `10.20.0.40:443`, TCP or UDP, the gateway in front of it, and
what happens if the gateway is cut off. **Best effort** keeps open access until its time is up; **Strict** closes it after 10
minutes or an hour without contact. **Change the offline rule** affects only access given from then on.
**Remove** ends the open access to a service and takes it off the list.

![The Add a service window](../../screenshots/add-service.png)

**People.**

- **Add a person** takes a name and email and shows a **token** to pass on privately. **It is shown once.**
- **New token** replaces a lost one; the old one stops at once.
- **Offboard** is for someone leaving: it ends their sign-in, revokes their access and retires all their devices for good.

People added here are engineers. A new administrator is added on the server with `pacp add-admin`; otherwise an administrator
could create a second one to approve their own requests.

**Devices.**

![The Add a device window](../../screenshots/add-device.png)

**Add a device** asks whose it is, its name and its **WireGuard public key**. Without one, press **Make a key pair in this
browser**. The private key is shown once and never sent to the server.

If the gateway's address is set, a **Download** button then gives a ready `.conf` file. Move it to the device, import it in the
WireGuard app, and delete other copies. **The file is a secret:** whoever has it can act as that device.

**WireGuard file** shows the file again at any time, but without the private key, which the server does not know. Engineers have
the same button for their own device under **Network**.

![The WireGuard file window](../../screenshots/wireguard-file.png)

The file **opens nothing by itself**: without live access the gateway blocks. After a new service is added, devices need a new
file.

**Retire** ends a device permanently, for example if it
is stolen.

## Activity: the log

![The Activity page](../../screenshots/activity.png)

Administrators only. Switch between **Control plane recorded** (decisions) and **Gateway confirmed** (what gateways did). The search box
looks through the whole log, not only what is on the page. **Download CSV** saves the whole log for Excel. The program cannot edit or
delete entries, and [one command](05-real-use.md#is-the-log-still-as-it-was-written) shows whether somebody changed the database file by hand.

## Guide: what each state means

![The Guide page](../../screenshots/guide.png)

| State | Meaning |
|---|---|
| Pending: waiting for the gateway | Recorded, but the door is not open yet |
| Active | The gateway opened it and confirmed |
| Revoke pending | You revoked it, not confirmed yet. **They may still be connected** |
| Revoked and confirmed | Closed for certain |
| Expired and confirmed | Time ran out, closed for certain |
| Ended, not yet confirmed | Should be over by the clock, but no report |
| Refused by the gateway | The gateway rejected the access itself, for example for a bad signature |

## Bottom left

The moon or sun switches between dark and light. Beside it is **Sign out**. Times are in your own time zone; hover over one for UTC.

![Dark colours](../../screenshots/access-dark.png)

Next: [4. Five things to try](04-try-it.md)
