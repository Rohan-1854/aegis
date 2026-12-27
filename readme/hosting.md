# Run Aegis on a free, always-on server

Aegis can run on one free Linux server, so your own computer can be off. Only people you let into your Tailscale
network can open it. Nothing is open to the public internet.

This server needs a payment card for Oracle's sign-up check. Without one, keep Aegis on your own computer:
[phone-test.md](phone-test.md).

## What it uses
| Part | Free offer (checked 2026-12-27) | Limits to know |
|---|---|---|
| Server | [Oracle Cloud Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm): 2 Arm processors, 12 GB memory, 200 GB storage | Oracle may take back a server that stays under 20% busy for 7 days. Free servers can be sold out for a while |
| Private HTTPS address | [Tailscale Personal](https://tailscale.com/pricing) | Up to 6 people, non-commercial use only |

## Create the server (once, in Oracle's website)
1. Sign up at https://signup.oraclecloud.com and choose **India South (Hyderabad)** or **India West (Mumbai)** as the
   home region. It can't be changed later. Stay on the free account; don't choose **Upgrade**.
2. **Compute → Instances → Create instance.** Image: **Ubuntu 24.04**. Shape: **Ampere, VM.Standard.A1.Flex**, 2 OCPUs
   and 12 GB. It should say **Always Free-eligible**.
3. Paste your SSH **public** key, keep the public IPv4 address, and create it.

## Install Aegis
On the server:

```
git clone https://github.com/Rohan-1854/aegis.git && cd aegis && sudo infra/server/setup.sh
```

It shows a Tailscale link: open it and approve the server. The first run takes several minutes and ends with the
address. Then, in the Tailscale admin page, open the server's menu and choose **Disable key expiry**, or it drops off
after about six months.

**Never rename the server in Tailscale.** Passkeys only work at the address they were created on.

## Look after it
- **Update:** `git pull && sudo infra/server/setup.sh`. It makes a backup first and keeps all data and secrets.
- **Backups:** every night, the newest 7 in `/var/backups/aegis`. Copy them off the server: if Oracle takes it back,
  the backups on it are gone too. They contain the server's secrets, so keep them private.
- **Restore, also on a new server:** run `setup.sh`, copy the backup over, then
  `sudo infra/server/backup.sh restore FILE --replace`. This erases what the server holds now. The new server needs
  the old Tailscale name (`aegis`), so remove the old one from Tailscale first.
- Email and Telegram alerts are off until they are set up. Browser alerts and the in-app inbox work.

## Before opening it to everyone
This is private hosting, not a public release. The open items are in `docs/RELEASE-READINESS.md`.
