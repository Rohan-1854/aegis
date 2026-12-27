# Try Aegis on your phone, free

Aegis runs on your Windows computer. [Tailscale](https://tailscale.com) gives it a private, secure address that
only devices signed in to **your** Tailscale account can open. Nothing is put on the public internet. The free
plan is for non-commercial use.

## Set up once
1. **Computer:** install Tailscale from https://tailscale.com/download. Python and Node.js are needed too.
2. **Computer:** double-click `infra/phone-test/START.cmd`. Sign in when asked. If a link about HTTPS appears,
   open it and choose **Enable HTTPS**. The first start takes a few minutes.
3. **Phone:** install **Tailscale** from the App Store or Play Store, sign in with the **same account**, and allow
   the VPN connection.
4. **Phone:** open the `https://aegis-test...ts.net` address shown on the computer, in Safari or Chrome.

Double-click `infra/phone-test/STOP.cmd` when you finish. It closes the address and stops Aegis. Your test
accounts are kept for next time.

## Keep it running on your computer
- **Start by itself:** double-click `infra/phone-test/AUTOSTART-ON.cmd` once. Aegis then starts, without a window, each
  time you sign in to Windows. `AUTOSTART-OFF.cmd` undoes it. If it didn't start, the reason is in
  `%LOCALAPPDATA%\Aegis-phone-test\logs\autostart.log`.
- Aegis is off while the computer is off or asleep, and it takes up to a few minutes to come back after an update.
- **Backups:** each start first saves the data in `%LOCALAPPDATA%\Aegis-phone-test\backups` and keeps the newest 7. They
  are on the same disk, so they don't help if the disk fails.
- **Go back to a backup:** stop Aegis, then replace `aegis.db` and `storage` in `%LOCALAPPDATA%\Aegis-phone-test` with the
  ones in the zip file.

## What to try
Use made-up names, messages and passwords only. Note the phone model and browser, and what happened.

| # | Do this | It should |
|---|---|---|
| 1 | Create an account | Ask for your fingerprint, face or screen lock |
| 2 | Sign out, then sign in | Let you in the same way |
| 3 | Dashboard: create a recovery code | Show a code. Write it down |
| 4 | Vault: set it up, save a made-up login, lock, unlock | Show the login again |
| 5 | Scam Check: paste `Your KYC is expired, share your OTP now` | Warn you |
| 6 | AI Guard: paste `My phone number is 98765 43210`, then sign out and go Back | Point out the number, and not show the text after sign-out |
| 7 | Home Net: type a made-up device, then sign out and go Back | Not show what you typed |
| 8 | Dashboard: add a second passkey, then remove one | Work, and refuse to remove your only one |
| 9 | Turn the phone sideways and make the text bigger | Stay readable, with no sideways scrolling |

## Results so far
**2026-12-26, Android phone, Chrome 159, code `f3e4f66`.** The model was not given, and Chrome hides the real
Android version.

| Step | Server records | Tester |
|---|---|---|
| Scam Check | One check answered | Worked |
| Create an account, sign out, sign in | All succeeded | Worked |
| Create a recovery code | Succeeded | Worked |
| Vault setup, turn on fingerprint unlock | Both succeeded; the Vault was opened once more afterwards (how is not recorded) | Worked |
| Save a login in the Vault | **No save reached the server** | Worked. The two disagree, so not counted |
| AI Guard, then sign out and go Back | **No sign-out after the first one** | Worked. The two disagree, so not counted |
| Phone sideways | Not something the server sees | Worked |

There were no server errors. Not tried: using the recovery code, a second passkey, Home Net, iPhone and Safari.

## Good to know
- The computer must stay awake and online while you test.
- Tailscale's certificate puts the address in a public list. That is why the computer is named `aegis-test` there
  and not by its own name. People who see the address still can't open it.
- This is a test setup with development settings, not the way to run Aegis for other people.
- To erase all test data, stop Aegis and delete the folder `%LOCALAPPDATA%\Aegis-phone-test`.
