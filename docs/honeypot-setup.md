# Running the real decoy server

The analyser works without this step. You need it only to collect real attacks.

A honeypot invites attackers on purpose. **Never run it at home, at work or on
the RMIT network, or on a computer that holds anything you care about.** Use a
separate rented server that holds nothing else, and delete it when you finish.

## Before you start

- Check that the hosting company's rules allow honeypots. Ask them if unsure.
- Check the price and set a spending alert. You pay until you delete the server.
- Don't reuse any password or SSH key from your other accounts.
- Limit what the server can connect to. Cowrie downloads attackers' files, and
  they may be real malware. Never open them.

## 1. Rent a small server

Choose Debian and sign in with an SSH key, not a password. In the hosting
company's firewall, allow only port 22 and one more port of your choice for
yourself, such as 50022. Allow that second port only from your own IP address.

## 2. Move your own sign-in away from port 22

Attackers look on port 22, so the decoy needs it. On the server, add
`Port 50022` to a file in `/etc/ssh/sshd_config.d/` and restart SSH.

**Keep your current window open.** In a second window, check that
`ssh -p 50022 you@server` works. If you skip this, you can lock yourself out.

## 3. Install Cowrie

These steps follow Cowrie's own guide, checked in December 2026:
<https://docs.cowrie.org/en/latest/INSTALL.html>. If they differ, follow Cowrie's.

```
sudo apt-get update
sudo apt-get install python3-pip python3-venv libssl-dev libffi-dev build-essential libpython3-dev python3-minimal
sudo adduser --disabled-password cowrie
sudo su - cowrie
mkdir ~/my-honeypot && cd ~/my-honeypot
python3 -m venv cowrie-env
source cowrie-env/bin/activate
python -m pip install cowrie
cowrie init
cowrie start
exit
```

Cowrie listens on port 2222. Send port 22 to it:

```
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
```

This rule disappears if the server restarts, so run it again after a restart.

## 4. Check it, then wait

From your own computer, run `ssh root@server` and try a password. You are now
an "attacker", so note your IP address and leave it out of your findings.

Leave it running for one to two weeks. Install security updates every few days.

## 5. Copy the logs and analyse them

Cowrie writes `cowrie.json` in `/home/cowrie/my-honeypot/var/log/cowrie/`, and
may keep older days in separate files beside it. Copy **only** the `cowrie.json*`
files, never the downloads folder:

```
scp -P 50022 "you@server:/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*" data/
```

If that is refused, your account can't read the folder. On the server, use
`sudo` to copy the log files somewhere your account can read.

Then import each file. Importing the same file twice is safe.

## 6. Delete the server

Delete it in the hosting company's control panel, then check that billing has
stopped.

## Before you publish anything

- An IP address can belong to an innocent person whose computer was taken over.
  Publish totals, not lists of addresses.
- Leave out passwords that look personal.
- Never publish the raw logs or any downloaded file.
