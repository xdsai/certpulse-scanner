# certpulse scanner

Finds the TLS certificates on a Linux server and shows which services still use an old one after a renewal.

Certbot renews the file. Nginx, Postfix or Jenkins keeps presenting the old certificate until something reloads it, and nobody notices until it expires. This compares what is on disk with what each port presents:

```
$ sudo certpulse scan
OLD CERTIFICATE STILL IN USE  shop.example.com
  serving  expires 3 Jan 2027 (in 7 days), port 443 (nginx)
  on disk  expires 25 Mar 2027 (in 88 days), /etc/letsencrypt/live/shop.example.com/fullchain.pem
  fix      nginx hasn't picked up the new file. Run: systemctl reload nginx
```

It is one binary with no dependencies. A scan needs no account and sends nothing to us.

## Install

```bash
curl -fsSL https://certpulse.dev/install.sh | sh
sudo certpulse scan
```

The script downloads a build of this repository, checks its SHA-256 sum and copies it to `/usr/local/bin`. Or take the file from [Releases](https://github.com/xdsai/certpulse-scanner/releases), or build it:

```bash
go install github.com/xdsai/certpulse-scanner/cmd/certpulse@latest
```

It runs on Linux, on x86-64 and ARM64. Without root it still works, but can't read every folder or name every process.

## Check a whole network

Certificates from an internal CA don't show up in public logs, and outside monitors can't reach them. This looks for them on every machine in the server's own private networks:

```bash
sudo certpulse scan --network auto
```

It tries 16 ports that commonly use TLS (443, 636, 8443, 9443 and others). A /24 takes about 20 seconds. Use `--network 10.0.0.0/24` for another range, `--ports` for other ports and `--target host:port` for a single address. Only scan networks you are allowed to scan.

## In cron or CI

`--fail` exits with status 2 when something is stale, expired, expiring within 14 days (or in the last quarter of a lifetime under 8 weeks), or a `--target` doesn't answer. `--json` prints everything it found.

## What it reads and sends

- It reads certificate files in the usual folders (`/etc/letsencrypt`, `/etc/ssl`, `/etc/nginx`, `/opt` and [others](hostscan/disk.go)), the web and mail server configuration that names them, and `/proc` for listening ports.
- It skips files that look like private keys, by name, and links to them. When a certificate file also contains a key, that part is ignored.
- It changes nothing.
- `scan` connects only to the addresses it checks.

`certpulse install --key KEY` is the optional part: it sets up a systemd service that scans every hour and reports to [certpulse.dev](https://certpulse.dev), which sends the alerts. It sends the host name, a hashed machine ID, certificate details, file paths, addresses and process names. [`agent.go`](cmd/certpulse/agent.go) has the exact request. The service is free for 3 servers and paid above that. The scanner is free and works without it.

## What it misses

- Java keystores, PKCS#12 files and Kubernetes secrets. It does see the certificate a Java service presents on its port.
- A stale certificate on another machine, unless the renewed file is on the machine that scans. Expiry works either way.
- Services that present a certificate only for a name that isn't in any certificate file. Add those with `--name`.

It would rather miss a stale certificate than report a wrong one. The rules are in `replaces` in [`scan.go`](hostscan/scan.go).

## Check the build

The Go version is pinned, so the same source gives the same bytes:

```bash
git clone --branch v0.2.2 https://github.com/xdsai/certpulse-scanner
cd certpulse-scanner && scripts/build.sh
```

Compare the result with `SHA256SUMS.txt` in the release, or with `sha256sum /usr/local/bin/certpulse`.

## Problems

Open an issue. For a security problem, use [a private report](https://github.com/xdsai/certpulse-scanner/security/advisories/new) instead.

Apache-2.0.
