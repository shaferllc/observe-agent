# observe-agent

A small Linux agent that sends a server's CPU, memory, swap, disk, load, network, uptime and watched processes to [Observe](https://observe.live) once a minute. Observe charts them on the server's page and alerts when a number stays over a threshold you set.

- Static Go binary, no dependencies. Linux on amd64 or arm64, with systemd.
- It only sends. It opens no ports, and nothing connects to it.
- If Observe can't be reached, it buffers up to a day of samples and sends them when it can.

Full guide: <https://observe.live/docs/server-agent>

## Install

1. In Observe, add the server under **Monitors → Add server** and turn on its heartbeat.
2. Open the server's page and copy the install command from the **Server agent** panel. It looks like this:

   ```sh
   curl -fsSL https://observe.live/agent/install.sh | sudo sh -s -- --token YOUR_HEARTBEAT_TOKEN
   ```

3. Run it on the server as root. Charts appear within two minutes.

Use the install script Observe serves, not the `install.sh` in this repo: this copy is a template, and Observe fills in its URLs and the systemd unit when it serves it.

The script:

- picks `observe-agent_linux_amd64` or `observe-agent_linux_arm64` from the latest release here;
- downloads it and stops if the SHA-256 doesn't match the one in `checksums.txt`;
- installs it to `/usr/local/bin/observe-agent`;
- writes the URL and token to `/etc/observe-agent.env` (mode 600, root only);
- installs and starts `observe-agent.service`.

Run the same command again to upgrade. Without `--token` it reuses the token already in `/etc/observe-agent.env`.

### Manual install

Download the binary for your architecture and `checksums.txt` from the [latest release](https://github.com/shaferllc/observe-agent/releases/latest), check it with `sha256sum -c --ignore-missing checksums.txt`, install it to `/usr/local/bin/observe-agent`, and run it with the settings below (see `observe-agent.service` for the unit).

## Configuration

The agent reads environment variables (the service loads them from `/etc/observe-agent.env`):

| Variable | Meaning |
| --- | --- |
| `OBSERVE_TOKEN` | Required. The server's heartbeat token from its page in Observe. |
| `OBSERVE_URL` | Where to send samples. Defaults to `https://observe.live`. |
| `OBSERVE_PROCESSES` | Only for `-once`: space-separated process names to check. Normally Observe sends this list back with each reply, from the server's settings. |

Flags:

- `observe-agent -once` prints one sample as JSON and exits without sending anything, so you can see exactly what it reads.
- `observe-agent -version` prints the version.

Observe can change how often the agent samples (60 seconds by default) in its reply, without a new agent.

## What it collects and sends

Once a minute it reads:

| Metric | Source |
| --- | --- |
| CPU | Percent busy across all cores over the last minute (`/proc/stat`). |
| Load | 1, 5 and 15-minute load averages (`/proc/loadavg`). |
| Memory, swap | Used and total (`/proc/meminfo`; used memory is total minus available, as `free` shows it). |
| Disk | Used, size and inodes of each real filesystem (`/proc/mounts` and `statfs`), skipping tmpfs, overlay, snap images, and network or container mounts. At most 32. |
| Network | Bytes per second in and out, summed over every interface but loopback (`/proc/net/dev`). |
| Uptime | Seconds since boot (`/proc/uptime`). |
| Processes | Whether each process name Observe asks about is running (process names from `/proc/<pid>/comm`). |

With each batch it also sends the agent version, the hostname, OS, architecture and kernel release.

It reads nothing else: no file contents, logs, command lines or environment of other processes.

It sends a JSON `POST` to `$OBSERVE_URL/api/agent/v1/metrics` with the token as a Bearer token. That is the only network connection it makes.

## Uninstall

```sh
sudo systemctl disable --now observe-agent
sudo rm /etc/systemd/system/observe-agent.service /usr/local/bin/observe-agent /etc/observe-agent.env
sudo systemctl daemon-reload
```

Then turn off the server's heartbeat in Observe, or delete the server, so the token stops working.

## Security

- The token is only a heartbeat token: it can only report for that one server (agent samples and heartbeat pings). It lives in `/etc/observe-agent.env`, readable by root only. Turning off the heartbeat in Observe revokes it.
- The service runs as an unprivileged dynamic user with `NoNewPrivileges`, a read-only filesystem (`ProtectSystem=strict`, `ProtectHome=read-only`) and a private `/tmp`.
- The install script checks the binary against `checksums.txt` from the same release. That catches a corrupted or truncated download, but not a compromised release, since both files come from the same place. If that matters to you, build from source (`go build`) and compare.
- To report a security issue, email support@observe.live (see [observe.live/security](https://observe.live/security)) rather than opening a public issue.

## Private agent

`observe-private-agent` is a second binary in this module. It runs your Observe HTTP monitors from inside your network (an internal service, a staging host, anything Observe's own servers cannot reach). It polls Observe over outbound HTTPS, runs the checks it is assigned on its own schedule, and posts signed results. It opens no ports.

Install it from **Settings → Agents** in Observe, which shows the commands with a one-time enroll token. They look like this:

```sh
# Docker (keep the volume: it holds the agent's credential)
docker run -d --name observe-agent --restart unless-stopped \
  -v observe-agent:/var/lib/observe-private-agent \
  -e OBSERVE_ENROLL_TOKEN=obe_enroll_… \
  ghcr.io/shaferllc/observe-private-agent:1

# Linux (systemd) or macOS (launchd): the token goes in the environment, not on the command line
export OBSERVE_ENROLL_TOKEN=obe_enroll_…
curl --proto '=https' --tlsv1.2 -fsSL https://observe.live/agent/private/install.sh | sudo --preserve-env=OBSERVE_ENROLL_TOKEN sh
```

The script Observe serves names the agent version to install and the SHA-256 of each binary, so it does not trust a `checksums.txt` fetched from the same place as the binary. It installs `observe-private-agent` to `/usr/local/bin`, keeps the settings in `/etc/observe-private-agent.env` (mode 600) and, once the agent has enrolled, removes the spent token from that file. On Linux the service runs as a dynamic user; on macOS the installer creates a `_observe` account for it, and passes the settings to launchd as `EnvironmentVariables` (it never runs the settings file as a shell script). The token can also be given on standard input (`--enroll-stdin`) or at a prompt; `--enroll <token>` works but leaves the token in the process list.

The Docker image runs as uid 65532 and owns `/var/lib/observe-private-agent`. To keep the token off the container's environment, mount it as a file and set `OBSERVE_ENROLL_TOKEN_FILE`, or pipe it in with the `-enroll-token-stdin` flag.

| Variable | Meaning |
| --- | --- |
| `OBSERVE_ENROLL_TOKEN` | The one-time token from Observe. Only needed for the first start; it is spent once the agent has enrolled. |
| `OBSERVE_ENROLL_TOKEN_FILE` | A file holding the token (a Docker or Kubernetes secret), used when `OBSERVE_ENROLL_TOKEN` is empty. The agent deletes it after enrolling, if it can. |
| `OBSERVE_ENV_FILE` | The settings file the token came from. After enrolling, the agent removes the `OBSERVE_ENROLL_TOKEN` line from it, if it can write it. The installer sets this up itself. |
| `OBSERVE_URL` | Observe's address. Defaults to `https://observe.live`. Plain `http` is accepted only for localhost. |
| `OBSERVE_STATE_DIR` | Where the Ed25519 key, the credential and the result spool live (mode 0600). Default `/var/lib/observe-private-agent`. Must persist across restarts. |
| `OBSERVE_ALLOW_TARGETS` | Optional allowlist: CIDRs, IPs and host globs (`10.0.0.0/8, *.corp.example.com`), separated by commas or spaces. When set, the agent refuses everything else. `*` stays within one DNS label. |
| `OBSERVE_BLOCK_METADATA` | `true` by default: refuse cloud metadata addresses (the link-local range `169.254.0.0/16` and `fe80::/10`, `fd00:ec2::254`, and the usual names). List an address in `OBSERVE_ALLOW_TARGETS` to allow it. |
| `OBSERVE_CAPTURE_BODY` | `true` by default: send a response snippet and headers with a failing result. Set `false` to send neither. |
| `OBSERVE_CA_FILE` | An extra PEM bundle of certificate authorities, for Observe behind a TLS-inspecting proxy and for targets with a private CA. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | The usual proxy variables, used both to reach Observe and for the checks. |

Flags: `-version`, `-enroll-token-stdin` (reads the enroll token from one line of standard input), `-check-config` (validates the settings, the state directory and the connection to Observe, and exits), and `-once <monitor_id>` (runs one assigned check, prints the result as JSON and posts nothing).

The allowlist and the metadata block are enforced in the agent, so they hold even if someone controls the Observe account or the Observe server. With a proxy configured, the agent connects to the proxy and the proxy resolves the target again itself, so a name that changes its answer between the agent's lookup and the proxy's is not caught. To enforce the policy strictly, put the monitored hosts in `NO_PROXY`. A name the agent cannot resolve is refused rather than handed to the proxy.

The agent runs at most 8 checks at once and reads at most 5 MB of a response, follows at most 20 redirects and refuses response headers over 64 KB. A failing result carries a snippet of the response and its headers, without `Set-Cookie`, `Authorization` and the like.

If Observe is unreachable the agent keeps running its checks and buffers up to a day of results (at most 64 MB in memory), on disk too, and replays them when it can. It exits with status 3 if Observe says its credential was revoked.

## Building

```sh
go test ./...
go build -o observe-agent ./cmd/observe-agent
go build -o observe-private-agent ./cmd/observe-private-agent
docker buildx build --platform linux/amd64,linux/arm64 -t observe-private-agent .   # the private agent image
```

Releases are built with [GoReleaser](https://goreleaser.com) (`.goreleaser.yaml`): static Linux binaries for amd64 and arm64 (and macOS for the private agent), the private agent's multi-arch image, plus `checksums.txt`.

This repository is a read-only mirror of the agent in the Observe monorepo, where it is developed. Issues are welcome; a pull request here gets applied in the monorepo and synced back, so it is closed rather than merged.

## License

MIT, see [LICENSE](LICENSE).
