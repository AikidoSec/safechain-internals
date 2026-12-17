# Aikido Device Protection for GitHub Actions

Installs Aikido Device Protection on a Linux job, so the package downloads in every later step of that job are checked. It automates the setup from [Device Protection in GitHub Actions](https://help.aikido.dev/aikido-device-protection/deploying-aikido-endpoint/device-protection-mdm-guides/linux/device-protection-in-github-actions): you add one step and your token, and no longer need to source `/etc/profile.d/aikido-*.sh` in each step.

## Usage

Store your Device Protection token as a repository secret (for example `AIKIDO_TOKEN`) and add the action as the first step of each job:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: AikidoSec/safechain-internals/github-action-setup@action-v1
        with:
          token: ${{ secrets.AIKIDO_TOKEN }}
      - uses: actions/checkout@v7
      - run: npm ci
      - run: npm test
```

Each job runs on its own machine, so add the step to every job that installs packages. Only steps after it are covered.

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `token` | yes | | Device Protection token. Pass it from a secret. |
| `self-check` | no | `false` | When `true`, the step fails unless traffic from later steps goes through the agent. It does not test blocking. |
| `debug-logs` | no | `false` | When `true` and setup fails, prints the end of the agent's logs, unredacted, and a summary into the job log. See [Debugging a failed setup](#debugging-a-failed-setup). |

## How it works

1. Installs the agent with the [Linux installer](https://github.com/AikidoSec/safe-chain/blob/main/install-scripts/install-endpoint-linux.sh) in container mode (the CI flavour: no reboot, nothing persisted).
2. Starts it and waits until setup has finished.
3. Exports the proxy and CA-trust variables the agent writes to `/etc/profile.d/aikido-*.sh` (`HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `PIP_CERT`, ...) through `GITHUB_ENV`, so every later step gets them.

The installer always installs the latest agent release.

## Debugging a failed setup

A failed setup always fails the step. By default, when the agent doesn't start, doesn't finish setup or fails the self-check, the step shows the last 100 lines of the daemon's log and error log. For more detail, turn on `debug-logs` and re-run the job:

```yaml
      - uses: AikidoSec/safechain-internals/github-action-setup@action-v1
        with:
          token: ${{ secrets.AIKIDO_TOKEN }}
          debug-logs: true
```

If the installer, start-up, setup or the self-check fails, the step then prints into the job log, before its error:

- **Agent diagnostics**: one line per log file (missing, skipped, or how many lines and bytes of its size are shown), whether the daemon and proxy processes are running, whether the proxy address, setup marker and `/etc/profile.d/aikido-proxy.sh` exist, and what the shown lines contain: error and warning counts, common network and start-up errors (address in use, permission denied, DNS, TLS, timeouts, refused or reset connections, HTTP 4xx/5xx statuses, panics), the daemon's last proxy step and whether the L7 proxy reported it was listening.
- **Agent logs: ...**: one group per file, holding the end of that file as the agent wrote it: the last 200 lines and at most 64 KiB, so the first line may be cut. No more than that is read from each file. The files are the daemon's `endpoint-protection.log` and `.err`, and the L7 and L4 proxies' `.err` files and their two newest hourly logs, all in `/var/log/aikidosecurity/endpoint-protection`. Missing files are reported. Symlinks and anything that isn't a regular file are skipped.

A successful setup prints nothing extra. Nothing is uploaded: the output goes only to the job log, so it works on runners that can't reach Aikido. With `debug-logs` on, the installer's and the agent's output, including these logs, is printed with workflow commands turned off ([`stop-commands`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#stopping-and-starting-workflow-commands)), so a line in a log can't act as a workflow command. If no random marker can be made, the installer and agent output is printed with each line prefixed by `| ` instead, and the log tails are left out.

**Only turn this on where you trust everyone who can read the job's logs.** The lines are not redacted. The agent's logs name the machine (device ID, hostname, MAC and IP addresses), local paths, the hosts the agent talks to, and the token with all but a few characters masked by the agent. GitHub hides only the token itself and other registered secrets in the job log; it does not hide anything else. Anyone with read access to the repository can read its job logs, which for a public repository means everyone. GitHub keeps the logs for the repository's retention period (90 days by default), and anyone with write access can delete a run's logs earlier. Turn `debug-logs` off again once you have what you need.

## Supported

- GitHub-hosted Linux runners (`ubuntu-*`, x64 and arm64). Uses passwordless `sudo`.
- `container:` jobs on Debian/Ubuntu or Enterprise Linux 9/10 images (runs as root; the image needs `bash` and `curl`).

## Testing

`tests/run-in-docker.sh` runs `tests/test.sh` in throwaway Debian, Ubuntu and Rocky Linux containers, with no network. It runs `install.sh` against a synthetic installer, start command and logs, and checks that with `debug-logs` off the output is exactly what it was before the input existed.
