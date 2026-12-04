# LINUX SENTINEL

**Linux host-based security monitoring and mini-EDR project** built with Python, Flask, psutil, YARA, and ClamAV.

LINUX SENTINEL monitors system resources, processes, suspicious behavior, persistence locations, and malware indicators. Events are written to JSONL logs and processed by a threat-scoring engine, with a web dashboard for review.

> **Project status:** Educational / lab mini-EDR. It is not a replacement for an enterprise EDR, antivirus platform, SIEM, or incident-response service.

## Features

- Process and system-resource monitoring
- CPU, memory, disk, network, and disk-I/O telemetry
- Suspicious executable path and command detection
- Process-spawn anomaly and deleted-executable detection
- Persistence monitoring
- Recursive YARA and ClamAV scanning
- Threat scoring and incident classification
- Flask web dashboard with authentication
- Manual process termination with safeguards and audit logging
- Audit-only response recommendations (no automatic remediation)

## Architecture

```text
LINUX SENTINEL
├── sentinel.py       Main agent and event collection
├── behavior.py       Process behavior and persistence monitoring
├── malware.py        YARA and ClamAV scanning
├── threat.py         Threat scoring
├── response.py       Audit-only response recommendations
├── dashboard/
│   ├── app.py        Flask application and API
│   ├── templates/    HTML templates
│   └── static/       CSS and JavaScript
├── config/           Example configuration files
├── yara/             Sample YARA rule
└── systemd/          systemd service templates
```

## Tested environment and requirements

The project was developed for **Debian GNU/Linux 13 (Trixie)**.

Expected components:

- Python 3.13
- Flask 3.x
- psutil 7.x
- YARA 4.x
- ClamAV 1.x
- systemd

Root privileges are required to install the agent and configure its system services. The agent runs as root so it can inspect host processes and protected filesystem locations. The dashboard runs as a separate, unprivileged account.

---

# Installation on a fresh Debian 13 system

The following steps assume a fresh Debian 13 host and that this repository is available on GitHub.

## 1. Update Debian

```bash
apt update
apt upgrade -y
```

## 2. Install operating-system dependencies

```bash
apt install -y \
    git \
    python3 \
    python3-pip \
    python3-venv \
    procps \
    curl \
    jq \
    nano \
    openssl \
    yara \
    clamav \
    clamav-freshclam
```

Check the installed tools:

```bash
python3 --version
yara --version
clamscan --version
```

## 3. Clone the repository

Replace `YOUR_USERNAME` with the GitHub account or organization that hosts this repository.

```bash
git clone https://github.com/YOUR_USERNAME/linux-sentinel.git \
    /opt/linux-sentinel

cd /opt/linux-sentinel
```

If the repository is private, configure Git authentication before cloning.

## 4. Create the Python virtual environment

```bash
python3 -m venv /opt/linux-sentinel/venv

/opt/linux-sentinel/venv/bin/pip install --upgrade pip

/opt/linux-sentinel/venv/bin/pip install \
    -r /opt/linux-sentinel/requirements.txt
```

Verify the Python dependencies:

```bash
/opt/linux-sentinel/venv/bin/python -c \
'import flask, psutil; print("Python dependencies OK")'
```

## 5. Create the service group and dashboard account

The `linux-sentinel` group provides read access to the agent event logs. The dashboard runs as the unprivileged `sentinelweb` account.

```bash
groupadd --system linux-sentinel

useradd \
    --system \
    --no-create-home \
    --shell /usr/sbin/nologin \
    sentinelweb

usermod -aG linux-sentinel sentinelweb
```

If these accounts already exist, inspect them and add the required group membership instead of creating them again.

## 6. Set project permissions

The dashboard needs read and directory-traversal access to the application and its virtual environment. Keep the Python virtual environment's executable permissions intact.

```bash
chown -R root:sentinelweb /opt/linux-sentinel

find /opt/linux-sentinel -type d -exec chmod 750 {} \;

find /opt/linux-sentinel -type f \
    ! -path '/opt/linux-sentinel/venv/*' \
    -exec chmod 640 {} \;
```

The virtual environment is intentionally excluded from the file-mode change so its interpreter and installed command permissions are preserved.

## 7. Create configuration, log, and audit directories

```bash
mkdir -p /etc/linux-sentinel/yara
mkdir -p /var/log/linux-sentinel
mkdir -p /var/lib/linux-sentinel-dashboard

chown root:root /etc/linux-sentinel
chmod 755 /etc/linux-sentinel

chown root:root /etc/linux-sentinel/yara
chmod 755 /etc/linux-sentinel/yara

chown root:linux-sentinel /var/log/linux-sentinel
chmod 2750 /var/log/linux-sentinel

chown sentinelweb:sentinelweb \
    /var/lib/linux-sentinel-dashboard

chmod 750 /var/lib/linux-sentinel-dashboard
```

## 8. Configure the monitoring agent

Copy the example configuration:

```bash
cp /opt/linux-sentinel/config/sentinel.conf.example \
    /etc/linux-sentinel/sentinel.conf

chmod 644 /etc/linux-sentinel/sentinel.conf
```

Edit it if required:

```bash
nano /etc/linux-sentinel/sentinel.conf
```

Default configuration:

```ini
[monitor]
interval = 5
consecutive_samples = 3

[threshold]
cpu_percent = 80
memory_percent = 25

system_cpu_percent = 90
system_memory_percent = 90
disk_percent = 90

[logging]
log_directory = /var/log/linux-sentinel

[alert]
cooldown = 60
telemetry_interval = 60
```

The thresholds are starting values. Adjust them to suit the workload and expected behavior of the host.

## 9. Install and validate the YARA rule

Copy the sample rule into the path expected by the scanner:

```bash
cp /opt/linux-sentinel/yara/sentinel_rules.yar \
    /etc/linux-sentinel/yara/sentinel_rules.yar

chmod 644 /etc/linux-sentinel/yara/sentinel_rules.yar
```

Validate that YARA can load the rule:

```bash
yara -r \
    /etc/linux-sentinel/yara/sentinel_rules.yar \
    /tmp
```

No output is normal when no file matches the rule.

### Important: the included rule is a test marker

The repository includes `Linux_Sentinel_Test_Marker`, which detects the literal string `LINUX_SENTINEL_YARA_TEST_MARKER`. It is included to test the YARA integration; it is **not** a production malware-signature collection.

You can test it with a temporary file:

```bash
printf '%s\n' 'LINUX_SENTINEL_YARA_TEST_MARKER' \
    > /tmp/sentinel-yara-test.txt

yara /etc/linux-sentinel/yara/sentinel_rules.yar \
    /tmp/sentinel-yara-test.txt

rm -f /tmp/sentinel-yara-test.txt
```

Expected output:

```text
Linux_Sentinel_Test_Marker /tmp/sentinel-yara-test.txt
```

Add and maintain trusted YARA rules appropriate to your environment before relying on YARA for real threat detection.

## 10. Update ClamAV signatures

Enable the FreshClam updater:

```bash
systemctl enable --now clamav-freshclam
```

Check its status:

```bash
systemctl status clamav-freshclam
```

Check the scanner:

```bash
clamscan --version
```

ClamAV detection depends on current virus definitions. Allow the updater to download its database before evaluating scan results. If FreshClam reports that another update process is already running, inspect the service rather than starting a second updater manually.

## 11. Configure dashboard credentials and secret

Copy the example environment file:

```bash
cp /opt/linux-sentinel/config/dashboard.env.example \
    /etc/linux-sentinel/dashboard.env
```

Generate a persistent random secret:

```bash
openssl rand -hex 32
```

Edit the environment file:

```bash
nano /etc/linux-sentinel/dashboard.env
```

Set your own strong password and the generated secret:

```ini
SENTINEL_DASHBOARD_PASSWORD=REPLACE_WITH_A_STRONG_PASSWORD
SENTINEL_DASHBOARD_SECRET=REPLACE_WITH_THE_GENERATED_RANDOM_SECRET
SENTINEL_DASHBOARD_HOST=127.0.0.1
SENTINEL_DASHBOARD_PORT=8080
SENTINEL_EVENT_LOG=/var/log/linux-sentinel/events.jsonl
```

Protect the file:

```bash
chown root:root /etc/linux-sentinel/dashboard.env
chmod 600 /etc/linux-sentinel/dashboard.env
```

Do not commit this real environment file, passwords, or secret keys to Git.

The dashboard requires `SENTINEL_DASHBOARD_PASSWORD`. A persistent `SENTINEL_DASHBOARD_SECRET` prevents session signing keys from changing unexpectedly after a restart.

## 12. Install the systemd service files

Copy the supplied unit files:

```bash
cp /opt/linux-sentinel/systemd/linux-sentinel.service \
    /etc/systemd/system/linux-sentinel.service

cp /opt/linux-sentinel/systemd/linux-sentinel-dashboard.service \
    /etc/systemd/system/linux-sentinel-dashboard.service
```

The agent service:

- Runs as root for host monitoring.
- Uses `ProtectHome=read-only` so it can inspect home directories without writing to them.
- Uses `PrivateTmp=false` so scans of `/tmp` and `/var/tmp` see the host's actual temporary directories.
- Can write agent logs under `/var/log/linux-sentinel`.

The dashboard service:

- Runs as `sentinelweb`, not root.
- Reads event logs through the `linux-sentinel` group.
- Can write its process-action audit log under `/var/lib/linux-sentinel-dashboard`.
- Uses systemd filesystem protections.

Reload systemd and enable both services:

```bash
systemctl daemon-reload

systemctl enable --now linux-sentinel
systemctl enable --now linux-sentinel-dashboard
```

## 13. Verify the installation

Check both services:

```bash
systemctl status linux-sentinel
systemctl status linux-sentinel-dashboard
```

Check recent agent logs:

```bash
journalctl -u linux-sentinel -n 50 --no-pager
```

Check recent dashboard logs:

```bash
journalctl -u linux-sentinel-dashboard -n 50 --no-pager
```

Check whether the agent is writing events:

```bash
tail -n 20 /var/log/linux-sentinel/events.jsonl
```

Check the dashboard health endpoint locally:

```bash
curl http://127.0.0.1:8080/health
```

Expected response:

```json
{"status":"ok"}
```

The health endpoint confirms that the Flask application responds; it does not by itself prove that every monitoring component is working.

## 14. Access the dashboard through SSH

By default, the dashboard binds to `127.0.0.1:8080`, so it is not directly exposed on the server's network interfaces.

From your local computer, create an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 USER@SERVER_IP
```

Replace `USER` and `SERVER_IP` with your SSH username and server address.

Keep the SSH session open, then visit:

```text
http://127.0.0.1:8080
```

Log in with the password configured in `/etc/linux-sentinel/dashboard.env`.

Do not expose the development Flask server directly to the public internet. For remote browser access beyond an SSH tunnel, deploy behind a properly configured production WSGI server and HTTPS reverse proxy, with suitable network restrictions.

---

# Operations

## Useful systemd commands

Restart the agent:

```bash
systemctl restart linux-sentinel
```

Restart the dashboard:

```bash
systemctl restart linux-sentinel-dashboard
```

Stop the agent:

```bash
systemctl stop linux-sentinel
```

Stop the dashboard:

```bash
systemctl stop linux-sentinel-dashboard
```

Follow agent logs:

```bash
journalctl -u linux-sentinel -f
```

Follow dashboard logs:

```bash
journalctl -u linux-sentinel-dashboard -f
```

## Malware scan behavior

The malware scanner checks these locations:

- `/tmp`
- `/var/tmp`
- `/dev/shm`
- `/home`

The scan interval is 300 seconds and the subprocess timeout is 180 seconds. Both YARA and ClamAV scan recursively. The scanner records detections and scan errors in the event log.

Scanning large directories can consume CPU, disk I/O, and time. Tune the implementation and scan scope for the host before deploying it on production workloads.

## Threat scoring

The threat-scoring engine evaluates selected events over a rolling time window and assigns a score and severity level. It is a heuristic indicator, not a definitive determination that a host is compromised.

## Response engine and process termination

The response engine runs in **audit mode**. It emits recommendations for high-severity situations but does not automatically kill processes, change system configuration, or remediate threats.

The dashboard's process termination feature is a separate **manual operator action**. It has ownership and process-identity checks and records actions in its audit log. Review the target process carefully before using it.

---

# Security considerations

- The monitoring agent runs with root privileges. Review the code before installing it on a system you care about.
- The dashboard runs as the unprivileged `sentinelweb` account.
- Keep `/etc/linux-sentinel/dashboard.env` readable only by root.
- Use a strong dashboard password and a persistent random secret.
- Keep the dashboard bound to localhost when accessing it through SSH.
- Use HTTPS and enable secure cookies when deploying behind a correctly configured HTTPS proxy.
- Keep ClamAV signatures and any additional YARA rules up to date.
- The included YARA rule is a test marker only.
- Detection depends on configured thresholds, signatures, permissions, and host workload.
- This project does not provide automatic containment or guaranteed malware detection.

## Troubleshooting

### Dashboard service fails to start

Check the service logs:

```bash
journalctl -u linux-sentinel-dashboard -n 100 --no-pager
```

Confirm that the environment file exists and contains a non-empty `SENTINEL_DASHBOARD_PASSWORD`:

```bash
ls -l /etc/linux-sentinel/dashboard.env
```

Check that the dashboard account can read the project files and event log:

```bash
id sentinelweb
namei -l /opt/linux-sentinel/dashboard/app.py
namei -l /var/log/linux-sentinel/events.jsonl
```

### Agent cannot find YARA rules

Confirm the configured rules file exists:

```bash
ls -l /etc/linux-sentinel/yara/sentinel_rules.yar
```

Validate it:

```bash
yara -r /etc/linux-sentinel/yara/sentinel_rules.yar /tmp
```

### Dashboard cannot read events

Check the agent log directory ownership and dashboard group membership:

```bash
ls -ld /var/log/linux-sentinel
id sentinelweb
```

After changing supplementary group membership, restart the dashboard service:

```bash
systemctl restart linux-sentinel-dashboard
```

---

## License

Choose and add an open-source license before publishing or redistributing this repository. Until a license is added, do not assume that others have permission to reuse the code.
