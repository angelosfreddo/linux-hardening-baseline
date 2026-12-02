# Linux Hardening Checklist (Debian / Ubuntu)

Use this checklist to audit, harden, and verify Debian/Ubuntu cloud servers and virtual machines. Test every item in a non-production VM before rolling out to production.

---

## 1. Filesystem & Mount Options

- [ ] **Separate temporary and high-churn partitions**: Place `/tmp`, `/var`, `/var/tmp`, `/var/log`, and `/home` on dedicated partitions or logical volumes to prevent disk-exhaustion DoS against `/`.
- [ ] **Harden `/tmp` mount flags**: Mount `/tmp` with `nodev,nosuid,noexec` in `/etc/fstab` (or `tmp.mount`) to prevent device creation, SUID escalation, and execution of dropped binaries.
- [ ] **Harden `/var/tmp` mount flags**: Mount `/var/tmp` with `nodev,nosuid,noexec` (or bind-mount to a hardened filesystem).
- [ ] **Harden `/dev/shm` mount flags**: Mount `/dev/shm` (`tmpfs`) with `nodev,nosuid,noexec` to block in-memory payload execution.
- [ ] **Harden `/home` mount flags**: Mount `/home` with `nodev,nosuid` (add `noexec` if local users do not execute binaries from home directories).
- [ ] **Verify mount configurations**: Validate `/etc/fstab` entries with `./tests/sample_fstab_check.sh /etc/fstab` and confirm live mounts via `findmnt`.
- [ ] **Disable unused filesystem kernel modules**: Blacklist unnecessary legacy filesystems (`cramfs`, `freevxfs`, `jffs2`, `hfs`, `hfsplus`, `udf`) under `/etc/modprobe.d/` when not required.
- [ ] **Set sticky bit on world-writable directories**: Ensure all world-writable directories have the sticky bit (`+t`) set so users cannot delete or rename files owned by others.

---

## 2. User & Privilege Controls

- [ ] **Verify UID `0` exclusivity**: Confirm `root` is the only account with UID `0` in `/etc/passwd` (checked by `scripts/audit_host.sh`).
- [ ] **Lock direct root login**: Disable direct root password login (`passwd -l root`) once an administrative sudoer account is verified.
- [ ] **Enforce least-privilege `sudo`**: Grant granular command permissions via `/etc/sudoers.d/` using `visudo`, require re-authentication (`Defaults timestamp_timeout=5`), and log sudo activity (`Defaults logfile="/var/log/sudo.log"`).
- [ ] **Restrict critical system file permissions**:
  - `/etc/passwd`: `0644`, `root:root`
  - `/etc/group`: `0644`, `root:root`
  - `/etc/shadow`: `0640` or `0600`, `root:shadow` (or `root:root`)
  - `/etc/gshadow`: `0640` or `0600`, `root:shadow` (or `root:root`)
  - `/etc/sudoers`: `0440`, `root:root`
- [ ] **Eliminate world-writable files in `/etc`**: Confirm no files under `/etc` carry `o+w` permissions (`scripts/audit_host.sh`).
- [ ] **Audit SUID and SGID binaries**: Review all SUID/SGID executables periodically and remove unnecessary setuid bits (`chmod u-s`) or uninstall unused packages.
- [ ] **Remove or lock unused accounts**: Disable default/service shells (`/usr/sbin/nologin`) and remove stale user accounts promptly.
- [ ] **Enforce strong PAM password and lockout policies**: Configure `libpam-pwquality` and `pam_faillock` for any accounts that require local authentication.

---

## 3. SSH & Remote Access

- [ ] **Disable root SSH login**: Set `PermitRootLogin no` in `/etc/ssh/sshd_config` (see `configs/sshd_config.hardened`).
- [ ] **Require public-key authentication**: Set `PubkeyAuthentication yes`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, and `PermitEmptyPasswords no`.
- [ ] **Limit authentication attempts and grace time**: Set `MaxAuthTries 3`, `MaxSessions 2`, and `LoginGraceTime 30`.
- [ ] **Enforce modern cryptographic algorithms**: Restrict `KexAlgorithms`, `Ciphers`, and `MACs` to strong AEAD/modern algorithms (e.g., `chacha20-poly1305`, `aes256-gcm`, `curve25519-sha256`).
- [ ] **Configure idle session timeouts**: Set `ClientAliveInterval 300` and `ClientAliveCountMax 2` to terminate abandoned sessions.
- [ ] **Disable unnecessary SSH forwarding**: Set `X11Forwarding no`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, and `PermitTunnel no` unless explicitly required by a bastion workflow.
- [ ] **Restrict authorized SSH accounts**: Limit access using `AllowGroups ssh-users` (or `AllowUsers`) and optionally restrict source IPs to a management bastion CIDR (e.g., `192.0.2.0/24`).
- [ ] **Increase SSH audit visibility**: Set `LogLevel VERBOSE` to record key fingerprints on every login.
- [ ] **Validate before reload**: Always run `sudo sshd -t` prior to reloading the `ssh` service.

---

## 4. Kernel & Network Parameters

- [ ] **Preview sysctl changes safely**: Run `./scripts/apply_sysctl_hardening.sh` (dry-run default) to inspect planned kernel parameters.
- [ ] **Enable Reverse Path Filtering**: Set `net.ipv4.conf.all.rp_filter = 1` and `net.ipv4.conf.default.rp_filter = 1` to mitigate IP spoofing (verify compatibility on asymmetric/multi-homed routers).
- [ ] **Disable ICMP redirects**: Set `accept_redirects = 0`, `secure_redirects = 0`, and `send_redirects = 0` for IPv4, plus `accept_redirects = 0` for IPv6.
- [ ] **Enable TCP SYN cookies**: Set `net.ipv4.tcp_syncookies = 1` to mitigate SYN flood exhaustion.
- [ ] **Disable source-routed packets**: Set `accept_source_route = 0` for both IPv4 and IPv6 (`all` and `default`).
- [ ] **Log martian packets**: Enable `net.ipv4.conf.all.log_martians = 1` and `net.ipv4.conf.default.log_martians = 1` to record packets with impossible source addresses.
- [ ] **Ignore broadcast/bogus ICMP**: Set `net.ipv4.icmp_echo_ignore_broadcasts = 1` and `net.ipv4.icmp_ignore_bogus_error_responses = 1`.
- [ ] **Enable RFC 1337 TIME-WAIT assassination protection**: Set `net.ipv4.tcp_rfc1337 = 1`.
- [ ] **Disable IPv6 Router Advertisements (when using static networking)**: Set `net.ipv6.conf.all.accept_ra = 0` and `net.ipv6.conf.default.accept_ra = 0`.
- [ ] **Disable IP forwarding on non-router hosts**: Keep `net.ipv4.ip_forward = 0` and `net.ipv6.conf.all.forwarding = 0` unless the host acts as a router, VPN gateway, or container node.

---

## 5. Firewall & Intrusion Prevention

- [ ] **Enforce default-drop host firewall**: Deploy `nftables` with `policy drop` on `input` and `forward` chains (see `configs/nftables.conf.example`).
- [ ] **Allow only required ingress services**: Explicitly permit loopback, `established,related` state, rate-limited ICMP, and only essential service ports (e.g., SSH restricted to management CIDR `203.0.113.0/24`).
- [ ] **Rate-limit new SSH connections and drop logging**: Throttle new TCP port 22 connections and rate-limit firewall drop logs to prevent log flooding.
- [ ] **Verify firewall persistence across reboots**: Run `sudo nft -c -f /etc/nftables.conf` and confirm `systemctl is-enabled nftables` returns `enabled`.
- [ ] **Enable automated security updates**: Configure `unattended-upgrades` for timely Debian/Ubuntu security patches.
- [ ] **Deploy brute-force / intrusion protection**: Install and tune `fail2ban` (or `crowdsec`) with an `nftables` action for SSH and exposed services.
- [ ] **Centralize and protect logs**: Forward `journald`/`rsyslog` and `auditd` logs to an off-host SIEM or log collector so attackers cannot erase local trails.
- [ ] **Schedule recurring baseline audits**: Run `scripts/audit_host.sh` periodically via CI/CD, Ansible, or a read-only systemd timer and track drift over time.
