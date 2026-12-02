# linux-hardening-baseline

A reproducible, production-style security auditing and hardening baseline for **Debian and Ubuntu Linux** cloud instances and virtual machines.

This repository provides read-only host auditing, safe dry-run kernel hardening, hardened reference service configurations, and standalone validation tests aligned with Cloud & Infrastructure Security best practices (such as the CIS Debian/Ubuntu Linux Benchmarks).

---

## Purpose

Cloud VMs and self-managed Linux servers frequently ship with permissive defaults meant for convenience rather than defense-in-depth. `linux-hardening-baseline` gives infrastructure engineers and security practitioners a transparent, auditable starting point to:

- **Assess** host posture safely without modifying system state (`scripts/audit_host.sh`).
- **Harden** kernel networking parameters with automatic backups and dry-run previews (`scripts/apply_sysctl_hardening.sh`).
- **Standardize** critical network-facing configurations for OpenSSH and `nftables` (`configs/`).
- **Verify** filesystem mount hardening policies locally without root privileges (`tests/sample_fstab_check.sh`).

---

## Threat Vectors Mitigated

| Threat Vector | Controls Included in This Baseline |
| --- | --- |
| **SSH Brute-Force & Credential Stuffing** | Disables root login and password authentication, enforces public-key auth, restricts `MaxAuthTries` and `LoginGraceTime`, enforces strong ciphers/MACs/KEX, and rate-limits new SSH connections at the firewall. |
| **Local Privilege Escalation** | Audits for unauthorized UID `0` accounts, world-writable files under `/etc`, misconfigured permissions on `/etc/shadow`, `/etc/passwd`, and `/etc/sudoers`, and unexpected SUID/SGID binaries. |
| **Network Spoofing, MITM & DoS** | Enables strict reverse-path filtering (`rp_filter`), enables TCP SYN cookies, disables IPv4/IPv6 ICMP redirects and source routing, logs martian packets, and enforces default-drop `nftables` filtering. |
| **Unrestricted Temp Execution** | Audits and validates `noexec`, `nosuid`, and `nodev` mount flags on high-risk writable partitions (`/tmp`, `/var/tmp`, `/dev/shm`) to block dropped payload execution. |

---

## Repository Structure

```text
linux-hardening-baseline/
├── README.md                          # Project overview, threat model, usage, and safety guidance
├── .gitignore                         # Ignores local backups, audit outputs, and sensitive overrides
├── docs/
│   └── hardening-checklist.md         # Domain-by-domain hardening and verification checklist
├── scripts/
│   ├── audit_host.sh                  # Read-only security audit script (makes zero changes)
│   └── apply_sysctl_hardening.sh      # Kernel network hardening script (--dry-run by default)
├── configs/
│   ├── sshd_config.hardened           # Hardened OpenSSH server reference configuration
│   └── nftables.conf.example          # Default-drop nftables baseline ruleset
└── tests/
    └── sample_fstab_check.sh          # Standalone, rootless fstab mount-flag validation test suite
```

---

## Usage Instructions

### 1. Run a Read-Only Host Security Audit

`scripts/audit_host.sh` inspects the local system without making any modifications. Running with `sudo` allows full inspection of `/etc/shadow`, `sshd -T`, and active firewall rulesets, though it also runs cleanly as a regular user.

```bash
chmod +x scripts/audit_host.sh
sudo ./scripts/audit_host.sh
```

### 2. Preview and Apply Kernel Network Hardening (`sysctl`)

By default, `scripts/apply_sysctl_hardening.sh` runs in **`--dry-run` mode** and does not alter any system files.

```bash
# Preview changes safely (no root required, no system changes)
./scripts/apply_sysctl_hardening.sh

# Explicitly back up /etc/sysctl.d/ and apply hardened kernel parameters
sudo ./scripts/apply_sysctl_hardening.sh --apply
```

Backups of existing `/etc/sysctl.d/` files are saved to `/var/backups/linux-hardening-baseline/` before any changes are written.

### 3. Deploy the Hardened SSH Configuration

Before applying `configs/sshd_config.hardened`:

1. Confirm that an administrative non-root user exists with `sudo` access and a verified SSH public key in `~/.ssh/authorized_keys`.
2. Review `AllowGroups` / `AllowUsers` and optional management CIDR rules (using your own bastion/VPN CIDR rather than the RFC 5737 documentation example `192.0.2.0/24`).
3. Validate syntax **before** reloading the SSH daemon:

```bash
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
sudo install -m 0600 -o root -g root configs/sshd_config.hardened /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
```

> Keep your existing SSH session open and verify a **new** SSH login in a separate terminal before closing the original session.

### 4. Validate and Load the `nftables` Firewall Baseline

Review `configs/nftables.conf.example` and adjust allowed ports or management source CIDRs (examples use RFC 5737 documentation ranges such as `203.0.113.0/24`).

```bash
# Check ruleset syntax without applying it
sudo nft -c -f configs/nftables.conf.example

# Install and enable the nftables baseline
sudo cp /etc/nftables.conf /etc/nftables.conf.bak 2>/dev/null || true
sudo install -m 0640 -o root -g root configs/nftables.conf.example /etc/nftables.conf
sudo systemctl enable --now nftables
sudo nft list ruleset
```

### 5. Run the Standalone `fstab` Validation Tests

Run the built-in test suite on any POSIX/Bash environment (Linux, macOS, WSL, or Git Bash) without root privileges:

```bash
./tests/sample_fstab_check.sh
```

You can also validate an existing `fstab` file read-only:

```bash
./tests/sample_fstab_check.sh /etc/fstab
```

---

## Safety Disclaimer

> **WARNING — Test in an Isolated Environment First**
>
> Hardening controls—especially SSH authentication restrictions, `nftables` default-drop rules, `noexec` mount flags, and `sysctl` routing parameters—can **lock out remote administrators** or break workloads that depend on legacy behavior (such as container bridges, VPN forwarding, or scripts executed from `/tmp`).
>
> - Always validate all scripts and configuration files in an **isolated VM or staging environment** before applying them to production hosts.
> - Ensure you have **out-of-band console access** (cloud serial console, hypervisor console, or IPMI/iDRAC) before modifying SSH or firewall rules.
> - Review every parameter against your workload requirements (for example, hosts running Kubernetes, Docker, or WireGuard may require specific forwarding or `rp_filter` adjustments).
> - This repository is provided for educational and baseline infrastructure hardening purposes without warranty; you remain responsible for change management and operational verification in your environment.
