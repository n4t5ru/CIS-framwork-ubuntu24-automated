# CIS Ubuntu 24.04 LTS Hardening Script

Automated hardening script based on the **CIS Ubuntu Linux 24.04 LTS Benchmark**. It applies security controls across seven domains — from filesystem configuration to kernel hardening — in a single run.

## What It Does

| # | Domain | Key Actions |
|---|--------|-------------|
| 1 | **Initial Setup** | Disables unused filesystems, hardens mount options, enables AppArmor, locks down GRUB, restricts core dumps, enables ASLR |
| 2 | **Services** | Flags unnecessary packages (X11, Avahi, CUPS, Samba, etc.) for removal, configures time synchronisation |
| 3 | **Network** | Applies sysctl hardening (source routing, ICMP redirects, SYN cookies, martian logging), disables DCCP/SCTP/RDS/TIPC, configures UFW with default-deny |
| 4 | **Logging & Auditing** | Installs and configures auditd with comprehensive CIS rules (immutable), sets up rsyslog and journald persistence |
| 5 | **Access & Auth** | Hardens SSH (key-only, strong ciphers, no root login), enforces password quality (minlen 14, complexity), configures pam_faillock account lockout, restricts cron and su |
| 6 | **System Maintenance** | Sets correct permissions on /etc/passwd, shadow, group files, enforces umask 027, sets shell idle timeout |
| 7 | **Additional Hardening** | Sets login banners, disables USB storage, hardens /proc with hidepid=2, masks Ctrl+Alt+Del, restricts kernel pointers and ptrace |

## Prerequisites

- Ubuntu 24.04 LTS
- Root access
- SSH key-based authentication configured **before** running (the script disables password auth)

## Usage

```bash
# Clone the repository
git clone https://github.com/n4t5ru/linux-server-CIS.git
cd linux-server-CIS

# Review the script first!
less cis-harden-ubuntu2404.sh

# Run as root
sudo bash cis-harden-ubuntu2404.sh
```

## What Gets Created

| Path | Purpose |
|------|---------|
| `/var/log/cis-hardening-<timestamp>.log` | Full run log |
| `/root/cis-backup-<timestamp>/` | Backups of all modified config files |
| `/etc/modprobe.d/cis-*.conf` | Filesystem and protocol blacklists |
| `/etc/sysctl.d/99-cis-*.conf` | Kernel parameter hardening |
| `/etc/ssh/sshd_config.d/99-cis-hardening.conf` | SSH hardening drop-in |
| `/etc/audit/rules.d/cis.rules` | Audit rules |
| `/etc/security/pwquality.conf` | Password quality policy |
| `/etc/security/faillock.conf` | Account lockout policy |

## Post-Hardening Steps

1. **Reboot** to apply kernel module blacklists and audit immutability
2. **Verify SSH access** (key-based) before closing your current session
3. **Review UFW rules** — `ufw status verbose` — and add any required service ports
4. **Set a GRUB password** — `grub-mkpasswd-pbkdf2`
5. **Run an audit** — `lynis audit system`
6. **Partition layout** — create separate partitions for `/tmp`, `/var`, `/var/log`, `/home` if not already done

## Disclaimer

This script is provided as-is. **Review every section before running in production.** Some controls may break services depending on your environment. Always back up and test in a lab first.

## License

This project is licensed under the [MIT License](LICENSE).

## Author

**n4t5ru** — [hello@nasru.me](mailto:hello@nasru.me)
