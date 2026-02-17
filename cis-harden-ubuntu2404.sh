#!/usr/bin/env bash

: '
    Author:         n4t5ru
    Email:          hello@nasru.me
    Version:        1.0
    Created:        17/FEB/2026
    ScriptName:     CIS-Harden-Ubuntu2404.sh
    Description:    CIS Ubuntu Linux 24.04 LTS Benchmark – Automated Hardening Script
    License:        MIT
    How To:         Run the script as Root
    DISCLAIMER:     Review every section before running in production. Back up first.
                    Some controls may break services – test in a lab environment.
'

set -euo pipefail
IFS=$'\n\t'

#---------------------------------------
# Globals & helpers
#---------------------------------------
LOG="/var/log/cis-hardening-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR="/root/cis-backup-$(date +%Y%m%d-%H%M%S)"
PASS=0; FAIL=0; SKIP=0; TOTAL=0
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

banner() {
    echo -e "\n${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║  CIS Ubuntu 24.04 LTS Benchmark - Automated Hardening        ║${NC}"
    echo -e "${CYAN}║  By: N4T5RU                                                  ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}\n"
}

log()  { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
info() { echo -e "${GREEN}[✓]${NC} $*" | tee -a "$LOG"; ((PASS++)); ((TOTAL++)); }
warn() { echo -e "${YELLOW}[⚠]${NC} $*" | tee -a "$LOG"; ((SKIP++)); ((TOTAL++)); }
fail() { echo -e "${RED}[✗]${NC} $*" | tee -a "$LOG"; ((FAIL++)); ((TOTAL++)); }
section() { echo -e "\n${CYAN}━━━ $* ━━━${NC}" | tee -a "$LOG"; }

backup_file() {
    local f="$1"
    if [[ -f "$f" ]]; then
        mkdir -p "$BACKUP_DIR$(dirname "$f")"
        cp -a "$f" "$BACKUP_DIR$f"
    fi
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "This script must be run as root." >&2
        exit 1
    fi
}

# PRE-FLIGHT
preflight() {
    section "Pre-flight checks"
    require_root
    mkdir -p "$BACKUP_DIR"

    # Verify Ubuntu 24.04
    if grep -q "24.04" /etc/os-release 2>/dev/null; then
        info "Running on Ubuntu 24.04 LTS"
    else
        fail "NOT Ubuntu 24.04 – script may not apply correctly"
    fi

    log "Backup directory: $BACKUP_DIR"
    log "Log file: $LOG"
}

#INITIAL SETUP

#Filesystem Configuration
filesystem_config() {
    section "Filesystem Configuration"

    #Disable unused filesystems
    local unused_fs=(cramfs freevxfs hfs hfsplus jffs2 squashfs udf)
    for fs in "${unused_fs[@]}"; do
        if ! lsmod | grep -qw "$fs"; then
            cat > "/etc/modprobe.d/cis-${fs}.conf" <<EOF
install ${fs} /bin/false
blacklist ${fs}
EOF
            info "Disabled filesystem: $fs"
        else
            warn "1$fs is currently loaded – blacklisted for next boot"
            cat > "/etc/modprobe.d/cis-${fs}.conf" <<EOF
install ${fs} /bin/false
blacklist ${fs}
EOF
        fi
    done

    # 1.1.2-1.1.5  /tmp, /var, /var/tmp, /var/log, /home mount options
    # We configure options rather than partitioning (partitioning is site-specific)
    local fstab="/etc/fstab"
    backup_file "$fstab"

    declare -A mount_opts=(
        ["/tmp"]="defaults,nosuid,nodev,noexec"
        ["/var/tmp"]="defaults,nosuid,nodev,noexec"
        ["/home"]="defaults,nosuid,nodev"
        ["/dev/shm"]="defaults,nosuid,nodev,noexec"
    )

    for mnt in "${!mount_opts[@]}"; do
        if findmnt -n "$mnt" &>/dev/null; then
            info "$mnt is a separate mount – verifying options"
            # Apply runtime options
            mount -o remount,"${mount_opts[$mnt]}" "$mnt" 2>/dev/null || true
        else
            warn "$mnt is NOT a separate partition (manual partitioning recommended)"
        fi
    done

    # /dev/shm hardening (always available as tmpfs)
    if ! grep -q '/dev/shm' "$fstab"; then
        echo "tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec 0 0" >> "$fstab"
        mount -o remount,nosuid,nodev,noexec /dev/shm 2>/dev/null || true
        info "/dev/shm hardened in fstab"
    fi
}

# Configure Software Updates
software_updates() {
    section "Software Updates & Package Manager"

    # Ensure GPG keys are configured
    if apt-key list 2>/dev/null | grep -q "ubuntu"; then
        info "Package manager GPG keys configured"
    else
        warn "Verify GPG keys manually"
    fi

    # Enable automatic security updates
    apt-get install -y unattended-upgrades apt-listchanges >/dev/null 2>&1
    backup_file "/etc/apt/apt.conf.d/20auto-upgrades"
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
    info "Unattended security upgrades enabled"

    # Apply pending security updates
    log "Applying pending security updates (this may take a while)..."
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq 2>/dev/null
    info "System packages updated"
}

# Mandatory Access Control (AppArmor)
configure_apparmor() {
    section "Mandatory Access Control (AppArmor)"

    apt-get install -y apparmor apparmor-utils >/dev/null 2>&1

    if systemctl is-active --quiet apparmor; then
        info "AppArmor is active"
    else
        systemctl enable --now apparmor
        info "AppArmor enabled and started"
    fi

    # Set all profiles to enforce or complain mode
    local enforced
    enforced=$(apparmor_status 2>/dev/null | grep -c "enforce" || true)
    info "AppArmor profiles in enforce mode: $enforced"

    # Ensure no unconfined processes (informational)
    local unconfined
    unconfined=$(apparmor_status 2>/dev/null | grep -c "unconfined" || true)
    if [[ "$unconfined" -gt 0 ]]; then
        warn "$unconfined unconfined process(es) detected – review with 'aa-unconfined'"
    else
        info "No unconfined processes"
    fi
}

# 1.4 Bootloader Configuration
bootloader_config() {
    section "Bootloader Configuration"

    # Ensure GRUB permissions are restricted
    local grub_cfg="/boot/grub/grub.cfg"
    if [[ -f "$grub_cfg" ]]; then
        chown root:root "$grub_cfg"
        chmod 600 "$grub_cfg"
        info "GRUB config permissions set to 600"
    else
        warn "$grub_cfg not found"
    fi

    # Note: Setting a GRUB password is highly recommended but requires
    # interactive input – log recommendation instead of automating.
    warn " GRUB bootloader password NOT set (requires manual 'grub-mkpasswd-pbkdf2')"
}

# Process Hardening
process_hardening() {
    section "Process Hardening"

    backup_file "/etc/security/limits.conf"

    # Restrict core dumps
    cat > /etc/security/limits.d/cis-coredump.conf <<'EOF'
* hard core 0
EOF

    backup_file "/etc/sysctl.d/99-cis-coredump.conf"
    cat > /etc/sysctl.d/99-cis-coredump.conf <<'EOF'
fs.suid_dumpable = 0
EOF

    # Enable ASLR
    cat > /etc/sysctl.d/99-cis-aslr.conf <<'EOF'
kernel.randomize_va_space = 2
EOF

    sysctl -w fs.suid_dumpable=0 >/dev/null 2>&1
    sysctl -w kernel.randomize_va_space=2 >/dev/null 2>&1

    info "Core dumps restricted"
    info "ASLR enabled (kernel.randomize_va_space=2)"

    # Disable prelink if present
    if command -v prelink &>/dev/null; then
        prelink -ua 2>/dev/null || true
        apt-get purge -y prelink >/dev/null 2>&1
        info "Prelink removed"
    else
        info "Prelink not installed"
    fi
}

# SERVICES
# Remove or disable unnecessary services
remove_services() {
    section "Remove Unnecessary Services"

    local services_to_remove=(
        xserver-xorg-core
        avahi-daemon
        cups
        isc-dhcp-server
        slapd
        nfs-kernel-server
        bind9
        vsftpd
        apache2
        dovecot-core
        samba
        squid
        snmpd
        rsh-client
        talk
        telnet
        ldap-utils
        rpcbind
        nis
    )

    for pkg in "${services_to_remove[@]}"; do
        if dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
            warn "$pkg is installed (remove manually if not needed: apt purge $pkg)"
        else
            info "$pkg is not installed"
        fi
    done
}

# Ensure time synchronization is configured
time_sync() {
    section "Time Synchronization"

    if systemctl is-active --quiet systemd-timesyncd || \
       systemctl is-active --quiet chrony || \
       systemctl is-active --quiet ntp; then
        info "Time synchronization service is active"
    else
        systemctl enable --now systemd-timesyncd
        info "Enabled systemd-timesyncd"
    fi

    timedatectl set-ntp true 2>/dev/null || true
    info "NTP synchronization enabled"
}

# NETWORK CONFIGURATION
network_params() {
    section "Network Parameters (Host)"

    backup_file "/etc/sysctl.d/99-cis-network.conf"
    cat > /etc/sysctl.d/99-cis-network.conf <<'SYSCTL'
#---------------------------------------
# 3.1 Host Network Parameters
#---------------------------------------
# Disable IP forwarding
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# Disable packet redirect sending
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

#---------------------------------------
# 3.2 Network Parameters (Host & Router)
#---------------------------------------
# Disable source routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Disable ICMP redirect acceptance
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Disable secure ICMP redirect acceptance
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0

# Log suspicious (martian) packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Ignore broadcast ICMP requests
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore bogus ICMP error responses
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Enable reverse path filtering
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Enable TCP SYN Cookies
net.ipv4.tcp_syncookies = 1

# Disable IPv6 router advertisements
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
SYSCTL

    sysctl --system >/dev/null 2>&1
    info "Host and router network parameters applied via sysctl"
}

# Uncommon network protocols
disable_uncommon_protocols() {
    section "Uncommon Network Protocols"

    local protocols=(dccp sctp rds tipc)
    for proto in "${protocols[@]}"; do
        cat > "/etc/modprobe.d/cis-${proto}.conf" <<EOF
install ${proto} /bin/false
blacklist ${proto}
EOF
        info "3.3.x – Disabled protocol: $proto"
    done
}

# Firewall Configuration
firewall_config() {
    section "Firewall Configuration (UFW)"

    apt-get install -y ufw >/dev/null 2>&1

    # Reset to defaults
    ufw --force reset >/dev/null 2>&1

    # Default policies
    ufw default deny incoming >/dev/null 2>&1
    ufw default allow outgoing >/dev/null 2>&1
    ufw default deny routed >/dev/null 2>&1

    # Allow SSH (CRITICAL – ensure you don't lock yourself out)
    ufw allow in 22/tcp comment "SSH" >/dev/null 2>&1

    # Enable loopback
    ufw allow in on lo >/dev/null 2>&1
    ufw deny in from 127.0.0.0/8 >/dev/null 2>&1
    ufw deny in from ::1 >/dev/null 2>&1

    # Enable firewall
    ufw --force enable >/dev/null 2>&1
    info "UFW installed and enabled"
    info "Default deny incoming, allow outgoing"
    info "SSH (22/tcp) allowed"
    info "Loopback traffic configured"
    warn "Review 'ufw status verbose' and add service-specific rules"
}

# LOGGING AND AUDITING
configure_logging() {
    section "Configure System Accounting (auditd)"

    apt-get install -y auditd audispd-plugins >/dev/null 2>&1
    systemctl enable --now auditd >/dev/null 2>&1

    backup_file "/etc/audit/rules.d/cis.rules"
    cat > /etc/audit/rules.d/cis.rules <<'AUDITRULES'
# CIS Benchmark – Audit Rules for Ubuntu 24.04 LTS

# Ensure events that modify date/time are collected
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change
-a always,exit -F arch=b64 -S clock_settime -k time-change
-a always,exit -F arch=b32 -S clock_settime -k time-change
-w /etc/localtime -p wa -k time-change

# Ensure events that modify user/group info are collected
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# Ensure events that modify the network environment are collected
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname -S setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/netplan -p wa -k system-locale

# Ensure login and logout events are collected
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/log/tallylog -p wa -k logins

# Ensure session initiation info is collected
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session

# Ensure discretionary access control changes are collected
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k perm_mod
-a always,exit -F arch=b32 -S chmod -S fchmod -S fchmodat -k perm_mod
-a always,exit -F arch=b64 -S chown -S fchown -S fchownat -S lchown -k perm_mod
-a always,exit -F arch=b32 -S chown -S fchown -S fchownat -S lchown -k perm_mod
-a always,exit -F arch=b64 -S setxattr -S lsetxattr -S fsetxattr -S removexattr -S lremovexattr -S fremovexattr -k perm_mod
-a always,exit -F arch=b32 -S setxattr -S lsetxattr -S fsetxattr -S removexattr -S lremovexattr -S fremovexattr -k perm_mod

# Ensure unauthorized file access attempts are collected
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b32 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b32 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access

# Ensure successful filesystem mounts are collected
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts

# Ensure file deletion events are collected
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete
-a always,exit -F arch=b32 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Ensure changes to sudoers are collected
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope

# Ensure sudo command usage is collected
-w /var/log/sudo.log -p wa -k actions

# Ensure kernel module loading/unloading is collected
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules

# Make audit config immutable (requires reboot to change)
-e 2
AUDITRULES

    # Load rules
    augenrules --load >/dev/null 2>&1 || true
    info "4.1.1 – auditd installed and enabled"
    info "4.1.2 – Comprehensive CIS audit rules deployed"
    info "4.1.3 – Audit configuration made immutable (-e 2)"
}

configure_rsyslog() {
    section "4.2 – Configure Logging (rsyslog / journald)"

    # Ensure rsyslog is installed and running
    apt-get install -y rsyslog >/dev/null 2>&1
    systemctl enable --now rsyslog >/dev/null 2>&1
    info "rsyslog installed and enabled"

    # Ensure log file permissions
    backup_file "/etc/rsyslog.conf"
    if ! grep -q '^\$FileCreateMode' /etc/rsyslog.conf; then
        echo '$FileCreateMode 0640' >> /etc/rsyslog.conf
    fi
    info "rsyslog file creation mode set to 0640"

    # Configure journald to forward to rsyslog and persist
    local journald_conf="/etc/systemd/journald.conf"
    backup_file "$journald_conf"
    sed -i 's/^#\?Storage=.*/Storage=persistent/' "$journald_conf"
    sed -i 's/^#\?Compress=.*/Compress=yes/' "$journald_conf"
    sed -i 's/^#\?ForwardToSyslog=.*/ForwardToSyslog=yes/' "$journald_conf"
    systemctl restart systemd-journald
    info "journald configured: persistent storage, compression, forward to syslog"

    # Ensure log rotation is configured
    if [[ -f /etc/logrotate.conf ]]; then
        info "logrotate is configured"
    else
        warn "logrotate not found"
    fi
}

# ACCESS, AUTHENTICATION, AND AUTHORIZATION
configure_cron() {
    section "Configure Cron"

    systemctl enable cron >/dev/null 2>&1

    # Restrict cron and at
    for f in /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        if [[ -e "$f" ]]; then
            chown root:root "$f"
            chmod 700 "$f" 2>/dev/null || chmod 600 "$f" 2>/dev/null || true
        fi
    done
    info "Cron directories permissions restricted"

    # Ensure cron is restricted to authorized users
    rm -f /etc/cron.deny /etc/at.deny
    touch /etc/cron.allow /etc/at.allow
    chown root:root /etc/cron.allow /etc/at.allow
    chmod 640 /etc/cron.allow /etc/at.allow
    info "cron.allow and at.allow configured"
}

configure_ssh() {
    section "SSH Server Configuration"

    local sshd_config="/etc/ssh/sshd_config"
    backup_file "$sshd_config"

    # Create CIS-compliant SSH drop-in config
    mkdir -p /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/99-cis-hardening.conf <<'SSHEOF'
#===============================================================================
# CIS Ubuntu 24.04 LTS – SSH Hardening
#===============================================================================

# Protocol & daemon
Protocol 2

# Logging
LogLevel VERBOSE

# Authentication
LoginGraceTime 60
PermitRootLogin no
StrictModes yes
MaxAuthTries 4
MaxSessions 10
PubkeyAuthentication yes

# Disable insecure auth methods
HostbasedAuthentication no
PermitEmptyPasswords no
PasswordAuthentication no
ChallengeResponseAuthentication no
KerberosAuthentication no
GSSAPIAuthentication no

# Session
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitUserEnvironment no
PrintMotd no
TCPKeepAlive no
Compression no

# Idle timeout (300 seconds = 5 minutes)
ClientAliveInterval 300
ClientAliveCountMax 3

# Banner
Banner /etc/issue.net

# Restrict ciphers, MACs, KEX to strong algorithms
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# Use PAM
UsePAM yes

# AllowUsers/AllowGroups – uncomment and customise
# AllowGroups sshusers
SSHEOF

    # Fix SSH config file permissions
    chown root:root /etc/ssh/sshd_config.d/99-cis-hardening.conf
    chmod 600 /etc/ssh/sshd_config.d/99-cis-hardening.conf

    # Ensure correct permissions on SSH host key files
    find /etc/ssh -xdev -type f -name 'ssh_host_*_key' -exec chown root:root {} \; -exec chmod 600 {} \;
    find /etc/ssh -xdev -type f -name 'ssh_host_*_key.pub' -exec chown root:root {} \; -exec chmod 644 {} \;

    # Validate and reload
    if sshd -t 2>/dev/null; then
        systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
        info "SSH hardened and reloaded successfully"
    else
        fail "SSH config validation failed – check /etc/ssh/sshd_config.d/99-cis-hardening.conf"
    fi

    warn "IMPORTANT: Ensure you have SSH key-based access before PasswordAuthentication=no takes effect"
}

configure_pam_passwords() {
    section "PAM & Password Settings"

    # Install libpam-pwquality
    apt-get install -y libpam-pwquality >/dev/null 2>&1

    backup_file "/etc/security/pwquality.conf"
    cat > /etc/security/pwquality.conf <<'EOF'
# CIS Ubuntu 24.04 LTS – Password Quality
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
minclass = 4
maxrepeat = 3
maxclassrepeat = 3
gecoscheck = 1
dictcheck = 1
enforcing = 1
EOF
    info "Password quality requirements set (minlen=14, complexity enforced)"

    # Password expiration policies
    backup_file "/etc/login.defs"
    sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs
    sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
    sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
    info "Password aging: max 365 days, min 1 day, warn 7 days"

    # Account lockout with pam_faillock
    backup_file "/etc/security/faillock.conf"
    cat > /etc/security/faillock.conf <<'EOF'
# CIS – Account lockout after failed attempts
deny = 5
unlock_time = 900
fail_interval = 900
even_deny_root
root_unlock_time = 60
EOF
    info "Account lockout: 5 failures, 900s lockout (pam_faillock)"

    # Ensure inactive password lock
    useradd -D -f 30 2>/dev/null || true
    info "Default inactive password lock set to 30 days"
}

configure_su() {
    section "Restrict su Access"

    # Ensure only members of 'wheel' or 'sudo' group can use su
    if ! getent group sugroup &>/dev/null; then
        groupadd sugroup
    fi

    backup_file "/etc/pam.d/su"
    if ! grep -q "pam_wheel.so" /etc/pam.d/su; then
        sed -i '/pam_rootok.so/a auth required pam_wheel.so use_uid group=sugroup' /etc/pam.d/su
    fi
    info "su restricted to 'sugroup' members"
}

# SYSTEM MAINTENANCE

# System file permissions
system_file_permissions() {
    section "System File Permissions"

    # Ensure permissions on critical files
    declare -A file_perms=(
        ["/etc/passwd"]="644:root:root"
        ["/etc/passwd-"]="600:root:root"
        ["/etc/shadow"]="640:root:shadow"
        ["/etc/shadow-"]="600:root:root"
        ["/etc/group"]="644:root:root"
        ["/etc/group-"]="600:root:root"
        ["/etc/gshadow"]="640:root:shadow"
        ["/etc/gshadow-"]="600:root:root"
    )

    for f in "${!file_perms[@]}"; do
        IFS=':' read -r perm owner group <<< "${file_perms[$f]}"
        if [[ -f "$f" ]]; then
            chmod "$perm" "$f"
            chown "${owner}:${group}" "$f"
            info "$f set to $perm ($owner:$group)"
        fi
    done
}

# User and group settings
user_group_settings() {
    section "User and Group Settings"

    # Ensure no legacy "+" entries exist in passwd/shadow/group
    for f in /etc/passwd /etc/shadow /etc/group; do
        if grep -q '^\+:' "$f" 2>/dev/null; then
            fail "Legacy '+' entry found in $f – remove manually"
        else
            info "No legacy entries in $f"
        fi
    done

    # Ensure root is the only UID 0 account
    local uid0_count
    uid0_count=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd | wc -l)
    if [[ "$uid0_count" -eq 1 ]]; then
        info "root is the only UID 0 account"
    else
        fail "Multiple UID 0 accounts found!"
    fi

    # Ensure root account default group is GID 0
    local root_gid
    root_gid=$(id -g root)
    if [[ "$root_gid" -eq 0 ]]; then
        info "root default group is GID 0"
    else
        fail "root GID is $root_gid (expected 0)"
    fi

    # Ensure default umask is 027 or more restrictive
    backup_file "/etc/login.defs"
    sed -i 's/^UMASK.*/UMASK           027/' /etc/login.defs

    # Also set in profile
    backup_file "/etc/profile"
    if ! grep -q 'umask 027' /etc/profile; then
        echo "umask 027" >> /etc/profile
    fi
    if ! grep -q 'umask 027' /etc/bash.bashrc 2>/dev/null; then
        echo "umask 027" >> /etc/bash.bashrc
    fi
    info "Default umask set to 027"

    # Ensure default shell timeout
    if ! grep -q 'TMOUT=' /etc/profile.d/cis-timeout.sh 2>/dev/null; then
        cat > /etc/profile.d/cis-timeout.sh <<'EOF'
# CIS – Auto-logout idle shells after 900 seconds (15 min)
readonly TMOUT=900
export TMOUT
EOF
        chmod 644 /etc/profile.d/cis-timeout.sh
    fi
    info "Shell timeout set to 900 seconds"
}

# ADDITIONAL HARDENING
additional_hardening() {
    section "Additional Hardening"

    # Set login warning banners
    local banner_text="Authorized uses only. All activity may be monitored and reported."

    for f in /etc/motd /etc/issue /etc/issue.net; do
        backup_file "$f"
        echo "$banner_text" > "$f"
        chown root:root "$f"
        chmod 644 "$f"
    done
    info "Warning banners set on /etc/motd, /etc/issue, /etc/issue.net"

    # Remove OS info from login banner
    sed -i 's/\\[rsnmvl]//g' /etc/issue /etc/issue.net 2>/dev/null || true
    info "OS information removed from login banners"

    # Disable USB storage (optional, Level 2)
    cat > /etc/modprobe.d/cis-usb-storage.conf <<'EOF'
install usb-storage /bin/false
blacklist usb-storage
EOF
    info "USB storage disabled"

    # Harden /proc
    if ! grep -q 'hidepid' /etc/fstab; then
        echo "proc /proc proc defaults,hidepid=2 0 0" >> /etc/fstab
        mount -o remount,hidepid=2 /proc 2>/dev/null || true
        info "/proc hardened with hidepid=2"
    fi

    # Disable Ctrl+Alt+Del reboot
    systemctl mask ctrl-alt-del.target >/dev/null 2>&1
    info "Ctrl+Alt+Del reboot disabled"

    # Restrict kernel pointer exposure
    cat >> /etc/sysctl.d/99-cis-aslr.conf <<'EOF'
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 3
kernel.yama.ptrace_scope = 2
EOF
    sysctl --system >/dev/null 2>&1
    info "Kernel pointer, dmesg, ptrace, perf hardened"
}


# SUMMARY
summary() {
    echo ""
    section "Hardening Complete – Summary"
    echo -e "${GREEN}Passed : $PASS${NC}"
    echo -e "${YELLOW}Skipped: $SKIP${NC}"
    echo -e "${RED}Failed : $FAIL${NC}"
    echo -e "Total  : $TOTAL"
    echo ""
    echo "Backup directory : $BACKUP_DIR"
    echo "Full log         : $LOG"
    echo ""
    echo -e "${YELLOW}⚠  IMPORTANT POST-HARDENING STEPS:${NC}"
    echo "  1. Reboot the server to apply kernel module blacklists and audit immutability"
    echo "  2. Verify SSH access (key-based) before closing your current session"
    echo "  3. Review UFW rules:  ufw status verbose"
    echo "  4. Add required service ports to UFW"
    echo "  5. Set a GRUB bootloader password:  grub-mkpasswd-pbkdf2"
    echo "  6. Run 'lynis audit system' for a post-hardening assessment"
    echo "  7. Create separate partitions for /tmp, /var, /var/log, /home if not done"
    echo ""
}

# MAIN Function of the Script
main() {
    banner
    preflight

    #Initial Setup
    filesystem_config
    software_updates
    configure_apparmor
    bootloader_config
    process_hardening

    #Services
    remove_services
    time_sync

    #Network
    network_params
    disable_uncommon_protocols
    firewall_config

    #Logging & Auditing
    configure_logging
    configure_rsyslog

    #Access & Authentication
    configure_cron
    configure_ssh
    configure_pam_passwords
    configure_su

    #System Maintenance
    system_file_permissions
    user_group_settings

    #Additional
    additional_hardening

    #Summary
    summary
}

main "$@"
