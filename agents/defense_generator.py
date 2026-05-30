"""
Active Defense Script Generator
==================================
Dynamically generates OS-specific executable remediation scripts
based on attack type, severity, and affected infrastructure.
"""
import json
from datetime import datetime, timezone


def generate_defense_script(
    src_ip: str,
    dst_ip: str,
    severity: str,
    techniques: list[str],
    affected_hosts: list[str],
    kill_chain_phase: str,
    os_target: str = "both",
) -> dict:
    """
    Generate a complete active defense package.
    Returns structured JSON with executable scripts for Linux and Windows.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    attack_type = _classify_attack(techniques, kill_chain_phase)
    strategy = _select_strategy(attack_type, severity)

    result = {
        "generated_at": now,
        "target_host": dst_ip,
        "attacker_ip": src_ip,
        "operating_system": os_target,
        "severity": severity,
        "attack_type": attack_type,
        "mitigation_strategy": strategy["name"],
        "strategy_description": strategy["description"],
        "scripts": {},
        "verification_commands": {},
        "rollback_commands": {},
    }

    # ── Linux Scripts ──────────────────────────────────
    result["scripts"]["linux"] = _generate_linux_script(
        src_ip, dst_ip, affected_hosts, attack_type, strategy
    )
    result["verification_commands"]["linux"] = _linux_verify(src_ip)
    result["rollback_commands"]["linux"] = _linux_rollback(src_ip)

    # ── Windows Scripts ────────────────────────────────
    result["scripts"]["windows_powershell"] = _generate_windows_script(
        src_ip, dst_ip, affected_hosts, attack_type, strategy
    )
    result["verification_commands"]["windows"] = _windows_verify(src_ip)
    result["rollback_commands"]["windows"] = _windows_rollback(src_ip)

    # ── Network Device Scripts ─────────────────────────
    result["scripts"]["cisco_ios"] = _generate_cisco_script(src_ip)
    result["scripts"]["pfsense"] = _generate_pfsense_script(src_ip)

    # ── Threat Containment Checklist ───────────────────
    result["containment_checklist"] = _build_checklist(
        src_ip, dst_ip, affected_hosts, attack_type, severity
    )

    return result


def _classify_attack(techniques: list[str], kill_chain_phase: str) -> str:
    """Classify attack type from MITRE techniques."""
    tech_str = " ".join(techniques).lower()

    if any(t in tech_str for t in ["brute", "password", "credential"]):
        return "brute_force"
    elif any(t in tech_str for t in ["exfil", "transfer", "collection"]):
        return "data_exfiltration"
    elif any(t in tech_str for t in ["lateral", "rdp", "smb", "remote"]):
        return "lateral_movement"
    elif any(t in tech_str for t in ["dos", "flood", "denial"]):
        return "dos_attack"
    elif any(t in tech_str for t in ["c2", "command", "beacon", "dns"]):
        return "c2_communication"
    elif any(t in tech_str for t in ["exploit", "execute", "injection"]):
        return "exploitation"
    elif kill_chain_phase == "reconnaissance":
        return "reconnaissance"
    else:
        return "generic_intrusion"


def _select_strategy(attack_type: str, severity: str) -> dict:
    """Select mitigation strategy based on attack type."""
    strategies = {
        "brute_force": {
            "name": "IP Block + Account Lockdown",
            "description": "Block source IP, enforce account lockout, enable MFA",
            "priority": "high",
        },
        "data_exfiltration": {
            "name": "Emergency Network Isolation + DLP Enforcement",
            "description": "Isolate affected host, block outbound to attacker IP, enable DLP",
            "priority": "critical",
        },
        "lateral_movement": {
            "name": "Segment Isolation + Credential Reset",
            "description": "Isolate network segment, reset all affected credentials, block RDP/SMB",
            "priority": "critical",
        },
        "dos_attack": {
            "name": "Rate Limiting + IP Null Route",
            "description": "Apply rate limiting, null-route attacker IP, enable DDoS protection",
            "priority": "high",
        },
        "c2_communication": {
            "name": "C2 Channel Disruption + DNS Sinkhole",
            "description": "Block C2 IP, sinkhole malicious domains, kill beacon processes",
            "priority": "critical",
        },
        "exploitation": {
            "name": "Host Isolation + Patch Deployment",
            "description": "Isolate exploited host, deploy emergency patches, collect forensic image",
            "priority": "critical",
        },
        "reconnaissance": {
            "name": "IP Block + Honeypot Redirect",
            "description": "Block scanning IP, redirect to honeypot for intelligence gathering",
            "priority": "medium",
        },
        "generic_intrusion": {
            "name": "Perimeter Block + Investigation Hold",
            "description": "Block attacker IP at all perimeter points, preserve evidence",
            "priority": "high",
        },
    }
    return strategies.get(attack_type, strategies["generic_intrusion"])


def _generate_linux_script(
    src_ip: str, dst_ip: str, affected_hosts: list, attack_type: str, strategy: dict
) -> str:
    """Generate Linux bash remediation script."""
    hosts_str = " ".join(affected_hosts[:5]) if affected_hosts else dst_ip

    script = f"""#!/bin/bash
# ============================================================
# ThreatHunter Active Defense Script — Linux
# Attack Type : {attack_type.replace('_', ' ').title()}
# Strategy    : {strategy['name']}
# Attacker IP : {src_ip}
# Target      : {dst_ip}
# Generated   : $(date -u +%Y-%m-%dT%H:%M:%SZ)
# ============================================================
set -e
LOG="/var/log/threathunter_remediation.log"
echo "[$(date)] Starting remediation for {src_ip}" | tee -a $LOG

# ── Step 1: Block attacker IP at all levels ──────────────
echo "[*] Blocking {src_ip} at iptables..."
iptables -I INPUT   1 -s {src_ip} -j DROP -m comment --comment "ThreatHunter-block"
iptables -I OUTPUT  1 -d {src_ip} -j DROP -m comment --comment "ThreatHunter-block"
iptables -I FORWARD 1 -s {src_ip} -j DROP -m comment --comment "ThreatHunter-block"

# Also block with nftables if available
if command -v nft &>/dev/null; then
    echo "[*] Blocking {src_ip} at nftables..."
    nft add rule inet filter input  ip saddr {src_ip} drop
    nft add rule inet filter output ip daddr {src_ip} drop
fi

# Null-route via kernel routing table
ip route add blackhole {src_ip}/32 2>/dev/null || true
echo "[+] IP {src_ip} blocked at all perimeter points" | tee -a $LOG"""

    if attack_type == "brute_force":
        script += f"""

# ── Step 2: Kill active sessions from attacker ───────────
echo "[*] Terminating active sessions from {src_ip}..."
ss -K dst {src_ip} 2>/dev/null || true
who | grep {src_ip} | awk '{{print $2}}' | xargs -I{{}} pkill -t {{}} 2>/dev/null || true
echo "[+] Sessions terminated" | tee -a $LOG

# ── Step 3: Fail2ban integration ─────────────────────────
if command -v fail2ban-client &>/dev/null; then
    fail2ban-client set sshd banip {src_ip}
    echo "[+] Added to fail2ban" | tee -a $LOG
fi"""

    elif attack_type in ("data_exfiltration", "c2_communication"):
        script += f"""

# ── Step 2: Block all outbound to attacker ───────────────
echo "[*] Blocking all outbound traffic to {src_ip}..."
iptables -I OUTPUT 1 -d {src_ip} -j DROP
iptables -I OUTPUT 1 -d {src_ip}/24 -j LOG --log-prefix "TH-EXFIL-ATTEMPT: "

# ── Step 3: Kill processes with active connections ────────
echo "[*] Killing processes with connections to {src_ip}..."
ss -tp | grep {src_ip} | grep -oP 'pid=\\K[0-9]+' | sort -u | xargs -r kill -9 2>/dev/null || true
echo "[+] Connections terminated" | tee -a $LOG"""

    elif attack_type == "lateral_movement":
        script += f"""

# ── Step 2: Block lateral movement ports ─────────────────
echo "[*] Blocking lateral movement ports..."
for PORT in 445 135 139 3389 5985 5986; do
    iptables -I INPUT 1 -s {src_ip} -p tcp --dport $PORT -j DROP
done
echo "[+] SMB/RDP/WinRM ports blocked from {src_ip}" | tee -a $LOG"""

    script += f"""

# ── Final: Save rules and report ─────────────────────────
iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
echo "[$(date)] Remediation complete for {src_ip}" | tee -a $LOG
echo "[+] All rules saved. Check $LOG for full audit trail."
"""
    return script


def _generate_windows_script(
    src_ip: str, dst_ip: str, affected_hosts: list, attack_type: str, strategy: dict
) -> str:
    """Generate Windows PowerShell remediation script."""
    script = f"""# ============================================================
# ThreatHunter Active Defense Script — Windows PowerShell
# Attack Type : {attack_type.replace('_', ' ').title()}
# Strategy    : {strategy['name']}
# Attacker IP : {src_ip}
# Generated   : (Get-Date -Format 'o')
# ============================================================
# Run as Administrator

$AttackerIP = "{src_ip}"
$LogFile = "C:\\Windows\\Logs\\ThreatHunter_Remediation.log"
$Timestamp = Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ"

function Log($msg) {{
    "$Timestamp $msg" | Add-Content $LogFile
    Write-Host $msg
}}

Log "Starting remediation for $AttackerIP"

# ── Step 1: Block attacker IP via Windows Firewall ───────
Log "[*] Creating inbound block rule..."
New-NetFirewallRule -DisplayName "TH-Block-$AttackerIP-In" `
    -Direction Inbound -Action Block `
    -RemoteAddress $AttackerIP -Protocol Any -Enabled True

Log "[*] Creating outbound block rule..."
New-NetFirewallRule -DisplayName "TH-Block-$AttackerIP-Out" `
    -Direction Outbound -Action Block `
    -RemoteAddress $AttackerIP -Protocol Any -Enabled True

Log "[+] Firewall rules created for $AttackerIP"

# ── Step 2: Terminate active connections ─────────────────
Log "[*] Terminating active connections from $AttackerIP..."
$connections = Get-NetTCPConnection -RemoteAddress $AttackerIP -ErrorAction SilentlyContinue
foreach ($conn in $connections) {{
    $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
    if ($proc) {{
        Log "[*] Killing process: $($proc.Name) (PID: $($proc.Id))"
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }}
}}"""

    if attack_type == "brute_force":
        script += f"""

# ── Step 3: Account lockdown ─────────────────────────────
Log "[*] Enforcing account lockout policy..."
net accounts /lockoutthreshold:3 /lockoutduration:60 /lockoutwindow:30
Log "[+] Account lockout policy updated"

# Disable recently brute-forced accounts (requires investigation)
# Get-EventLog -LogName Security -InstanceId 4625 -Newest 100 | ...
"""

    elif attack_type in ("data_exfiltration", "c2_communication"):
        script += f"""

# ── Step 3: Block entire subnet if C2 ────────────────────
$subnet = ($AttackerIP -split '\\.')[0..2] -join '.'
Log "[*] Blocking subnet $subnet.0/24 for C2 containment..."
New-NetFirewallRule -DisplayName "TH-Block-C2-Subnet" `
    -Direction Outbound -Action Block `
    -RemoteAddress "$subnet.0/24" -Protocol Any -Enabled True
Log "[+] C2 subnet blocked"
"""

    script += f"""
# ── Final: Generate report ────────────────────────────────
Log "[+] Remediation complete. Rules active:"
Get-NetFirewallRule -DisplayName "TH-Block-*" | Format-Table DisplayName,Direction,Action,Enabled
Log "Remediation complete for $AttackerIP at $Timestamp"
"""
    return script


def _generate_cisco_script(src_ip: str) -> str:
    return f"""! ThreatHunter — Cisco IOS ACL Block
! Add to your existing ACL or create new:
ip access-list extended THREATHUNTER-BLOCK
 deny   ip host {src_ip} any log
 deny   ip any host {src_ip} log
 permit ip any any
!
! Apply to WAN interface:
! interface GigabitEthernet0/0/0
!  ip access-group THREATHUNTER-BLOCK in
!  ip access-group THREATHUNTER-BLOCK out
"""


def _generate_pfsense_script(src_ip: str) -> str:
    return f"""# pfSense / FreeBSD pf block
# Add to /etc/pf.conf or via pfSense Aliases:
table <threathunter_blocklist> persist
block in  quick from <threathunter_blocklist> to any
block out quick from any to <threathunter_blocklist>

# Add IP to table:
pfctl -t threathunter_blocklist -T add {src_ip}

# Verify:
pfctl -t threathunter_blocklist -T show
"""


def _linux_verify(src_ip: str) -> str:
    return f"""# Verify block is active:
iptables -L INPUT -n | grep {src_ip}
ip route show | grep {src_ip}
ss -tp | grep {src_ip}  # should return nothing"""


def _windows_verify(src_ip: str) -> str:
    return f"""# Verify block is active:
Get-NetFirewallRule -DisplayName "TH-Block-{src_ip}*" | Select DisplayName,Enabled,Action
Test-NetConnection -ComputerName {src_ip} -Port 80  # should fail"""


def _linux_rollback(src_ip: str) -> str:
    return f"""# ROLLBACK (only if false positive confirmed):
iptables -D INPUT   -s {src_ip} -j DROP
iptables -D OUTPUT  -d {src_ip} -j DROP
iptables -D FORWARD -s {src_ip} -j DROP
ip route del blackhole {src_ip}/32 2>/dev/null || true
iptables-save > /etc/iptables/rules.v4"""


def _windows_rollback(src_ip: str) -> str:
    return f"""# ROLLBACK (only if false positive confirmed):
Remove-NetFirewallRule -DisplayName "TH-Block-{src_ip}-In"
Remove-NetFirewallRule -DisplayName "TH-Block-{src_ip}-Out" """


def _build_checklist(
    src_ip: str, dst_ip: str, affected_hosts: list, attack_type: str, severity: str
) -> list[dict]:
    """Generate a prioritized containment checklist."""
    base = [
        {"priority": 1, "action": f"Block {src_ip} at perimeter firewall", "status": "automated", "automated": True},
        {"priority": 2, "action": "Preserve network logs and packet captures before cleanup", "status": "manual", "automated": False},
        {"priority": 3, "action": f"Notify incident response team — severity: {severity.upper()}", "status": "manual", "automated": False},
        {"priority": 4, "action": f"Isolate affected host(s): {', '.join(affected_hosts[:3]) if affected_hosts else dst_ip}", "status": "manual", "automated": False},
        {"priority": 5, "action": "Reset credentials for all accounts on affected systems", "status": "manual", "automated": False},
        {"priority": 6, "action": "Run full AV/EDR scan on affected endpoints", "status": "manual", "automated": False},
        {"priority": 7, "action": "Verify backup integrity for affected systems", "status": "manual", "automated": False},
        {"priority": 8, "action": "Document incident in ticketing system with STIX bundle attached", "status": "manual", "automated": False},
        {"priority": 9, "action": "Conduct post-incident review within 48 hours", "status": "manual", "automated": False},
    ]

    if attack_type == "data_exfiltration":
        base.insert(2, {
            "priority": 2,
            "action": "URGENT: Assess volume of data exfiltrated — check outbound transfer logs",
            "status": "manual",
            "automated": False,
        })

    return sorted(base, key=lambda x: x["priority"])
