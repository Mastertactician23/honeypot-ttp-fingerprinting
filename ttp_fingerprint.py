#!/usr/bin/env python3
"""
TTP Fingerprinting Engine
Author: Kofi Asibey-Kitiabi
Description: Reads captured SSH and HTTP honeypot logs, maps observed
             attacker behaviour to MITRE ATT&CK techniques, builds a
             per-attacker profile with a threat score, generates an
             iptables-compatible blocklist that feeds directly into the
             SSH Brute Force Detector project, and produces a scored
             HTML threat intelligence report.
GitHub: https://github.com/Mastertactician23/honeypot-ttp-fingerprinting
"""

import json
import os
import re
import argparse
from datetime import datetime
from collections import defaultdict

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLOUR = True
except ImportError:
    COLOUR = False

def red(t):    return Fore.RED + t + Style.RESET_ALL if COLOUR else t
def green(t):  return Fore.GREEN + t + Style.RESET_ALL if COLOUR else t
def yellow(t): return Fore.YELLOW + t + Style.RESET_ALL if COLOUR else t
def cyan(t):   return Fore.CYAN + t + Style.RESET_ALL if COLOUR else t
def magenta(t):return Fore.MAGENTA + t + Style.RESET_ALL if COLOUR else t
def bold(t):   return Style.BRIGHT + t + Style.RESET_ALL if COLOUR else t


CONFIG = {
    "ssh_log": "/opt/honeypot/logs/ssh_sessions.json",
    "http_log": "/opt/honeypot/logs/http_requests.json",
    "report_dir": "/opt/honeypot/reports",
    "blocklist_path": "/opt/honeypot/blocklist.txt",
    # Feeds directly into Project 3's incidents.json format for
    # cross-project integration with the SSH Brute Force Detector
    "ssh_detector_incidents_path": "/opt/ssh-detector/incidents.json",
}

# ──────────────────────────────────────────────
# COMMAND → MITRE ATT&CK TTP MAPPING
# ──────────────────────────────────────────────

COMMAND_TTP_RULES = [
    {
        "pattern": r"^(whoami|id|uname|hostname)\b",
        "technique": "T1082", "name": "System Information Discovery",
        "tactic": "Discovery", "severity": "Low"
    },
    {
        "pattern": r"^(ps|ifconfig|ip a|ip addr|netstat|ss)\b",
        "technique": "T1057/T1049", "name": "Process & Network Discovery",
        "tactic": "Discovery", "severity": "Low"
    },
    {
        "pattern": r"cat\s+/etc/(passwd|shadow)",
        "technique": "T1003.008", "name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic": "Credential Access", "severity": "High"
    },
    {
        "pattern": r"^(wget|curl)\s+https?://",
        "technique": "T1105", "name": "Ingress Tool Transfer",
        "tactic": "Command and Control", "severity": "Critical"
    },
    {
        "pattern": r"^chmod\s+\+?x",
        "technique": "T1222", "name": "File and Directory Permissions Modification",
        "tactic": "Defense Evasion", "severity": "High"
    },
    {
        "pattern": r"crontab|/etc/cron",
        "technique": "T1053.003", "name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence", "severity": "Critical"
    },
    {
        "pattern": r"authorized_keys",
        "technique": "T1098.004", "name": "Account Manipulation: SSH Authorized Keys",
        "tactic": "Persistence", "severity": "Critical"
    },
    {
        "pattern": r"history\s+-c|rm.*bash_history|unset HISTFILE",
        "technique": "T1070.003", "name": "Indicator Removal: Clear Command History",
        "tactic": "Defense Evasion", "severity": "High"
    },
    {
        "pattern": r"^rm\s+-rf?\s+/",
        "technique": "T1485", "name": "Data Destruction",
        "tactic": "Impact", "severity": "Critical"
    },
    {
        "pattern": r"nmap|masscan|hydra|medusa",
        "technique": "T1595", "name": "Active Scanning",
        "tactic": "Reconnaissance", "severity": "Medium"
    },
    {
        "pattern": r"apt(-get)?\s+install|pip\s+install|yum\s+install",
        "technique": "T1105", "name": "Ingress Tool Transfer (package install)",
        "tactic": "Command and Control", "severity": "Medium"
    },
]

HTTP_BAIT_TTP_MAPPING = {
    "wordpress_login":            ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "wordpress_credential_harvest": ("T1110", "Brute Force", "Credential Access"),
    "env_file_probe":             ("T1552.001", "Unsecured Credentials: Files", "Credential Access"),
    "git_exposure_probe":         ("T1213", "Data from Information Repositories", "Collection"),
    "phpmyadmin_probe":           ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "admin_panel_probe":          ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "admin_credential_harvest":   ("T1110", "Brute Force", "Credential Access"),
    "generic_login_probe":        ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "login_credential_harvest":   ("T1110", "Brute Force", "Credential Access"),
    "generic_sensitive_path_probe": ("T1595", "Active Scanning", "Reconnaissance"),
    "catchall_probe":             ("T1595", "Active Scanning", "Reconnaissance"),
}


# ──────────────────────────────────────────────
# LOAD LOGS
# ──────────────────────────────────────────────

def load_json_log(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return []


# ──────────────────────────────────────────────
# TTP MAPPING
# ──────────────────────────────────────────────

def map_command_to_ttp(command):
    for rule in COMMAND_TTP_RULES:
        if re.search(rule["pattern"], command, re.IGNORECASE):
            return rule
    return None


# ──────────────────────────────────────────────
# ATTACKER PROFILE BUILDER
# ──────────────────────────────────────────────

def build_attacker_profiles(ssh_events, http_events):
    profiles = defaultdict(lambda: {
        "source_ip": "", "ssh_auth_attempts": 0,
        "ssh_credentials_tried": [], "ssh_commands": [],
        "ssh_ttps": [], "http_requests": 0, "http_bait_hits": [],
        "http_ttps": [], "first_seen": None, "last_seen": None,
        "threat_score": 0
    })

    for event in ssh_events:
        ip = event.get("source_ip")
        if not ip:
            continue
        p = profiles[ip]
        p["source_ip"] = ip
        ts = event.get("timestamp")
        if ts:
            if not p["first_seen"] or ts < p["first_seen"]:
                p["first_seen"] = ts
            if not p["last_seen"] or ts > p["last_seen"]:
                p["last_seen"] = ts

        if event["type"] in ("auth_attempt", "auth_success"):
            p["ssh_auth_attempts"] += 1
            cred = f"{event.get('username')}:{event.get('password')}"
            if cred not in p["ssh_credentials_tried"]:
                p["ssh_credentials_tried"].append(cred)

        elif event["type"] == "command":
            cmd = event.get("command", "")
            p["ssh_commands"].append(cmd)
            ttp = map_command_to_ttp(cmd)
            if ttp:
                p["ssh_ttps"].append({
                    "command": cmd, "technique": ttp["technique"],
                    "name": ttp["name"], "tactic": ttp["tactic"],
                    "severity": ttp["severity"]
                })

    for event in http_events:
        ip = event.get("source_ip")
        if not ip:
            continue
        p = profiles[ip]
        p["source_ip"] = ip
        ts = event.get("timestamp")
        if ts:
            if not p["first_seen"] or ts < p["first_seen"]:
                p["first_seen"] = ts
            if not p["last_seen"] or ts > p["last_seen"]:
                p["last_seen"] = ts

        p["http_requests"] += 1
        bait_type = event.get("bait_type")
        if bait_type:
            p["http_bait_hits"].append({
                "bait_type": bait_type, "path": event.get("path"),
                "timestamp": ts
            })
            mapping = HTTP_BAIT_TTP_MAPPING.get(bait_type)
            if mapping:
                tid, name, tactic = mapping
                p["http_ttps"].append({
                    "bait_type": bait_type, "technique": tid,
                    "name": name, "tactic": tactic
                })

        if event.get("possible_injection_attempt"):
            p["http_ttps"].append({
                "bait_type": "injection_payload", "technique": "T1190",
                "name": "Exploit Public-Facing Application",
                "tactic": "Initial Access"
            })

    return profiles


def calculate_threat_score(profile):
    score = 0
    score += min(profile["ssh_auth_attempts"] * 5, 30)
    score += min(len(profile["ssh_commands"]) * 3, 30)
    score += min(profile["http_requests"] * 2, 20)

    severity_weights = {"Critical": 20, "High": 12, "Medium": 6, "Low": 2}
    for ttp in profile["ssh_ttps"]:
        score += severity_weights.get(ttp["severity"], 2)
    score += len(profile["http_ttps"]) * 5

    return min(score, 100)


# ──────────────────────────────────────────────
# BLOCKLIST GENERATION — feeds SSH Detector project
# ──────────────────────────────────────────────

def generate_blocklist(profiles, threshold=30):
    blocked = []
    for ip, p in profiles.items():
        if p["threat_score"] >= threshold:
            blocked.append(ip)

    os.makedirs(os.path.dirname(CONFIG["blocklist_path"]), exist_ok=True)
    with open(CONFIG["blocklist_path"], "w") as f:
        f.write(f"# Honeypot-generated blocklist — {datetime.now().isoformat()}\n")
        f.write(f"# Threshold: threat_score >= {threshold}\n")
        for ip in blocked:
            f.write(f"iptables -A INPUT -s {ip} -j DROP\n")

    # Cross-project integration: append to SSH Detector's incidents.json
    # format so both projects share a unified blocklist view
    incidents = []
    if os.path.exists(CONFIG["ssh_detector_incidents_path"]):
        try:
            with open(CONFIG["ssh_detector_incidents_path"]) as f:
                incidents = json.load(f)
        except Exception:
            incidents = []

    for ip in blocked:
        incidents.append({
            "id": len(incidents) + 1,
            "timestamp": datetime.now().isoformat(),
            "attacker_ip": ip,
            "failed_attempts": profiles[ip]["ssh_auth_attempts"],
            "action": "HONEYPOT_TTP_BLOCK",
            "source": "honeypot_ttp_fingerprint",
            "threat_score": profiles[ip]["threat_score"]
        })

    try:
        os.makedirs(os.path.dirname(CONFIG["ssh_detector_incidents_path"]),
                   exist_ok=True)
        with open(CONFIG["ssh_detector_incidents_path"], "w") as f:
            json.dump(incidents, f, indent=2)
        print(green(f"  [✓] Fed {len(blocked)} confirmed attacker IP(s) "
                    f"into SSH Detector's incidents.json"))
    except Exception as e:
        print(yellow(f"  [i] Could not write to SSH Detector incidents "
                     f"file: {e}"))

    return blocked


# ──────────────────────────────────────────────
# HTML REPORT
# ──────────────────────────────────────────────

def generate_html_report(profiles, blocked_ips, output_path):
    sorted_profiles = sorted(profiles.values(),
                            key=lambda p: p["threat_score"], reverse=True)

    def score_color(score):
        if score >= 70: return "#f85149"
        if score >= 40: return "#d29922"
        if score >= 15: return "#388bfd"
        return "#3fb950"

    profile_cards = ""
    for p in sorted_profiles:
        col = score_color(p["threat_score"])
        blocked_badge = (f'<span style="background:#3d1515;color:#f85149;'
                        f'padding:2px 8px;border-radius:10px;'
                        f'font-size:11px;margin-left:8px">BLOCKED</span>'
                        if p["source_ip"] in blocked_ips else "")

        ttp_rows = ""
        all_ttps = p["ssh_ttps"] + p["http_ttps"]
        seen_techniques = set()
        for ttp in all_ttps:
            key = ttp.get("technique", "")
            if key in seen_techniques:
                continue
            seen_techniques.add(key)
            ttp_rows += (f'<span style="background:#21262d;color:#bc8cff;'
                        f'padding:2px 8px;border-radius:10px;font-size:11px;'
                        f'margin:2px;display:inline-block">'
                        f'{ttp.get("technique","")} — {ttp.get("name","")}'
                        f'</span>')

        commands_html = "".join(
            f'<div style="font-family:monospace;font-size:11px;'
            f'color:#8b949e;padding:2px 0">$ {c}</div>'
            for c in p["ssh_commands"][:10]
        )

        profile_cards += f"""
        <div style="background:#161b22;border:1px solid #21262d;
                    border-left:4px solid {col};border-radius:8px;
                    padding:16px;margin-bottom:14px">
          <div style="display:flex;justify-content:space-between;
                      align-items:center;margin-bottom:10px">
            <div style="font-size:15px;font-weight:600;color:#e6edf3">
                {p['source_ip']} {blocked_badge}</div>
            <div style="font-size:20px;font-weight:700;color:{col}">
                {p['threat_score']}/100</div>
          </div>
          <div style="font-size:12px;color:#8b949e;margin-bottom:10px">
              SSH auth attempts: {p['ssh_auth_attempts']} |
              Commands run: {len(p['ssh_commands'])} |
              HTTP requests: {p['http_requests']} |
              First seen: {p['first_seen'] or 'N/A'}</div>
          <div style="margin-bottom:10px">{ttp_rows}</div>
          {f'<div style="background:#0d1117;border-radius:6px;padding:8px 12px;margin-top:8px">{commands_html}</div>' if commands_html else ''}
        </div>"""

    total_attackers = len(profiles)
    critical_count = len([p for p in profiles.values()
                          if p["threat_score"] >= 70])

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Honeypot Threat Intelligence Report</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#0d1117;color:#e6edf3;
     font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
     font-size:14px}}
header{{background:#161b22;border-bottom:1px solid #21262d;padding:22px 32px}}
h1{{font-size:20px;font-weight:600;color:#58a6ff;margin-bottom:4px}}
.sub{{font-size:12px;color:#8b949e}}
main{{max-width:1100px;margin:0 auto;padding:24px 32px}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;
       margin-bottom:22px}}
.stat{{background:#161b22;border:1px solid #21262d;border-radius:8px;
      padding:14px;text-align:center}}
.val{{font-size:24px;font-weight:600;margin-bottom:2px}}
.lbl{{font-size:11px;color:#8b949e;text-transform:uppercase}}
h2{{font-size:14px;font-weight:600;color:#c9d1d9;margin:20px 0 12px;
   padding-bottom:8px;border-bottom:1px solid #21262d}}
footer{{text-align:center;padding:20px;color:#8b949e;font-size:12px;
       border-top:1px solid #21262d;margin-top:24px}}
</style></head><body>
<header>
  <h1>Honeypot Threat Intelligence Report</h1>
  <div class="sub">Analyst: Kofi Asibey-Kitiabi &nbsp;|&nbsp;
  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
  MITRE ATT&CK Aligned</div>
</header>
<main>
  <div class="stats">
    <div class="stat"><div class="val" style="color:#58a6ff">
        {total_attackers}</div><div class="lbl">Unique Attackers</div></div>
    <div class="stat"><div class="val" style="color:#f85149">
        {critical_count}</div><div class="lbl">Critical Threat Score</div></div>
    <div class="stat"><div class="val" style="color:#d29922">
        {len(blocked_ips)}</div><div class="lbl">Auto-Blocked IPs</div></div>
    <div class="stat"><div class="val" style="color:#3fb950">
        {sum(len(p['ssh_commands']) for p in profiles.values())}</div>
        <div class="lbl">Commands Captured</div></div>
  </div>
  <h2>Attacker Profiles (sorted by threat score)</h2>
  {profile_cards if profile_cards else '<p style="color:#8b949e">No attacker activity captured yet.</p>'}
</main>
<footer>Honeypot TTP Fingerprinting Engine &nbsp;|&nbsp;
github.com/Mastertactician23/honeypot-ttp-fingerprinting</footer>
</body></html>"""

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)
    return output_path


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Honeypot TTP Fingerprinting Engine"
    )
    parser.add_argument("--block-threshold", type=int, default=30,
                        help="Threat score threshold for auto-blocking")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()

    print("")
    print(bold(cyan("  ╔══════════════════════════════════════════════╗")))
    print(bold(cyan("  ║  TTP FINGERPRINTING ENGINE                  ║")))
    print(bold(cyan("  ║  by Kofi Asibey-Kitiabi                     ║")))
    print(bold(cyan("  ╚══════════════════════════════════════════════╝")))
    print("")

    ssh_events = load_json_log(CONFIG["ssh_log"])
    http_events = load_json_log(CONFIG["http_log"])
    print(f"  SSH events loaded  : {len(ssh_events)}")
    print(f"  HTTP events loaded : {len(http_events)}")

    profiles = build_attacker_profiles(ssh_events, http_events)
    for ip, p in profiles.items():
        p["threat_score"] = calculate_threat_score(p)

    print(bold(cyan(f"\n  [*] {len(profiles)} unique attacker(s) profiled\n")))
    for ip, p in sorted(profiles.items(),
                        key=lambda x: x[1]["threat_score"], reverse=True):
        score = p["threat_score"]
        color = red if score >= 70 else yellow if score >= 40 else cyan
        print(color(f"  {ip} — threat score {score}/100"))
        print(f"      SSH attempts: {p['ssh_auth_attempts']} | "
             f"Commands: {len(p['ssh_commands'])} | "
             f"HTTP hits: {p['http_requests']}")
        all_ttps = p["ssh_ttps"] + p["http_ttps"]
        techniques = set(t["technique"] for t in all_ttps)
        if techniques:
            print(magenta(f"      TTPs: {', '.join(sorted(techniques))}"))
        print("")

    blocked = generate_blocklist(profiles, args.block_threshold)
    print(green(f"  [✓] {len(blocked)} IP(s) exceeded threat threshold "
                f"({args.block_threshold}) — added to blocklist"))
    print(green(f"  [✓] Blocklist saved: {CONFIG['blocklist_path']}"))

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(CONFIG["report_dir"], exist_ok=True)
    json_path = f"{CONFIG['report_dir']}/ttp_report_{ts}.json"
    with open(json_path, "w") as f:
        json.dump({
            "generated": datetime.now().isoformat(),
            "attackers": profiles, "blocked_ips": blocked
        }, f, indent=2)
    print(green(f"  [✓] JSON report: {json_path}"))

    if args.report:
        html_path = f"{CONFIG['report_dir']}/ttp_report_{ts}.html"
        generate_html_report(profiles, blocked, html_path)
        print(green(f"  [✓] HTML report: {html_path}"))
    print("")


if __name__ == "__main__":
    main()
