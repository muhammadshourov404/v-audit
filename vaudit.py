#!/usr/bin/env python3
"""
V-AUDIT - Website Security Header, SSL/TLS & Configuration Auditor
Author  : V4MPIR3 (https://github.com/muhammadshourov404)
Version : 1.0.0
License : MIT
"""

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

# ANSI Color Codes
RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
GRAY = "\033[0;90m"
WHITE = "\033[1;37m"
RESET = "\033[0m"

VERSION = "1.0.0"
AUTHOR = "V4MPIR3"
GITHUB = "https://github.com/muhammadshourov404"

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS (Forces HTTPS)", "HIGH", 15),
    ("Content-Security-Policy", "CSP (Prevents XSS/Injection)", "HIGH", 15),
    ("X-Frame-Options", "Clickjacking Protection", "MEDIUM", 10),
    ("X-Content-Type-Options", "MIME-Sniffing Protection", "MEDIUM", 10),
    ("Referrer-Policy", "Controls Referrer Leakage", "LOW", 5),
    ("Permissions-Policy", "Restricts Browser Features", "LOW", 5),
]


def show_banner():
    banner = rf"""{CYAN}
 __   __       _   _   _ ___ ___ _____ 
 \ \ / /___   /_\ | | | |   \_ _|_   _|
  \ V /|___| / _ \| |_| | |) | |  | |  
   \_/      /_/ \_\\___/|___/___| |_|  {RESET}{RED}v{VERSION}{RESET}
{GRAY}──────────────────────────────────────────────{RESET}
 {GREEN}[+] Author  :{RESET} {RED}{AUTHOR}{RESET}
 {GREEN}[+] GitHub  :{RESET} {CYAN}{GITHUB}{RESET}
 {YELLOW}[!] Warning :{RESET} {WHITE}Use ONLY on authorized targets!{RESET}
{GRAY}──────────────────────────────────────────────{RESET}"""
    print(banner)


def normalize_url(raw_target: str) -> tuple[str, str]:
    target = raw_target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    host = parsed.hostname
    if not host:
        print(f"{RED}[✘] Invalid target URL or domain: '{raw_target}'{RESET}")
        sys.exit(1)
    return target, host


def resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print(f"{RED}[✘] Error: Could not resolve '{host}'. Check domain or internet connection.{RESET}")
        sys.exit(1)


def fetch_target(url: str, timeout: float) -> tuple[str, int, dict, list[str], float]:
    headers = {
        "User-Agent": f"V-AUDIT/{VERSION} (Ethical Security Auditor; +{GITHUB})"
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = (time.time() - start) * 1000
            raw_headers = resp.headers
            header_dict = {k.lower(): v for k, v in raw_headers.items()}
            cookies = raw_headers.get_all("Set-Cookie") or []
            return resp.geturl(), resp.status, header_dict, cookies, elapsed
    except urllib.error.HTTPError as e:
        elapsed = (time.time() - start) * 1000
        raw_headers = e.headers
        header_dict = {k.lower(): v for k, v in raw_headers.items()}
        cookies = raw_headers.get_all("Set-Cookie") or []
        return e.geturl(), e.code, header_dict, cookies, elapsed
    except urllib.error.URLError as e:
        if url.startswith("https://"):
            fallback = "http://" + url[8:]
            try:
                req_http = urllib.request.Request(fallback, headers=headers, method="GET")
                start = time.time()
                with urllib.request.urlopen(req_http, timeout=timeout) as resp:
                    elapsed = (time.time() - start) * 1000
                    raw_headers = resp.headers
                    header_dict = {k.lower(): v for k, v in raw_headers.items()}
                    cookies = raw_headers.get_all("Set-Cookie") or []
                    return resp.geturl(), resp.status, header_dict, cookies, elapsed
            except Exception:
                pass
        print(f"{RED}[✘] Connection failed: {e.reason}{RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"{RED}[✘] Unexpected error: {e}{RESET}")
        sys.exit(1)


def check_ssl(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    info = {
        "valid": False,
        "tls_version": "N/A",
        "cipher": "N/A",
        "issuer": "N/A",
        "subject": "N/A",
        "expires": "N/A",
        "days_left": None,
        "error": None,
    }
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                info["valid"] = True
                info["tls_version"] = ssock.version() or "N/A"
                cipher_tuple = ssock.cipher()
                info["cipher"] = cipher_tuple[0] if cipher_tuple else "N/A"

                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                info["subject"] = subject.get("commonName", host)
                info["issuer"] = issuer.get("organizationName") or issuer.get("commonName", "Unknown")

                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now_dt = datetime.now(timezone.utc)
                    days_left = (exp_dt - now_dt).days
                    info["expires"] = exp_dt.strftime("%Y-%m-%d")
                    info["days_left"] = days_left
    except ssl.SSLCertVerificationError as e:
        info["error"] = f"Certificate Verification Failed ({e.reason})"
    except Exception as e:
        info["error"] = str(e)
    return info


def check_path(base_url: str, path: str, timeout: float) -> tuple[bool, int]:
    parsed = urlparse(base_url)
    target = f"{parsed.scheme}://{parsed.netloc}{path}"
    req = urllib.request.Request(target, headers={"User-Agent": f"V-AUDIT/{VERSION}"}, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (resp.status == 200), resp.status
    except urllib.error.HTTPError as e:
        return False, e.code
    except Exception:
        return False, 0


def grade_score(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A+", GREEN
    elif score >= 80:
        return "A", GREEN
    elif score >= 65:
        return "B", CYAN
    elif score >= 50:
        return "C", YELLOW
    return "D", RED


def save_report(filepath: str, report: dict):
    try:
        if filepath.lower().endswith(".json"):
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4)
        else:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"V-AUDIT v{VERSION} Security Report | Author: {AUTHOR}\n")
                f.write(f"Target    : {report['final_url']} ({report['ip']})\n")
                f.write(f"Status    : HTTP {report['status_code']} ({report['response_ms']:.0f} ms)\n")
                f.write(f"Score     : {report['score']}/100 (Grade: {report['grade']})\n")
                f.write("-" * 55 + "\n")
                f.write("SECURITY HEADERS:\n")
                for h in report["headers_audit"]:
                    state = "PASS" if h["present"] else f"MISSING [{h['severity']}]"
                    f.write(f"  - {h['header']:<28} : {state}\n")
                f.write("\nSSL/TLS INFO:\n")
                ssl_info = report["ssl"]
                f.write(f"  - Valid   : {ssl_info['valid']}\n")
                f.write(f"  - TLS     : {ssl_info['tls_version']}\n")
                f.write(f"  - Issuer  : {ssl_info['issuer']}\n")
                f.write(f"  - Expires : {ssl_info['expires']} ({ssl_info['days_left']} days left)\n")
        print(f"\n{GREEN}[✔] Report saved to:{RESET} {WHITE}{filepath}{RESET}")
    except OSError as e:
        print(f"\n{RED}[✘] Could not save report: {e}{RESET}")


def main():
    parser = argparse.ArgumentParser(
        prog="v-audit",
        description=f"V-AUDIT v{VERSION} - Ethical Website Security Header & SSL/TLS Auditor by {AUTHOR}",
        epilog="Example: v-audit -u https://example.com -o report.txt"
    )
    parser.add_argument("-u", "--target", required=True, help="Authorized Target URL or Domain")
    parser.add_argument("-t", "--timeout", type=float, default=6.0, help="Request timeout in seconds (Default: 6.0)")
    parser.add_argument("-o", "--output", help="Save audit report (.txt or .json)")
    parser.add_argument("-v", "--version", action="version", version=f"v-audit {VERSION} by {AUTHOR}")

    args = parser.parse_args()
    show_banner()

    url, host = normalize_url(args.target)
    ip = resolve_ip(host)

    print(f" {CYAN}[*]{RESET} Auditing Target : {WHITE}{url}{RESET} ({CYAN}{ip}{RESET})")
    final_url, status, headers, cookies, elapsed = fetch_target(url, args.timeout)
    is_https = final_url.startswith("https://")

    score = 0
    if is_https:
        score += 20

    print(f" {CYAN}[*]{RESET} Final URL       : {WHITE}{final_url}{RESET}")
    print(f" {CYAN}[*]{RESET} HTTP Status     : {GREEN}{status}{RESET} ({YELLOW}{elapsed:.0f} ms{RESET})")
    print(f" {CYAN}[*]{RESET} HTTPS Enforced  : {GREEN + 'YES' if is_https else RED + 'NO (Insecure HTTP)'}{RESET}")

    # 1. Server & Info Disclosure
    print(f"\n{WHITE}[1] SERVER & TECHNOLOGY FINGERPRINT{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    server = headers.get("server", "Hidden / Not Disclosed")
    powered_by = headers.get("x-powered-by")
    print(f" {CYAN}•{RESET} Server          : {YELLOW}{server}{RESET}")
    if powered_by:
        print(f" {YELLOW}•{RESET} X-Powered-By    : {RED}{powered_by} (Info Disclosure){RESET}")
    else:
        print(f" {GREEN}•{RESET} X-Powered-By    : {GREEN}Hidden (Good){RESET}")
        score += 5

    # 2. OWASP Security Headers
    print(f"\n{WHITE}[2] HTTP SECURITY HEADERS AUDIT{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    headers_audit = []
    for h_name, desc, severity, pts in SECURITY_HEADERS:
        val = headers.get(h_name.lower())
        present = val is not None
        headers_audit.append({"header": h_name, "present": present, "severity": severity, "value": val})
        if present:
            score += pts
            short_val = (val[:32] + "...") if len(val) > 35 else val
            print(f" {GREEN}[✔] {h_name:<26}{RESET} {GRAY}({short_val}){RESET}")
        else:
            sev_color = RED if severity == "HIGH" else (YELLOW if severity == "MEDIUM" else GRAY)
            print(f" {RED}[✘] {h_name:<26}{RESET} {sev_color}[MISSING - {severity}]{RESET}")

    # 3. SSL/TLS Certificate Audit
    print(f"\n{WHITE}[3] SSL/TLS CERTIFICATE AUDIT{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    ssl_info = check_ssl(host, 443, args.timeout) if is_https else {"valid": False, "error": "Not HTTPS", "tls_version": "N/A", "issuer": "N/A", "expires": "N/A", "days_left": None}
    if ssl_info["valid"]:
        score += 15
        days = ssl_info["days_left"]
        days_color = GREEN if (days is not None and days > 30) else RED
        print(f" {GREEN}[✔]{RESET} Certificate     : {GREEN}Valid & Trusted{RESET}")
        print(f" {CYAN}•{RESET} TLS Protocol    : {WHITE}{ssl_info['tls_version']}{RESET} ({GRAY}{ssl_info['cipher']}{RESET})")
        print(f" {CYAN}•{RESET} Issued By       : {WHITE}{ssl_info['issuer']}{RESET}")
        print(f" {CYAN}•{RESET} Expires On      : {WHITE}{ssl_info['expires']}{RESET} ({days_color}{days} days left{RESET})")
    else:
        print(f" {RED}[✘]{RESET} SSL/TLS Issue   : {RED}{ssl_info['error']}{RESET}")

    # 4. Cookie Security Audit
    print(f"\n{WHITE}[4] COOKIE SECURITY FLAGS{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    if not cookies:
        print(f" {GRAY}[i] No Set-Cookie headers returned on landing page.{RESET}")
    else:
        for idx, c in enumerate(cookies[:5], 1):
            c_name = c.split("=", 1)[0].strip()
            c_lower = c.lower()
            has_httponly = "httponly" in c_lower
            has_secure = "secure" in c_lower
            has_samesite = "samesite" in c_lower
            flags = [
                f"{GREEN}HttpOnly{RESET}" if has_httponly else f"{RED}No-HttpOnly{RESET}",
                f"{GREEN}Secure{RESET}" if has_secure else f"{RED}No-Secure{RESET}",
                f"{GREEN}SameSite{RESET}" if has_samesite else f"{YELLOW}No-SameSite{RESET}",
            ]
            print(f" {CYAN}•{RESET} Cookie #{idx} ({WHITE}{c_name}{RESET}): " + " | ".join(flags))

    # 5. Standard Security Files
    print(f"\n{WHITE}[5] STANDARD SECURITY FILES{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    for path in ("/robots.txt", "/.well-known/security.txt"):
        found, code = check_path(final_url, path, args.timeout)
        if found:
            print(f" {GREEN}[✔]{RESET} {path:<28} {GREEN}Found (HTTP 200){RESET}")
        else:
            print(f" {GRAY}[-]{RESET} {path:<28} {GRAY}Not Found (HTTP {code or 'N/A'}){RESET}")

    # Final Score
    score = min(score, 100)
    grade, grade_color = grade_score(score)
    print(f"\n{GRAY}──────────────────────────────────────────────{RESET}")
    print(f" {WHITE}OVERALL SECURITY SCORE :{RESET} {grade_color}{score}/100 (Grade: {grade}){RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}\n")

    if args.output:
        report = {
            "tool": f"V-AUDIT v{VERSION}",
            "author": AUTHOR,
            "target": url,
            "final_url": final_url,
            "ip": ip,
            "status_code": status,
            "response_ms": round(elapsed, 2),
            "score": score,
            "grade": grade,
            "server": server,
            "x_powered_by": powered_by,
            "headers_audit": headers_audit,
            "ssl": ssl_info,
        }
        save_report(args.output, report)


if __name__ == "__main__":
    main()
