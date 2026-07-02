#!/usr/bin/env python3
"""
ReconTool - Ferramenta de Reconhecimento Automatizado
Autor: Arthur
Descrição: Enumera subdomínios, verifica portas abertas comuns e analisa
           headers de segurança HTTP de um domínio alvo.

USO ÉTICO: use apenas em domínios que você tem autorização explícita para
testar (o seu próprio, um laboratório, ou alvos legais como scanme.nmap.org).
"""

import socket
import argparse
import json
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
except ImportError:
    print("[!] Módulo 'requests' não encontrado. Instale com: pip install requests")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Configurações
# ---------------------------------------------------------------------------

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test", "blog",
    "shop", "portal", "vpn", "ns1", "ns2", "smtp", "webmail", "cpanel",
    "autodiscover", "cdn", "app", "beta", "demo", "support", "help",
    "docs", "status", "secure", "mx", "remote", "gateway", "internal",
    "backup", "old", "new", "m", "mobile", "cloud", "git", "jenkins",
]

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

TIMEOUT = 2
MAX_WORKERS = 30


# ---------------------------------------------------------------------------
# Enumeração de subdomínios
# ---------------------------------------------------------------------------

def resolve_subdomain(sub, domain):
    fqdn = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return fqdn, ip
    except socket.gaierror:
        return None


def enumerate_subdomains(domain, wordlist):
    print(f"\n[*] Enumerando subdomínios de {domain} ({len(wordlist)} tentativas)...")
    found = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(resolve_subdomain, sub, domain): sub for sub in wordlist}
        for future in as_completed(futures):
            result = future.result()
            if result:
                fqdn, ip = result
                print(f"    [+] {fqdn} -> {ip}")
                found.append({"subdomain": fqdn, "ip": ip})
    print(f"[*] {len(found)} subdomínio(s) encontrado(s).")
    return found


# ---------------------------------------------------------------------------
# Scan de portas
# ---------------------------------------------------------------------------

def scan_port(host, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            result = s.connect_ex((host, port))
            if result == 0:
                return port
    except socket.error:
        pass
    return None


def scan_ports(host, ports=COMMON_PORTS):
    print(f"\n[*] Escaneando portas comuns em {host}...")
    open_ports = []
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"    [!] Não foi possível resolver {host}")
        return open_ports

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in as_completed(futures):
            port = futures[future]
            if future.result():
                service = ports.get(port, "unknown")
                print(f"    [+] Porta {port}/tcp aberta ({service})")
                open_ports.append({"port": port, "service": service})

    if not open_ports:
        print("    [-] Nenhuma porta comum aberta encontrada.")
    return open_ports


# ---------------------------------------------------------------------------
# Headers de segurança HTTP
# ---------------------------------------------------------------------------

def check_headers(domain):
    print(f"\n[*] Verificando headers de segurança HTTP em {domain}...")
    result = {"url": None, "present": [], "missing": [], "server": None}

    headers_req = {"User-Agent": "Mozilla/5.0 (ReconTool educational scan)"}

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            resp = requests.get(url, timeout=10, allow_redirects=True, headers=headers_req)
            result["url"] = resp.url
            result["server"] = resp.headers.get("Server", "não divulgado")

            for header in SECURITY_HEADERS:
                if header in resp.headers:
                    result["present"].append(header)
                else:
                    result["missing"].append(header)
            break
        except requests.exceptions.RequestException as e:
            print(f"    [!] Falha em {url}: {e}")
            continue

    if result["url"] is None:
        print("    [!] Não foi possível conectar via HTTP/HTTPS.")
        return result

    print(f"    [i] URL: {result['url']}")
    print(f"    [i] Servidor: {result['server']}")
    for h in result["present"]:
        print(f"    [+] {h} presente")
    for h in result["missing"]:
        print(f"    [-] {h} AUSENTE")

    return result


# ---------------------------------------------------------------------------
# Relatório
# ---------------------------------------------------------------------------

def generate_report(domain, subdomains, ports, headers, output_file):
    report = {
        "target": domain,
        "scan_date": datetime.now().isoformat(),
        "subdomains_found": subdomains,
        "open_ports": ports,
        "http_headers": headers,
    }
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"\n[*] Relatório salvo em: {output_file}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

BANNER = r"""
  ____                       _____           _
 |  _ \ ___  ___ ___  _ __  |_   _|__   ___ | |
 | |_) / _ \/ __/ _ \| '_ \   | |/ _ \ / _ \| |
 |  _ <  __/ (_| (_) | | | |  | | (_) | (_) | |
 |_| \_\___|\___\___/|_| |_|  |_|\___/ \___/|_|

        Ferramenta de Reconhecimento - Uso Educacional
"""


def main():
    parser = argparse.ArgumentParser(
        description="ReconTool - Enumeração de subdomínios, scan de portas e análise de headers HTTP."
    )
    parser.add_argument("domain", help="Domínio alvo (ex: scanme.nmap.org)")
    parser.add_argument("-w", "--wordlist", help="Caminho para wordlist customizada de subdomínios")
    parser.add_argument("-o", "--output", default="recon_report.json", help="Arquivo de saída (JSON)")
    parser.add_argument("--skip-subdomains", action="store_true", help="Pula a enumeração de subdomínios")
    parser.add_argument("--skip-ports", action="store_true", help="Pula o scan de portas")
    parser.add_argument("--skip-headers", action="store_true", help="Pula a análise de headers")
    args = parser.parse_args()

    print(BANNER)
    print(f"[*] Alvo: {args.domain}")
    print(f"[*] Início: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    wordlist = COMMON_SUBDOMAINS
    if args.wordlist:
        with open(args.wordlist, "r", encoding="utf-8") as f:
            wordlist = [line.strip() for line in f if line.strip()]

    subdomains = []
    if not args.skip_subdomains:
        subdomains = enumerate_subdomains(args.domain, wordlist)

    ports = []
    if not args.skip_ports:
        ports = scan_ports(args.domain)

    headers = {}
    if not args.skip_headers:
        headers = check_headers(args.domain)

    generate_report(args.domain, subdomains, ports, headers, args.output)

    print("\n[*] Reconhecimento finalizado.")


if __name__ == "__main__":
    main()