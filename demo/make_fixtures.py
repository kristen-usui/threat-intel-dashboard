#!/usr/bin/env python3
"""Builds fictional demo feeds so the dashboard can be tested offline.
Every source, vendor, threat group and CVE here is made up (CVE-2099-* IDs do not exist)."""
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

NOW = datetime(2026, 12, 18, 20, 0, tzinfo=timezone.utc)
OUT = Path(__file__).parent / "fixtures"
OUT.mkdir(exist_ok=True)

# (source, hours_ago, title, summary)
S = {
 "gov":  "Demo Government Advisories",
 "ven":  "Demo Vendor Research",
 "news": "Demo Security News",
 "ir":   "Demo Incident Reports",
}
STORIES = [
 ("gov", 3,  "Advisory: Exploitation of Contoso Edge VPN gateway flaw CVE-2099-10001", "Threat actors are exploiting an authentication bypass in Contoso Edge VPN appliances. Organizations should patch internet-facing gateways immediately and hunt for webshells."),
 ("news", 5, "Contoso VPN zero-day under mass exploitation, patch now", "Attackers are scanning for Contoso Edge VPN gateways vulnerable to CVE-2099-10001, an authentication bypass now added to the KEV catalog."),
 ("ven", 9,  "Ember Lynx ransomware affiliates pivot to logistics and freight companies", "Our researchers observed Ember Lynx affiliates targeting logistics, shipping and freight operators, gaining initial access through VPN exploitation and valid accounts before deploying ransomware."),
 ("ir", 14,  "From VPN to ransomware in 36 hours: an intrusion walkthrough", "Initial access via CVE-2099-10001 on an edge VPN appliance, credential dumping with LSASS access, lateral movement over RDP, and data encrypted for impact across a transportation company's file servers."),
 ("ven", 6,  "Prompt injection in AI coding agents leads to secret exfiltration", "Hidden instructions in a repository README caused an AI coding agent to read environment files and send API keys to an attacker-controlled endpoint via a tool call."),
 ("news", 11,"Malicious MCP server on public registry steals cloud credentials", "A fake MCP server posing as a productivity tool harvested cloud tokens from developers' AI agents. The package was removed after reports from researchers."),
 ("ven", 30, "Agentic AI threats: memory poisoning observed against enterprise assistants", "Attackers planted instructions that persisted in an AI assistant's long-term memory, influencing later sessions. We map the activity to MITRE ATLAS techniques and share detections."),
 ("gov", 20, "Joint guidance on securing AI agents and LLM integrations", "New guidance recommends least-privilege tool access for AI agents, human approval for high-impact actions, and treating retrieved content as untrusted to reduce prompt injection risk."),
 ("news", 8, "Business email compromise campaign impersonates freight carriers", "A BEC campaign is spoofing freight and shipping carriers with invoice-change requests. Victims were asked to update payment details for overdue shipments."),
 ("ir", 26,  "Phishing kit abuses device code authentication to hijack accounts", "Operators of a phishing-as-a-service kit are abusing device code login flows. Users who enter the code grant the attacker a valid session token, bypassing MFA."),
 ("news", 40,"Fabrikam npm package compromised in supply chain attack", "A popular Fabrikam npm library was hijacked and a malicious version published, stealing CI secrets. Developers should audit lockfiles and rotate tokens."),
 ("ven", 44, "Supply chain compromise spreads through hijacked maintainer accounts", "Attackers compromised maintainer accounts to publish trojanized packages, including the Fabrikam library, targeting build pipelines and CI credentials."),
 ("gov", 50, "Advisory: Northwind file transfer server SQL injection CVE-2099-10002", "A SQL injection flaw in Northwind file transfer servers allows remote code execution. Data theft extortion groups have historically targeted this product class."),
 ("news", 52,"Extortion group claims data theft via Northwind file transfer bug", "A data theft extortion group says it stole data from dozens of organizations by exploiting CVE-2099-10002 in Northwind file transfer servers."),
 ("ven", 70, "State-sponsored APT Glass Heron targets maritime and shipping firms", "A state-sponsored espionage group tracked as Glass Heron is conducting spearphishing against maritime, port and shipping organizations, deploying a custom backdoor."),
 ("ir", 90,  "Glass Heron backdoor uses cloud storage for command and control", "The backdoor exfiltrates collected files over web services and uses scheduled tasks for persistence. We share IOCs and hunting queries."),
 ("news", 100,"Critical flaw in Contoso firewall management interface CVE-2099-10003", "Contoso disclosed a critical command injection flaw in its firewall management interface. No exploitation has been reported yet."),
 ("gov", 120,"Routine update: monthly patch release summary", "Summary of this month's security updates across major vendors, including several remote code execution fixes."),
 ("news", 130,"Credential stuffing wave hits retail loyalty accounts", "Attackers are using leaked passwords in brute force and credential stuffing attacks against retail loyalty programs."),
 ("ven", 150,"Infostealer logs fuel initial access broker market", "Stolen session cookies and credentials from infostealer malware are being sold by initial access brokers, enabling valid account abuse."),
 ("ir", 170, "DDoS extortion campaign targets online booking platforms", "A network denial of service campaign targeted travel booking sites, with attackers demanding payment to stop the attacks."),
 ("news", 200,"AI-generated voice deepfakes used in executive impersonation fraud", "Fraudsters used voice deepfakes of executives to pressure finance staff into approving urgent wire transfers."),
 ("ven", 230,"Hunting LLM jailbreak attempts in enterprise AI gateways", "We analyzed jailbreak and prompt injection attempts seen at AI gateways and share detection ideas for security teams."),
 ("gov", 260,"KEV update: three vulnerabilities added including CVE-2099-10004", "Three vulnerabilities were added to the catalog based on evidence of active exploitation, including CVE-2099-10004 in a Fabrikam remote management tool."),
]

def rss(name, items):
    body = "".join(
        f"<item><title>{escape(t)}</title><link>https://example.com/{name.split()[1].lower()}/{i}</link>"
        f"<pubDate>{format_datetime(NOW - timedelta(hours=h))}</pubDate><description>{escape('<p>' + s + '</p>')}</description></item>"
        for i, (h, t, s) in enumerate(items))
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>{name}</title>{body}</channel></rss>'

def atom(name, items):
    body = "".join(
        f'<entry><title>{escape(t)}</title><link rel="alternate" href="https://example.com/{name.split()[1].lower()}/{i}?utm_source=rss"/>'
        f"<published>{(NOW - timedelta(hours=h)).isoformat().replace('+00:00','Z')}</published><summary>{escape(s)}</summary></entry>"
        for i, (h, t, s) in enumerate(items))
    return f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>{name}</title>{body}</feed>'

feeds = []
for key, name in S.items():
    items = [(h, t, s) for k, h, t, s in STORIES if k == key]
    slug = name.lower().replace(" ", "-")
    xml = atom(name, items) if key in ("ven", "ir") else rss(name, items)
    (OUT / f"{slug}.xml").write_text(xml)
    feeds.append({"name": name, "url": f"https://example.com/{slug}.xml", "tier": 1 if key in ("gov", "ven") else 2})

(Path(__file__).parent / "feeds.demo.json").write_text(json.dumps({"feeds": feeds}, indent=2))
kev = {"vulnerabilities": [
  {"cveID": "CVE-2099-10001", "vendorProject": "Contoso", "product": "Edge VPN", "vulnerabilityName": "Contoso Edge VPN Authentication Bypass", "dateAdded": "2026-12-18", "knownRansomwareCampaignUse": "Known"},
  {"cveID": "CVE-2099-10002", "vendorProject": "Northwind", "product": "File Transfer Server", "vulnerabilityName": "Northwind File Transfer SQL Injection", "dateAdded": "2026-12-16", "knownRansomwareCampaignUse": "Unknown"},
  {"cveID": "CVE-2099-10004", "vendorProject": "Fabrikam", "product": "Remote Management", "vulnerabilityName": "Fabrikam Remote Management Missing Authentication", "dateAdded": "2026-12-08", "knownRansomwareCampaignUse": "Unknown"},
]}
(OUT / "kev.json").write_text(json.dumps(kev))
epss = {"data": [
  {"cve": "CVE-2099-10001", "epss": "0.9412", "percentile": "0.9991"},
  {"cve": "CVE-2099-10002", "epss": "0.6230", "percentile": "0.9870"},
  {"cve": "CVE-2099-10003", "epss": "0.0410", "percentile": "0.8820"},
  {"cve": "CVE-2099-10004", "epss": "0.2150", "percentile": "0.9600"},
]}
(OUT / "epss.json").write_text(json.dumps(epss))
print("fixtures:", len(STORIES), "stories")
