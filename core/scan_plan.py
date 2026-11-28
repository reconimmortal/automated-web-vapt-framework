"""Module execution order, per-module caps, and core-check completion rules."""

CORE_MODULES = (
    "Security Headers & Cookies",
    "SSL/TLS Configuration",
    "HTTP Method Security",
    "Email Security & Anti-Spoofing",
    "RFC 9116 & Security Policy Audit",
    "Subresource Integrity (SRI) Audit",
    "Client-Side JavaScript Analysis",
    "Content & Directory Discovery",
    "API & GraphQL Security",
    "CMS & Framework Security",
    "Safe Vulnerability Probing",
)

MODULE_TIMEOUT_SECONDS = {
    "Security Headers & Cookies": 8,
    "SSL/TLS Configuration": 10,
    "HTTP Method Security": 8,
    "Email Security & Anti-Spoofing": 8,
    "RFC 9116 & Security Policy Audit": 8,
    "Subresource Integrity (SRI) Audit": 8,
    "Client-Side JavaScript Analysis": 10,
    "Content & Directory Discovery": 10,
    "API & GraphQL Security": 10,
    "CMS & Framework Security": 10,
    "Safe Vulnerability Probing": 8,
    "Reconnaissance & OSINT": 10,
    "WAF & Perimeter Defense": 5,
    "Port & Service Discovery": 10,
    "Threat Intelligence & Reputation": 5,
    "Subdomain Enumeration": 5,
    "CVE Correlation & Intelligence": 5,
}
