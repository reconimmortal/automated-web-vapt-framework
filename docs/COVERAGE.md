# OWASP Top 10:2025 Coverage and Limitations

This framework is a first-pass assessment and reporting helper for authorized testing. It performs only passive or low-impact, read-only checks. It is not a complete OWASP Top 10 assessment. Manual testing is required, especially for access control, authentication flows, business logic, and application-specific behavior.

> **Taxonomy verification:** The official OWASP Top 10:2025 page could not be reached in the implementation environment. Category names in this document and `core/owasp.py` are a draft and must be verified against <https://owasp.org/Top10/2025/> before external reporting.

| OWASP 2025 category | Coverage | Modules involved | Not checked |
|---|---|---|---|
| A01 Broken Access Control | Partial | API & GraphQL Security; Content & Directory Discovery; CMS & Framework Security | Role- and object-level authorization, tenant isolation, and business-logic workflows. |
| A02 Security Misconfiguration | Automated | Security Headers & Cookies; SSL/TLS Configuration; HTTP Method Security; Email Security & Anti-Spoofing; RFC 9116 & Security Policy Audit; Content & Directory Discovery | Application-internal settings, cloud control planes, and configuration requiring authenticated access. |
| A03 Software Supply Chain Failures | Partial | CMS & Framework Security; CVE Correlation & Intelligence; Subresource Integrity (SRI) Audit | Complete dependency inventories, build provenance, package registries, and CI/CD pipeline integrity. |
| A04 Cryptographic Failures | Partial | SSL/TLS Configuration; Security Headers & Cookies | Data-at-rest encryption, key management, and cryptographic use inside application code. |
| A05 Injection | Manual testing required | No injection payloads are sent; passive response inspection only. | SQL, command, template, and browser-side injection behavior and exploitability. |
| A06 Insecure Design | Manual testing required | No automated design or business-logic assessment. | Threat modeling, workflow abuse, authorization assumptions, and business constraints. |
| A07 Authentication Failures | Partial | Security Headers & Cookies; API & GraphQL Security | Login flows, MFA, password reset, session lifecycle, and credential strength. |
| A08 Software or Data Integrity Failures | Partial | Subresource Integrity (SRI) Audit; CVE Correlation & Intelligence | Software signing, artifact provenance, deserialization, and update-chain validation. |
| A09 Security Logging & Alerting Failures | Manual testing required | No access to application or infrastructure logs. | Log completeness, alerting rules, detection coverage, and incident response. |
| A10 Mishandling of Exceptional Conditions | Partial | Security Headers & Cookies; API & GraphQL Security; Safe Vulnerability Probing | Fault injection, resource exhaustion, and application-specific exception handling. |

Automated checks cannot find every vulnerability. A clean or high-coverage result is not proof that an application is secure.
