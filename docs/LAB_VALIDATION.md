# Local Lab Validation

- Generated (UTC): `2026-12-01T03:30:15+00:00`
- Framework version: `1.0.0`
- Commit hash: `7272580`
- Working tree at run: `dirty; uncommitted changes were present`
- Scope: temporary HTTPS fixtures bound to `127.0.0.1`; no public targets were contacted.
- Modes: labelled misconfigured fixture and clean fixture.
- Metric unit: finding-type presence per mode; duplicate instances do not increase counts.

## Ground truth

| Mode | Expected labelled findings |
| --- | --- |
| Misconfigured | dangerous_http_methods_advertised, missing_hsts, missing_permissions_policy, missing_referrer_policy, missing_security_txt, missing_x_content_type_options, missing_x_frame_options, cookie_missing_httponly, cookie_missing_samesite, cookie_missing_secure, server_banner_disclosure, weak_csp |
| Clean | None |

## Results from this run

| Finding type | Detected | Missed | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| `cookie_missing_httponly` | 1 | 0 | 0 | 100.0% | 100.0% |
| `cookie_missing_samesite` | 1 | 0 | 0 | 100.0% | 100.0% |
| `cookie_missing_secure` | 1 | 0 | 0 | 100.0% | 100.0% |
| `dangerous_http_methods_advertised` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_hsts` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_permissions_policy` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_referrer_policy` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_security_txt` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_x_content_type_options` | 1 | 0 | 0 | 100.0% | 100.0% |
| `missing_x_frame_options` | 1 | 0 | 0 | 100.0% | 100.0% |
| `server_banner_disclosure` | 1 | 0 | 0 | 100.0% | 100.0% |
| `weak_csp` | 1 | 0 | 0 | 100.0% | 100.0% |

## Per-mode run records

### Misconfigured

- Target: `https://127.0.0.1:31431/`
- Assessment ID: `cc5cb15f-0c76-44aa-bcc5-446401655612`
- Assessment status: `COMPLETE`
- Coverage: `100.0%`
- Detected: cookie_missing_httponly, cookie_missing_samesite, cookie_missing_secure, dangerous_http_methods_advertised, missing_hsts, missing_permissions_policy, missing_referrer_policy, missing_security_txt, missing_x_content_type_options, missing_x_frame_options, server_banner_disclosure, weak_csp
- Missed: None
- False positives in clean mode: None
- Other findings excluded from labelled metrics: Local / Private Target Address (Threat Intel Not Applicable), No WAF signature observed (not conclusive), SSL/TLS Certificate Expiring Soon, Self-Signed SSL/TLS Certificate Detected

### Clean

- Target: `https://127.0.0.1:31484/`
- Assessment ID: `66a1eb34-a493-4198-b652-1c2331199b5d`
- Assessment status: `COMPLETE`
- Coverage: `100.0%`
- Detected: None
- Missed: None
- False positives in clean mode: None
- Other findings excluded from labelled metrics: Local / Private Target Address (Threat Intel Not Applicable), No WAF signature observed (not conclusive), SSL/TLS Certificate Expiring Soon, Self-Signed SSL/TLS Certificate Detected

## Interpretation

These measurements apply only to the fixture labels above. They are not a claim of overall vulnerability coverage or real-world recall. The framework is a first-pass helper; manual testing remains necessary, and automated scanning cannot find every vulnerability.

## Optional lab validation (not run in this report)

The following results table remains blank until each target is actually tested. Keep `AUTHORIZED_LAB_MODE=true` only for local labs.

| Lab | Run date | Detected | Missed | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| OWASP Juice Shop (`http://127.0.0.1:3000`) | | | | | | |
| DVWA (`http://127.0.0.1:8080`) | | | | | | |
| testphp.vulnweb.com (external; explicit owner authorization required) | | | | | | |

### OWASP Juice Shop (optional, local)

```powershell
docker run --rm -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
$env:AUTHORIZED_LAB_MODE = 'true'
python run.py --target http://127.0.0.1:3000 --profile STANDARD --authorize
docker stop juice-shop
```

### DVWA (optional, local)

```powershell
docker run --rm -d --name dvwa -p 127.0.0.1:8080:80 vulnerables/web-dvwa
$env:AUTHORIZED_LAB_MODE = 'true'
# Open http://127.0.0.1:8080/setup.php locally and initialize the lab database.
python run.py --target http://127.0.0.1:8080 --profile STANDARD --authorize
docker stop dvwa
```

### testphp.vulnweb.com (optional, external)

This framework did not contact this public host. Before any run, obtain written authorization from the owner, confirm current rules permit automated testing, and set a scoped engagement profile with the exact host, authorization reference, testing window, and rate limit. Do not rely on `--authorize` alone for an external target.

Only if the owner has explicitly authorized this assessment and the applicable policy permits automation:

1. Set `AUTHORIZED_LAB_MODE=false`; do not enable local-lab mode for a public host.
2. Start the UI with `python run.py --server` and open `http://127.0.0.1:5000/scan`.
3. Enter `https://testphp.vulnweb.com` and expand **Engagement profile**.
4. Select **Bug bounty**, enter the exact in-scope domain from the policy, record the policy reference, and list all exclusions.
5. Enter the policy-approved testing window in UTC dates and keep the conservative default rate of 0.2 requests/second or lower if required.
6. Leave port scanning disabled, confirm authorization, and launch the STANDARD profile only during the approved window.
7. Stop the assessment if the policy or owner requires it; fill the results table only from the completed report.

Do not test this host if you cannot independently verify authorization and current program rules.
