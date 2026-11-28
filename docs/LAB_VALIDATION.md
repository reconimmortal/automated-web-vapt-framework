# Local Lab Validation

Run the following only on a machine where Docker is available. Both containers bind to loopback addresses so they are not exposed to the LAN.

## Start the labs

```powershell
docker run --rm -d --name vapt-juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run --rm -d --name vapt-dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Confirm that the local services respond:

```powershell
curl.exe -I http://127.0.0.1:3000/
curl.exe -I http://127.0.0.1:8081/
```

In PowerShell, enable local-lab mode for this process and start the app:

```powershell
$env:AUTHORIZED_LAB_MODE = "true"
python app.py
```

In the scan form, create a **Client engagement** profile for each lab with a descriptive lab name, your operator name, `127.0.0.1` as the in-scope IP, a written-authorization reference such as `Self-owned local Docker lab`, today's date as both the testing-window start and end, and a request rate of `1.0` requests per second. Leave out-of-scope entries empty, select the authorization confirmation, and scan `http://127.0.0.1:3000/` and `http://127.0.0.1:8081/` separately. Use the QUICK profile for first-pass validation and do not select port scanning. Review each module's status, timing, evidence, coverage, and score line. The scanner is read-only and does not attempt lab exploits. Stop the app with Ctrl+C, then stop only the named containers.

Stop only the named containers after testing:

```powershell
docker stop vapt-juice-shop
docker stop vapt-dvwa
```

## Results

**Not yet run.** The table is intentionally blank until the steps above are executed and the actual module output is reviewed.

| Lab | Known issue checked | Detected (actual run) | Missed (actual run) |
|---|---|---|---|
| OWASP Juice Shop |  |  |  |
| DVWA |  |  |  |
