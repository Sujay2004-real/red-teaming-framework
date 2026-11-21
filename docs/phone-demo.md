# Live phone demo

The **Phone demo** workspace prepares a remote application exploitation test
against a small Python app running on your own Android phone. The laptop runs
the framework and scanner; the phone serves the intentionally vulnerable app.
The built-in `phone-app-demo@1.0.0` scenario captures the HTTP response, verifies
SQL injection in `id`, and collects a database version only after confirmation.
The resulting evidence, failed branches, cleanup and retest comparison use the
ordinary framework workflow.

For visible laptop control of the phone, run **scrcpy** alongside the framework.
Scrcpy controls the Android screen through an explicitly paired debugging
connection. The exploitation evidence demonstrates access to the lab app's
synthetic SQLite database. These are separate, observable parts of the demo;
neither result establishes an Android operating-system compromise.

## 1. Prepare the phone

1. Install [Termux from F-Droid](https://f-droid.org/packages/com.termux/).
2. Open **Phone demo** in the framework and select **Download Pocket Lab**.
   Transfer `phone-lab.py` to the phone's Downloads folder. The source lives at
   `frontend/public/phone-lab.py` and needs only Python 3.10 or newer.
3. In Termux, run:

   ```sh
   pkg install python
   termux-setup-storage
   python ~/storage/downloads/phone-lab.py --host 0.0.0.0 --port 8765 --mode vulnerable
   ```

   Accept the storage-access prompt. Keep Termux in the foreground during the
   test; Android may suspend background apps.

4. Open `http://127.0.0.1:8765/` in the phone's browser. The Pocket Lab page shows
   its actual mode and a live log of product-lookup requests.

All products and the fictional `DEMO-4821` value are created in memory. The
vulnerable query permits a read-only SELECT against this synthetic database;
the server exposes no shell, filesystem or phone-control operations. Stopping
the process discards the records and request log.

## 2. Connect the laptop and scanner

### Wi-Fi or your own hotspot

Connect the phone and scanner to a mutually reachable local network. Find the
phone's IP address in Android's Wi-Fi network details. In **Phone demo → Set the
endpoint**, enter, for example:

```text
http://192.168.1.42:8765
```

The wizard registers `http://192.168.1.42:8765/products` and binds the
scenario to `/products?id=1`. New demo targets enable ordinary exploitation
verification, keep aggressive lab mode off and receive a 12-attempt campaign
budget. The preview displays the saved target's actual budget, including when
an existing matching target is reused.

The address must be reachable from the **execution engine**, not just from the
laptop browser. The engine can be a Docker scanner, a local process, or the
configured Kali VM. A phone IP is the simplest option when those environments
can route to the phone. A Wi-Fi network with client isolation may block the
connection; use your own hotspot or a directly connected test network instead.

### USB tunnel for a native laptop scanner

Enable Android developer options and USB debugging. Connect the phone by USB
and accept the laptop's debugging prompt. With Android platform tools available:

```sh
adb devices
adb forward tcp:8765 tcp:8765
```

Enter `http://127.0.0.1:8765` in the wizard. This address refers to the laptop
only for a native laptop execution engine. Docker and remote Kali workers have
their own loopback; use the Wi-Fi route for those configurations.

## 3. Run the demo

Start the framework following [deployment](deployment.md). The scanner needs
`curl` and `sqlmap`; the scanner image and configured Kali execution environment
support these tools. Preview reports missing binaries or an unavailable worker.
For Kali, verify its tool inventory with **Settings → Test connection**.

1. Select **Review demo plan**. Review the exact endpoint, commands and tool
   availability. A prepared plan is not evidence of a successful connection.
2. Select **Create phone demo**, open **Plan**, and approve the HTTP-header step.
   Show the actual response, exit status and execution host.
3. Open **Overview → Analyze results** to advance to exploitation.
4. Approve the SQL-injection step. Show the live scanner output; then analyze
   it. The objective verifier must confirm the designated `id` parameter using
   that execution's evidence. A tool exit code or HTTP 200 alone is insufficient.
5. If confirmed, approve the database-banner step and analyze it. If confirmation
   failed, the dependent banner branch is skipped and disclosed.
6. Open **Findings** to explain the vulnerability and **Overview** to show the
   objective receipt and evidence hash. **Activity** retains the command,
   execution attempt and recorded output. Use **Focus view** for presenting.
7. Record each executed step's cleanup review in **Workflow**, complete the
   campaign, and generate the HTML report in **Report**.

For a short visual illustration in the phone browser, the normal lookup is
`/products?id=1`. A lab-only URL with `id=1%20OR%201%3D1` returns all three
synthetic records in vulnerable mode. Framework objective confirmation still
comes from the approved scanner execution, not this manual illustration.

## 4. Display and control the phone

On Windows, install [scrcpy](https://github.com/Genymobile/scrcpy) if needed:

```powershell
winget install --exact Genymobile.scrcpy
adb devices
scrcpy
```

Reconnect the terminal after installation if the tools are not on its PATH.
USB debugging and the phone's acceptance prompt establish the paired connection.
Use the scrcpy window to open Pocket Lab, display arriving requests, and switch
between the phone app and Termux while the framework runs on the laptop.

## 5. Patch, retest and finish

Stop the phone lab with Ctrl+C and restart on the same port:

```sh
python ~/storage/downloads/phone-lab.py --host 0.0.0.0 --port 8765 --mode patched
```

The patched query binds `id` as data. The normal product remains available;
the same injection no longer returns additional records. Use **Workflow →
Create retest campaign** and repeat the approved steps. Compare the matching
campaigns once their phases are analyzed.

The demo uses `web.sql-injection@1.1.0`, whose `--flush-session` flag clears the
endpoint's scanner-side session before each injection verification. A patched
retest therefore makes fresh requests instead of reusing the vulnerable run's
positive result. Existing `web-injection@1.0.0` campaigns retain their original
technique version and commands. The framework's recorded evidence is retained.

Finally stop the lab, close scrcpy, remove any USB port forward, and turn off
USB debugging when finished:

```sh
adb forward --remove tcp:8765
```

## Local verification

`backend/tests/test_phone_lab.py` sends real loopback HTTP requests to both lab modes
and checks boolean proof, synthetic impact, database version, refused writes,
fresh request logs and scenario scope. Framework and UI tests verify campaign
gates and setup behavior. These checks do not establish phone connectivity;
that is demonstrated by the first approved execution against the phone.
