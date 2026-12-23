# SSVC-DR threat watch

This repository connects OpenCTI to SSVC-DR (SSVC with Dual Risk), a patch-deployment decision model. SSVC-DR extends the CERT/CC SSVC Deployer tree with the risk of installing the update. It is part of the Master's thesis *Beyond Urgency: Extending SSVC with Update Installation Risk* (Network Security Management, Universitas Indonesia).

**Live demo:** https://bangpitung77.github.io/ssvc-dr-threat-watch/
- It shows the SSVC-DR lab with its Threat watch tab, using demo data only.
- The hosts and `DEMO-2026-0001` in it are fictional.

**What the worker does:**
1. **Reads OpenCTI.** It reads your applications from OpenCTI with a read-only token.
2. **Tracks vulnerabilities.** It records every new or newly exploited vulnerability.
3. **Searches for patches.** It looks for a fix for each application, from Microsoft, Ubuntu (via OSV) and NVD.
4. **Writes the feed for the lab.** The lab turns each item into SSVC inputs and an urgency. "Open in Lab" holds the update until staging evidence on installation risk exists.

```
OpenCTI ──(read-only token)──> threat_watch worker ──> threat-watch.json ──> SSVC-DR lab, Threat watch tab
  ▲  Software ─has─> Vulnerability              │
  │  KEV flag, EPSS, CISA SSVC                   └──> CISA KEV, MSRC, OSV (Ubuntu), NVD
  └── connectors: CISA KEV, FIRST EPSS, NVD CVE
```

## What is in this repository

| Path | What it is |
|---|---|
| `threat_watch/` | The worker (Python, pycti). It never writes to OpenCTI. |
| `deploy/` | An OpenCTI stack for Docker Compose, with the vulnerability connectors, the worker and the lab. See [deploy/README.md](deploy/README.md). |
| `tools/seed_assets.py` | Registers your applications in OpenCTI from `watch.yaml`, with the watch label and `has` links. It shows a plan first and writes only with `--apply`. |
| `lab-tab/` | The Threat watch tab and the script that adds it to the SSVC-DR lab page. |
| `docs/` | The GitHub Pages demo, built with `lab-tab/inject.py`. |
| `tests/`, `fixtures/demo/` | Offline tests and recorded data. No test calls a live service. |

## Quick start

**A. You don't have OpenCTI yet:** follow [deploy/README.md](deploy/README.md). It starts OpenCTI, the connectors, the worker and the lab with Docker Compose.

**B. You already run OpenCTI:** set up the worker on any machine that can reach it.

```bash
pip install "pycti==<your OpenCTI version>" -r requirements.txt
cp watch.example.yaml watch.yaml           # set opencti.url and your assets
read -rs OPENCTI_TOKEN && export OPENCTI_TOKEN   # token of a read-only service account
python -m threat_watch --config watch.yaml --check
python -m threat_watch --config watch.yaml --once -v
```

How to create the read-only account and its token is in [deploy/README.md, step 5](deploy/README.md#5-create-the-read-only-account-for-the-worker).

**How each cycle works:**
1. **Applications:** it reads the Software observables labelled `ssvc-dr:watch`, and their `has` relationships to Vulnerabilities.
2. **Exploitation:** it flags a vulnerability as exploited from any of these:
   - the CISA KEV flag or the KEV catalogue;
   - a `zero-day` label;
   - a CISA SSVC record of "active".
3. **Patch search:** it looks for a fix for each asset's platform. While a vulnerability is exploited with no fix, it checks every hour; otherwise, every six hours.
4. **SSVC inputs:** it maps the evidence to the four SSVC inputs and records the source of each.
   - A value that comes from a heuristic or a default is marked for confirmation.
   - The urgency comes from the CERT/CC Deployer table.
5. **Output:** it writes `threat-watch.json` and can send a webhook alert.

## Demo and tests

```bash
pip install pytest PyYAML requests
python -m pytest -q tests
python -m threat_watch --demo --out demo-feed.json
```

**The tests check:**
- that the urgency table matches the lab;
- the mapping rules, including OpenCTI's own SSVC value names;
- the OpenCTI call shapes;
- the demo feed and the connection check;
- the seed tool's plan and calls.

CI runs them on every push, validates the compose files and builds the worker image.

## Security

- **Tokens:** the worker's token belongs to a read-only service account and stays on the worker, in an environment variable. It never goes in a file in this repository, and never in the browser.
- **The real feed:** it lists systems that are not patched yet. Serve it only on an internal address; the `deploy/` stack binds it to 127.0.0.1. Never put it on GitHub Pages.
- **Keep OpenCTI up to date:** several 2026 advisories concern its API.

## Limits

- **Testing:** the worker was tested against recorded data, not yet against a live OpenCTI. On the first run, use `--check` and `--once -v`.
- **What "zero-day" means here:** exploited, with no fix found by these sources. It is not the vendor's own label.
- **Patch sources:** Microsoft, Ubuntu (OSV), OSV ecosystems and NVD references. Other vendors appear as advisories only.
- **Exposure and Human Impact:** these depend on your deployment. Set them with labels or in `watch.yaml`.

## Credits

- **OpenCTI** and its connectors: by Filigran. The stack in `deploy/` uses their published Docker images.
- **SSVC:** by CERT/CC. The Deployer table is from the CERT/CC SSVC repository.
- **Data sources:** CISA KEV, FIRST EPSS, NVD, OSV.dev and the Microsoft Security Response Center.

## Licence

No licence has been chosen yet, so all rights are reserved until a `LICENSE` file is added.
