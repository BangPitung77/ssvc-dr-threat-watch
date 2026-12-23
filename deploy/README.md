# Run OpenCTI for the threat watch

This folder starts OpenCTI on one machine with Docker Compose. It adds the connectors that the threat watch reads, the threat-watch worker, and the SSVC-DR lab served from the same address as the feed.

The stack is meant for a lab or thesis testbed. It is not a production setup: it has no TLS, no backups and no high availability.

**Version:** OpenCTI 7.261215.0, with the same images as Filigran's official stack ([FiligranHQ/xtm-docker](https://github.com/FiligranHQ/xtm-docker)).

**How it differs from Filigran's stack:**
- **What it runs:** Filigran's stack runs the whole XTM suite and asks for 32 GB of RAM. This one runs OpenCTI alone, with three vulnerability connectors.
- **Ports:** only OpenCTI and the lab are published, and only on 127.0.0.1.

**Status:**
- The compose file passes `docker compose config`, and CI builds the worker image.
- The stack has not yet been started end to end. Report anything that fails at the first start.

| Service | What it does | Starts |
|---|---|---|
| `opencti`, `worker` | The platform and two ingestion workers | always |
| `elasticsearch`, `redis`, `rabbitmq`, `rustfs` | Search index, cache, message queue, file storage | always |
| `connector-cisa-kev` | CISA Known Exploited Vulnerabilities, once a day: the KEV flag, and Software `has` Vulnerability for the affected products | always |
| `connector-first-epss` | EPSS score and percentile on each new vulnerability | always |
| `connector-cve` | NVD: CVSS, plus CISA SSVC decision points where NVD has them | profile `nvd` |
| `threat-watch` | The SSVC-DR worker, with a read-only token | profile `watch` |
| `lab` | The SSVC-DR lab, with the feed at `/feed/threat-watch.json` | profile `watch` |

## 1. Prepare the host

**You need:**
- Linux with Docker Engine and Docker Compose v2.20 or later.
- At least 16 GB of RAM. OpenCTI's documentation lists 8 GB for the platform process alone, before Elasticsearch.
- About 50 GB of free disk.

**Elasticsearch setting:** it needs `vm.max_map_count` of at least 1048576. Check it, and raise it if needed:

```bash
sysctl vm.max_map_count
sudo sysctl -w vm.max_map_count=1048576
echo 'vm.max_map_count = 1048576' | sudo tee /etc/sysctl.d/90-opencti-elasticsearch.conf
```

## 2. Create the configuration

```bash
git clone https://github.com/BangPitung77/ssvc-dr-threat-watch.git
cd ssvc-dr-threat-watch/deploy
./init-env.sh
```

`init-env.sh` creates two files:
- **`.env`:** every password, key and token is random, and only you can read the file.
- **`watch.yaml`:** the threat-watch settings.

It never overwrites an existing `.env`. Both files are in `.gitignore`.

Before the first start, edit `.env` if you need to:
- `OPENCTI_BASE_URL`, when you will reach OpenCTI by another name than `localhost`;
- `OPENCTI_ADMIN_EMAIL`;
- `ELASTIC_MEMORY_SIZE`: `2G` by default, `4G` on a 32 GB host.

## 3. Start OpenCTI

```bash
docker compose up -d
docker compose ps          # wait until every service is "healthy"; the first start takes several minutes
```

1. Open http://localhost:8080 and sign in with `OPENCTI_ADMIN_EMAIL`. The password is `OPENCTI_ADMIN_PASSWORD` in `.env`.
2. The KEV and EPSS connectors start on their own. They should appear in OpenCTI's connector list (under **Data › Ingestion**), and the KEV catalogue should start to arrive.

**NVD connector (optional, recommended):**
1. Request a free API key at https://nvd.nist.gov/developers/request-an-api-key.
2. In `.env`, put it in `NVD_API_KEY` and set `COMPOSE_PROFILES=nvd`.
3. Run `docker compose up -d` again.

By default the connector imports CVEs from now on, not the full history.

## 4. Register your applications

The worker follows Software observables that carry the label `ssvc-dr:watch`. It reads the vulnerabilities linked to them with a `has` relationship. There are two ways to get them into OpenCTI.

**Option A: tag existing software.** The KEV connector already creates Software, such as "Microsoft .NET Framework", linked to every KEV entry. Add the `ssvc-dr:watch` label to the ones you run.

**Option B: describe your own systems in `watch.yaml`**, under `assets`: name, vendor, version, `exposure`, `human_impact` and the CVEs that apply. Then let the seed tool create them:

```bash
# Show the plan; nothing is written:
docker compose run --rm --entrypoint python threat-watch tools/seed_assets.py --config /config/watch.yaml

# Write it. Use an account that may create knowledge; in a private lab, the admin token will do:
export OPENCTI_SEED_TOKEN="$(sed -n 's/^OPENCTI_ADMIN_TOKEN=//p' .env)"
docker compose run --rm -e OPENCTI_SEED_TOKEN --entrypoint python threat-watch tools/seed_assets.py --config /config/watch.yaml --apply
unset OPENCTI_SEED_TOKEN
```

## 5. Create the read-only account for the worker

In OpenCTI, signed in as admin:

1. **Settings › Security › Roles › Create:**
   - name it `SSVC-DR reader`;
   - tick **Access knowledge**, and **Allow token usage** under *API usage with authorization header*;
   - tick nothing else.
2. **Settings › Security › Groups › Create:**
   - name it `SSVC-DR readers`;
   - add the role;
   - allow the markings the worker may read, for example TLP:CLEAR and TLP:GREEN.
3. **Settings › Security › Users › Create User:**
   - name it `ssvc-dr-threat-watch`;
   - switch on **This user is a service account**;
   - choose the group `SSVC-DR readers`;
   - switch on **Don't add the user to the default groups**.
4. Open that account, then **Generate Token**:
   - choose 90 days;
   - copy the token at once, because OpenCTI shows it only once.
5. Paste the token into `TW_OPENCTI_TOKEN` in `.env`. Never put it in `watch.yaml` or a commit.

## 6. Start the threat watch and the lab

In `.env`, set `COMPOSE_PROFILES=watch` (or `nvd,watch`). Then:

```bash
docker compose up -d --build
docker compose run --rm threat-watch --config /config/watch.yaml --check
```

**The connection check** reads only. It reports:
- the platform version and the account name;
- whether pycti matches the platform version;
- whether the account can change data, which it should not;
- whether any application carries the watch label and has linked vulnerabilities.

**The lab:** open http://localhost:8088 and go to **Threat watch**.
- It loads `/feed/threat-watch.json` from the same server on its own.
- Until the worker's first cycle ends, it shows the demo data.

## Everyday commands

```bash
docker compose logs -f threat-watch       # what the worker found, cycle by cycle
docker compose logs -f connector-cisa-kev
docker compose down                       # stop; data kept
docker compose down -v                    # stop and DELETE all data
```

**Upgrading:**
1. Read the OpenCTI release notes.
2. Set `OPENCTI_VERSION` in `.env` to the new version. The worker image is rebuilt with the matching pycti.
3. Run `docker compose up -d --build`.

## Security notes

- **Ports:** only OpenCTI (8080) and the lab (8088) are published, on 127.0.0.1. Elasticsearch, Redis, RabbitMQ and the file storage have no published port. To reach OpenCTI from other machines, put a TLS reverse proxy in front before you change `OPENCTI_BIND`.
- **The lab and the feed have no login.** The feed lists systems that are not patched yet, so keep `LAB_BIND` at 127.0.0.1, or serve it behind your VPN or SSO. Never publish it on GitHub Pages.
- **Tokens:**
  - The admin token in `.env` is for the platform worker and the connectors.
  - The threat watch uses its own read-only token.
  - Each connector runs under a service account that OpenCTI creates for it.
- **Keep OpenCTI patched.** Several 2026 advisories concern its API, for example CVE-2026-27960 in 6.6.0 to 6.9.12.
