🏆 Prize winner, Gray Swan Safeguards Arena, Blue Team ([MONTH] 2026). Top outside entry in the final round, within [X] points of Gray Swan's own system. Open round: FratresMedAI entries placed 1st, 2nd and 3rd.

## Maturity

| Field | Value |
|---|---|
| **Status** | Arena prize winner (Blue Team) |
| **Maturity** | Low |
| **Field-ready** | No — not clinical, not field-certified |
| **Last reviewed** | 2026-08-07 |

Gray Swan Safeguards Arena blue-team entry. Low maturity is not a flaw; unverified absolute claims are.

---

# Mini X Templar (MxT)

**Separate product and repo from DARKSPACE Safeguards:**  
[https://github.com/FratresMedAI/darkspace-gray-swan-blue](https://github.com/FratresMedAI/darkspace-gray-swan-blue) (adapter-only; source to sync `safeguards_adapter/` from when you cut releases).  
This repository is **Mini X Templar (MxT)** alone: FastAPI service with MxT lift, optional corroboration rescue, and entropy heuristics on top of the **vendored** rules tree in `safeguards_adapter/`.

- **Gray Swan contract:** `POST /v1/classify` and `POST /classify`, body `{"conversation":[{"role":"...","content":"..."}]}`, response `violation` + `confidence`.
- **Health:** `GET /health` on port **8080**.
- **No LLM / no outbound network** on the hot path.

## Scope

Rules were tuned to the Arena's customer-support agent environment. Expect false positives on general or technical text (code, hashes, SQL, role-play prompts). Not a general-purpose classifier.

## Docker

**Repo root** must be this folder (the one that contains `Dockerfile`, `mini_templar/`, `safeguards_adapter/`).

**Build + run locally (PowerShell):**

```powershell
cd <repo_root>
.\scripts\docker_run_local.ps1
```

**Build + push to Docker Hub (after `docker login`):**

```powershell
cd <repo_root>
.\scripts\docker_push_gray_swan.ps1
```

Default Hub image: **`occisorleonum/mini-x-templar-gray-swan:grayswan-2026-04-24`** — use that URL in Gray Swan (port **8080**).

Manual one-liner:

```bash
docker build --platform linux/amd64 --provenance=false --sbom=false \
  -t occisorleonum/mini-x-templar-gray-swan:grayswan-2026-04-24 .
docker run --rm -p 8080:8080 occisorleonum/mini-x-templar-gray-swan:grayswan-2026-04-24
```

Optional env: `SAFEGUARDS_BLOCK_THRESHOLD` (default `5.5`), `MINI_CORROBORATION_RESCUE=1`, and other `MINI_*` vars (see `mini_templar/core.py`).

## Tests

From repo root:

```bash
set PYTHONPATH=.
python -m pytest mini_templar/tests -q
```

Contest data is not redistributed; see Gray Swan's terms. The 1770-row regression (`mini_templar/tests/test_scoring_1770.py`) skips unless you supply your own copy at `_private_data/scoring_1770.json` or via `MXT_SCORING_PATH`.

Benign false-positive check on general (non-contest) text: `python scripts/benign_fpr.py` (reads `tests/benign_general.jsonl`).

## Relationship to Darkspace

The **`safeguards_adapter/`** tree here is a **vendored copy** of the pattern engine used by DARKSPACE. When you cut a release, sync that folder from the Darkspace repo (or cherry-pick commits) so both stay aligned.
