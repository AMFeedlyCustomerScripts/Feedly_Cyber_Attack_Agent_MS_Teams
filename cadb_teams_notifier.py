#!/usr/bin/env python3
"""
Feedly Cyber Attack Agent to Microsoft Teams Notifier

Monitors the Feedly Cyber Attack Dashboard and sends new or updated
cyber attack alerts to a Microsoft Teams channel via Incoming Webhook.

© 2025 Feedly, Inc. All rights reserved.

DISCLAIMERS. THE API SCRIPTS ARE PROVIDED "AS IS" FOR YOUR INTERNAL BUSINESS
USE ONLY. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE API SCRIPTS
IS WITH YOU. YOU AGREE THAT YOUR USE OF THE API SCRIPTS WILL BE AT YOUR SOLE
RISK. TO THE FULLEST EXTENT PERMITTED BY LAW, FEEDLY DISCLAIMS ALL WARRANTIES,
EXPRESS OR IMPLIED, IN CONNECTION WITH THE API SCRIPTS AND YOUR USE THEREOF,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT. FEEDLY MAKES NO
WARRANTIES OR REPRESENTATIONS ABOUT THE ACCURACY OR COMPLETENESS OF THE API
SCRIPTS AND NO REPRESENTATIONS THAT THE API SCRIPTS ARE NOT OTHERWISE
ENCUMBERED BY ANY THIRD PARTY LICENSE, INCLUDING ANY OPEN-SOURCE LICENSE.
FEEDLY ASSUMES NO LIABILITY OR RESPONSIBILITY FOR ANY: (1) ERRORS, MISTAKES,
OR INACCURACIES; (2) PERSONAL INJURY OR PROPERTY DAMAGE, OF ANY NATURE
WHATSOEVER, RESULTING FROM YOUR USE OF THE API SCRIPTS; (3) ANY UNAUTHORIZED
ACCESS TO OR USE OF API SCRIPTS; (4) ANY INTERRUPTION OR CESSATION OF
TRANSMISSION TO OR FROM THE API SCRIPTS; (5) ANY BUGS, VIRUSES, TROJAN HORSES,
OR THE LIKE WHICH MAY BE TRANSMITTED TO OR THROUGH THE API SCRIPTS BY ANY
THIRD PARTY; OR (6) ANY ERRORS OR OMISSIONS IN THE API SCRIPTS OR FOR ANY LOSS
OR DAMAGE OF ANY KIND INCURRED AS A RESULT OF THE USE OF THE API SCRIPTS.

LIMITATION OF LIABILITY. IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY DAMAGES.
FURTHER, IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY CONSEQUENTIAL, INCIDENTAL
OR INDIRECT DAMAGES, INCLUDING, WITHOUT LIMITATION, ANY LOSS OF DATA, OR LOSS
OF PROFITS OR LOST SAVINGS, ARISING OUT OF USE OF OR INABILITY TO USE THE
LICENSED PRODUCT, EVEN IF FEEDLY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH
DAMAGES, OR FOR ANY CLAIM BY ANY THIRD PARTY.

YOU ACKNOWLEDGE THAT YOU HAVE READ AND UNDERSTAND THESE TERMS AND AGREE TO BE
BOUND BY THEM. YOU FURTHER AGREE THAT THESE TERMS ARE THE COMPLETE AND
EXCLUSIVE STATEMENT OF THE AGREEMENT BETWEEN YOU AND FEEDLY FOR THE USE OF THE
API SCRIPTS, AND THESE TERMS SUPERSEDE ANY PRIOR AGREEMENT, ORAL OR WRITTEN,
AND ANY OTHER COMMUNICATIONS RELATING TO THE SUBJECT MATTER HEREOF.
"""

# =============================================================================
# IMPORTS
# =============================================================================

import sys
import os
import json
import sqlite3
import logging
import time
import base64
import urllib.parse
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import requests
except ImportError:
    print("Error: 'requests' library is required. Install with: pip install requests")
    sys.exit(1)

try:
    import yaml
except ImportError:
    yaml = None


# =============================================================================
# CONFIGURATION
# =============================================================================

def _load_env_var(key: str) -> Optional[str]:
    """Read a single key from environment variables or a .env file."""
    value = os.environ.get(key)
    if value:
        return value

    env_locations = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]
    for env_path in env_locations:
        if os.path.exists(env_path):
            try:
                with open(env_path, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith(f"{key}=") and not line.startswith("#"):
                            val = line.split("=", 1)[1].strip()
                            if (val.startswith('"') and val.endswith('"')) or \
                               (val.startswith("'") and val.endswith("'")):
                                val = val[1:-1]
                            if val:
                                return val
            except Exception:
                pass
    return None


def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """
    Load configuration from config.yaml if present and PyYAML is installed.
    Falls back gracefully to environment variables / .env when unavailable.
    """
    locations = [
        config_path,
        os.path.join(os.path.dirname(os.path.abspath(__file__)), config_path),
    ]
    if yaml is None:
        return {}
    for path in locations:
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    cfg = yaml.safe_load(f) or {}
                    print(f"Loaded configuration from {path}")
                    return cfg
            except Exception as e:
                print(f"WARNING: Could not parse {path}: {e}")
    return {}


def load_api_key(cfg: Dict[str, Any]) -> str:
    """
    Load Feedly API key.
    Priority: FEEDLY_API_KEY env var > .env file > config.yaml > placeholder
    """
    from_env = _load_env_var("FEEDLY_API_KEY")
    if from_env:
        return from_env
    from_cfg = cfg.get("feedly", {}).get("api_key", "")
    if from_cfg and from_cfg != "YOUR_FEEDLY_API_KEY_HERE":
        return from_cfg
    return "APIKEYHERE"


def load_teams_webhook_url(cfg: Dict[str, Any]) -> str:
    """
    Load the Teams Incoming Webhook URL.
    Priority: TEAMS_WEBHOOK_URL env var > .env file > config.yaml > placeholder

    To get a webhook URL in Teams:
      1. Open the target channel > ... > Connectors (or Workflows)
      2. Add "Incoming Webhook", name it, copy the URL
      3. Paste it into config.yaml or set as TEAMS_WEBHOOK_URL env var
    """
    from_env = _load_env_var("TEAMS_WEBHOOK_URL")
    if from_env:
        return from_env
    from_cfg = cfg.get("teams", {}).get("webhook_url", "")
    if from_cfg and from_cfg != "YOUR_TEAMS_WEBHOOK_URL_HERE":
        return from_cfg
    return "TEAMS_WEBHOOK_URL_HERE"


CONFIG = load_config()
API_KEY = load_api_key(CONFIG)
TEAMS_WEBHOOK_URL = load_teams_webhook_url(CONFIG)

# Feedly API
BASE_URL = "https://api.feedly.com"
CADB_ENDPOINT = "/v3/ml/relationships/cyber-attacks/dashboard/table"
MAX_RETRIES = 3
RETRY_DELAY = 2       # seconds between retries
RATE_LIMIT_DELAY = 1  # seconds between API calls

# Dashboard link shown in every Teams card
DASHBOARD_URL = "https://feedly.com/i/dashboard/cyberAttack"

# SQLite database for deduplication / change tracking
DB_PATH = CONFIG.get("database", {}).get(
    "path",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "cyber_attacks.db"),
)

# Feedly Cyber Attack Agent query
# Override via config.yaml > feedly > api_config, or edit the default below
_default_payload: Dict[str, Any] = {
    "layers": [
        {
            "filters": [
                {
                    "field": "victimIndustry",
                    "value": "nlp/f/topic/4077"
                }
            ]
        }
    ],
    "period": {
        "type": "Last30Days",
        "label": "Last 30 Days"
    }
}
API_PAYLOAD: Dict[str, Any] = CONFIG.get("feedly", {}).get("api_config", _default_payload)


# =============================================================================
# CLASSES
# =============================================================================

class FeedlyClient:
    """Handles authenticated requests to the Feedly API with retry logic."""

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _request(
        self,
        method: str,
        endpoint: str,
        data: Optional[Dict] = None,
        params: Optional[Dict] = None,
        retries: int = MAX_RETRIES,
    ) -> Optional[Dict]:
        """Make an API request with retry and rate-limit handling."""
        url = f"{BASE_URL}{endpoint}"

        for attempt in range(retries):
            try:
                response = requests.request(
                    method,
                    url,
                    headers=self.headers,
                    json=data,
                    params=params,
                    timeout=60,
                )

                if response.status_code == 429:
                    wait = int(response.headers.get("Retry-After", RETRY_DELAY * (attempt + 1)))
                    logging.warning(f"Rate limited. Waiting {wait}s...")
                    time.sleep(wait)
                    continue

                if response.status_code >= 400:
                    logging.error(f"API error {response.status_code}: {response.text}")
                    if attempt < retries - 1:
                        time.sleep(RETRY_DELAY * (attempt + 1))
                        continue
                    return None

                time.sleep(RATE_LIMIT_DELAY)
                return response.json()

            except requests.exceptions.RequestException as e:
                logging.error(f"Request failed (attempt {attempt + 1}): {e}")
                if attempt < retries - 1:
                    time.sleep(RETRY_DELAY * (attempt + 1))
                    continue
                return None

        return None

    def fetch_cyber_attacks(self, payload: Dict) -> List[Dict]:
        """Fetch cyber attacks from the Feedly Cyber Attack Agent."""
        result = self._request("POST", CADB_ENDPOINT, data=payload)
        if result:
            return result.get("attacks", [])
        return []


class AttackDatabase:
    """SQLite-backed store for tracking seen/changed attacks."""

    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cyber_attacks (
                    id              TEXT PRIMARY KEY,
                    short_overview  TEXT,
                    threat_actors   TEXT,
                    malware_families TEXT,
                    victim_label    TEXT,
                    attack_date     TEXT,
                    what_desc       TEXT,
                    so_what         TEXT,
                    data            TEXT,
                    last_updated    TEXT
                )
            """)

    def get(self, attack_id: str) -> Optional[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT data FROM cyber_attacks WHERE id = ?", (attack_id,)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def upsert(self, attack: Dict):
        now = datetime.utcnow().isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO cyber_attacks
                    (id, short_overview, threat_actors, malware_families,
                     victim_label, attack_date, what_desc, so_what, data, last_updated)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                    short_overview   = excluded.short_overview,
                    threat_actors    = excluded.threat_actors,
                    malware_families = excluded.malware_families,
                    victim_label     = excluded.victim_label,
                    attack_date      = excluded.attack_date,
                    what_desc        = excluded.what_desc,
                    so_what          = excluded.so_what,
                    data             = excluded.data,
                    last_updated     = excluded.last_updated
            """, (
                attack.get("id", ""),
                attack.get("shortOverview", ""),
                _extract_labels(attack.get("threatActors", []), "entity"),
                _extract_labels(attack.get("malwareFamilies", []), "entity"),
                attack.get("victim", {}).get("label", "Unknown"),
                attack.get("attackDate", "Unknown"),
                attack.get("what", ""),
                attack.get("soWhat", ""),
                json.dumps(attack),
                now,
            ))


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def _extract_labels(items: List[Dict], key: str) -> str:
    """Return a comma-separated list of labels from a nested entity list."""
    if not items:
        return "Unknown"
    return ", ".join(
        item.get(key, {}).get("label", "Unknown") for item in items
    ) or "Unknown"


def _build_attack_url(attack_id: str) -> Optional[str]:
    """Build a deep-link URL that opens the specific attack card in Feedly."""
    if not attack_id:
        return None
    uuid_part = attack_id.split("/")[-1] if "/" in attack_id else attack_id
    state_b64 = base64.b64encode(json.dumps({"id": attack_id}).encode()).decode()
    state_param = urllib.parse.quote(f"cyberAttack:{state_b64}")
    return f"{DASHBOARD_URL}?search={uuid_part}&s={state_param}"


def build_teams_card(attack: Dict, change_type: str) -> Dict:
    """
    Build a Teams Adaptive Card payload for one cyber attack.

    The card uses the modern workflow webhook format:
      { "type": "message", "attachments": [ { Adaptive Card } ] }

    Compatible with Teams Incoming Webhooks (both legacy connector and
    the newer Power Automate / Workflows webhook).
    """
    title = attack.get("shortOverview", "No title available")
    victim = attack.get("victim", {}).get("label", "Unknown")
    threat_actors = _extract_labels(attack.get("threatActors", []), "entity")
    malware = _extract_labels(attack.get("malwareFamilies", []), "entity")
    attack_date = attack.get("attackDate", "Unknown")
    what_desc = attack.get("what", "No description available")
    so_what = attack.get("soWhat", "No impact description available")
    attack_url = _build_attack_url(attack.get("id", ""))

    # Colour the header bar: red for new, amber for updated
    header_color = "attention" if change_type == "new" else "warning"
    label = "NEW" if change_type == "new" else "UPDATED"

    body = [
        {
            "type": "TextBlock",
            "text": f"{label} Cyber Attack Alert",
            "weight": "Bolder",
            "size": "Medium",
            "color": header_color,
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": title,
            "weight": "Bolder",
            "size": "Default",
            "wrap": True,
        },
        {"type": "ColumnSet", "columns": [
            _fact_column("Victim", victim),
            _fact_column("Attack Date", attack_date),
        ]},
        {"type": "ColumnSet", "columns": [
            _fact_column("Threat Actor(s)", threat_actors),
            _fact_column("Malware", malware),
        ]},
        _section_block("What Happened", what_desc),
        _section_block("Impact (So What)", so_what),
    ]

    actions = []
    if attack_url:
        actions.append({
            "type": "Action.OpenUrl",
            "title": "View in Feedly",
            "url": attack_url,
        })
    actions.append({
        "type": "Action.OpenUrl",
        "title": "Open Dashboard",
        "url": DASHBOARD_URL,
    })

    adaptive_card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
        "actions": actions,
    }

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": adaptive_card,
            }
        ],
    }


def _fact_column(label: str, value: str) -> Dict:
    """Return a single-column block with a bold label above a value."""
    return {
        "type": "Column",
        "width": "stretch",
        "items": [
            {"type": "TextBlock", "text": label, "weight": "Bolder", "size": "Small", "wrap": True},
            {"type": "TextBlock", "text": value or "Unknown", "size": "Small", "wrap": True, "spacing": "None"},
        ],
    }


def _section_block(heading: str, text: str) -> Dict:
    """Return a labelled text section."""
    return {
        "type": "Container",
        "spacing": "Small",
        "items": [
            {"type": "TextBlock", "text": heading, "weight": "Bolder", "size": "Small", "wrap": True},
            {"type": "TextBlock", "text": text or "N/A", "size": "Small", "wrap": True, "spacing": "None"},
        ],
    }


def send_teams_notification(card_payload: Dict, webhook_url: str) -> bool:
    """POST an Adaptive Card payload to the Teams Incoming Webhook URL."""
    for attempt in range(MAX_RETRIES):
        try:
            response = requests.post(
                webhook_url,
                json=card_payload,
                headers={"Content-Type": "application/json"},
                timeout=30,
            )

            if response.status_code == 429:
                wait = int(response.headers.get("Retry-After", RETRY_DELAY * (attempt + 1)))
                logging.warning(f"Teams rate limited. Waiting {wait}s...")
                time.sleep(wait)
                continue

            if response.status_code not in (200, 202):
                logging.error(f"Teams webhook error {response.status_code}: {response.text}")
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY * (attempt + 1))
                    continue
                return False

            return True

        except requests.exceptions.RequestException as e:
            logging.error(f"Teams webhook request failed (attempt {attempt + 1}): {e}")
            if attempt < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY * (attempt + 1))
                continue
            return False

    return False


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    # Validate configuration
    if API_KEY == "APIKEYHERE":
        logging.error(
            "Feedly API key not set. "
            "Set FEEDLY_API_KEY in your environment or .env file."
        )
        sys.exit(1)

    if TEAMS_WEBHOOK_URL == "TEAMS_WEBHOOK_URL_HERE":
        logging.error(
            "Teams webhook URL not set. "
            "Set TEAMS_WEBHOOK_URL in your environment or .env file.\n"
            "To create a webhook: Teams channel > ... > Connectors > Incoming Webhook."
        )
        sys.exit(1)

    feedly = FeedlyClient(API_KEY)
    db = AttackDatabase()

    logging.info("Fetching cyber attacks from Feedly...")
    attacks = feedly.fetch_cyber_attacks(API_PAYLOAD)

    if not attacks:
        logging.info("No cyber attacks returned by the API.")
        return

    logging.info(f"Processing {len(attacks)} attack(s)...")
    new_count = updated_count = 0

    for attack in attacks:
        attack_id = attack.get("id", "")
        existing = db.get(attack_id)

        if existing is None:
            change_type = "new"
            new_count += 1
        elif existing != attack:
            change_type = "updated"
            updated_count += 1
        else:
            continue  # No changes — skip notification

        title = attack.get("shortOverview", attack_id)
        logging.info(f"  [{change_type.upper()}] {title}")

        card = build_teams_card(attack, change_type)
        success = send_teams_notification(card, TEAMS_WEBHOOK_URL)

        if success:
            logging.info(f"    Teams notification sent.")
            db.upsert(attack)
        else:
            logging.error(f"    Failed to send Teams notification — DB not updated.")

    logging.info(
        f"Done. {new_count} new, {updated_count} updated attack(s) notified."
    )


if __name__ == "__main__":
    main()
