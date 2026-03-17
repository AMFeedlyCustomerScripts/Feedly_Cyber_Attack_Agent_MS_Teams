# Feedly Cyber Attack Agent → Microsoft Teams Notifier

Monitors the [Feedly Cyber Attack Dashboard](https://feedly.com/i/dashboard/cyberAttack) and sends real-time Adaptive Card notifications to a Microsoft Teams channel whenever a new or updated cyber attack is detected.

---

## How It Works

1. **Fetches** cyber attacks from the Feedly Cyber Attack Agent API using a configurable filter payload (industry, actor, period, etc.).
2. **Compares** each result against a local SQLite database to identify new attacks and changes to existing ones.
3. **Posts** a rich Adaptive Card to your Teams channel via Incoming Webhook — colour-coded by alert type (red = new, amber = updated) with deep-link buttons back into Feedly.
4. **Persists** only after a successful notification, so no alert is silently lost.

---

## Prerequisites

- Python 3.8+
- A Feedly Enterprise account with API access
- A Microsoft Teams channel with an Incoming Webhook configured

---

## Setup

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure credentials

Copy `config.yaml` and fill in your values:

```bash
cp config.yaml config.yaml.bak   # optional backup
```

Open `config.yaml` and set:

| Key | Description |
|---|---|
| `feedly.api_key` | Your Feedly Enterprise API key |
| `teams.webhook_url` | The Teams Incoming Webhook URL (see below) |
| `feedly.api_config` | Filter payload — adjust industry, actor, period as needed |

Alternatively, set credentials as environment variables or in a `.env` file — these take priority over `config.yaml`:

```bash
# .env
FEEDLY_API_KEY=your_feedly_api_key
TEAMS_WEBHOOK_URL=https://your-org.webhook.office.com/webhookb2/...
```

### 3. Create a Teams Incoming Webhook

**Option A — Legacy Connector (classic Teams):**
1. Open the target channel > `...` > **Connectors**
2. Find **Incoming Webhook** > **Configure**
3. Name it (e.g. `Feedly Cyber Attacks`), click **Create**
4. Copy the webhook URL

**Option B — Workflows (new Teams):**
1. Open the target channel > `...` > **Workflows**
2. Search for **"Post to a channel when a webhook request is received"**
3. Follow the prompts and copy the generated webhook URL

Paste the URL into `config.yaml` under `teams.webhook_url` or set `TEAMS_WEBHOOK_URL` in your environment.

### 4. Run

```bash
python cadb_teams_notifier.py
```

---

## Scheduling

To run automatically, schedule the script with **cron** (macOS/Linux) or **Task Scheduler** (Windows).

**Example — run every hour via cron:**

```cron
0 * * * * /usr/bin/python3 /path/to/cadb_teams_notifier.py >> /path/to/cadb_teams.log 2>&1
```

---

## Customising the Filter

Edit `feedly.api_config` in `config.yaml` to adjust what attacks are monitored. Common filter fields:

| Field | Example value |
|---|---|
| `victimIndustry` | `nlp/f/topic/4077` |
| `victimCountry` | `nlp/f/entity/co:US` |
| `threatActor` | `nlp/f/entity/ta:apt28` |
| `malwareFamily` | `nlp/f/entity/mf:lockbit` |

Period options: `Last7Days`, `Last30Days`, `Last3Months`, `Last6Months`, `LastYear`

---

## Project Structure

```
Feedly CADB Teams/
├── cadb_teams_notifier.py   # Main script
├── config.yaml              # Configuration (credentials + query)
├── requirements.txt         # Python dependencies
├── .env.template            # Optional: environment variable template
└── README.md                # This file
```

`cyber_attacks.db` is created automatically on first run and should **not** be committed to source control.

---

## Security Notes

- **Never commit real credentials.** Keep `config.yaml` in your `.gitignore` if it contains API keys, or use the `.env` / environment variable approach instead.
- The `.env` file is already excluded by the `.gitignore` template below.

**Recommended `.gitignore` entries:**

```gitignore
.env
config.yaml
cyber_attacks.db
*.log
__pycache__/
```

---

## License

© 2025 Feedly, Inc. All rights reserved. See the script header for the full disclaimer.
