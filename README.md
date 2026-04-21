# Spam Check Preflight

This folder now contains a small rule-based preflight checker for outgoing email.

## Files

- `rule.txt` - your human-readable anti-spam rules
- `spam-word-list.txt` - spam phrases used by the checker
- `spam_preflight.py` - CLI tool that scores an email and prints warnings
- `index.html` - compose-style UI that runs the preflight check in the browser
- `serve_ui.py` - local server for the UI
- `api.py` - FastAPI backend used by the UI and Telegram bot
- `bot.py` - Telegram bot that opens the web app and scores chat messages

## Quick start

```bash
python spam_preflight.py --subject "Your weekly update" --body-file message.txt --sender you@yourdomain.com --spf pass --dkim pass --dmarc pass
```

## Open the UI

```bash
python serve_ui.py
```

That opens a browser window with a compose-like form. Fill in the fields, then click `Send` to see the risk score and warnings.

## Telegram bot

1. Create a bot with `@BotFather`.
2. Put your token in a `.env` file:

```env
TELEGRAM_BOT_TOKEN=your-token-here
WEBAPP_URL=https://your-public-https-url/
```

3. Start the API/UI server:

```bash
python serve_ui.py
```

4. In another terminal, start the bot:

```bash
python bot.py
```

The bot supports two flows:

- send it a normal message for a quick score
- tap `Open Spam Checker` to use the full compose UI

For local development, expose the UI with an HTTPS tunnel such as `ngrok` and put that URL in `WEBAPP_URL`.

## Common options

- `--subject` - email subject
- `--body` or `--body-file` - message content
- `--sender` - sender email address
- `--recipient` - recipient email address
- `--attachments` - comma-separated attachment names
- `--spf`, `--dkim`, `--dmarc` - authentication status
- `--html` - mark the body as HTML
- `--json` - return machine-readable output

The UI uses the same `rule.txt` and `spam-word-list.txt` files as the CLI.

## Example JSON output

```bash
python spam_preflight.py --subject "Test offer" --body-file message.txt --json
```

The tool reports:

- a risk score from `0` to `100`
- a risk level: `low`, `medium`, or `high`
- the specific warnings that triggered

## Notes

This is a preflight warning system, not a guarantee that a message will reach the inbox. Sender reputation, authentication, and recipient engagement still matter a lot.
