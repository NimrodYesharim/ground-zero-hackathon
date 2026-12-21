# Splunk setup: what Tal needs to do

About 10 minutes, on the demo Mac. You don't need to register or create an account.

## Why there's no registration

The demo runs the **Splunk Enterprise trial** from the Docker image `splunk/splunk:10.2`, which is already pulled on the Mac (8.19 GB). There's no splunk.com account and no licence key. Splunk's terms are accepted when the container starts with its two acceptance settings filled in. Don't ask for a developer licence: approval can take days, and the trial covers a demo this size.

## Steps

### 1. Read the terms and decide

Read **Splunk's General Terms**. They're linked from the image's page on Docker Hub: <https://hub.docker.com/r/splunk/splunk>. Filling in the acceptance settings below accepts them for the team, so do it only if you agree.

Tell Nimi you're the one accepting. The repo rules currently say Nimi does this step.

### 2. Create `.env`

In the repo folder on the Mac:

```
cp .env.example .env
```

`.env` is in `.gitignore` and must never be committed.

### 3. Fill in the four Splunk values

Open `.env` in an editor and fill in:

| Name | What goes in it |
|---|---|
| `SPLUNK_START_ARGS` | The first acceptance value, as given on the Docker Hub page |
| `SPLUNK_GENERAL_TERMS` | The second acceptance value, as given on the Docker Hub page |
| `SPLUNK_PASSWORD` | An admin password you choose, **8 characters or more** |
| `SPLUNK_HEC_TOKEN` | A UUID. Run `uuidgen` in Terminal and paste its output |

Claude won't write, suggest or read these values. That's a hard rule of the build, so this has to be done by a person.

### 4. Keep the values private

- Type them straight into `.env` on the Mac.
- Don't send them on Slack, WhatsApp or email, and don't paste them into Claude.
- Don't set them as system environment variables.
- Keep the password somewhere safe for yourself: you'll need it to log in to Splunk's web page at <http://127.0.0.1:8000> (user `admin`).

### 5. Check Docker Desktop's settings

In Docker Desktop, open **Settings**, then **Resources**:

- **Memory: 8 GB or more.** Splunk alone needs several GB.
- **Rosetta: on** (under Settings, then General, "Use Rosetta for x86_64/amd64 emulation"). The Splunk image is amd64-only and runs under emulation on this Mac.

### 6. Tell the builder "done"

Just "done", without the values. At the next health check, the builder confirms that all four values are filled in, without reading them, and starts Splunk. On the first start, Splunk takes a few minutes to set itself up.

## If you skip this or run out of time

Nothing breaks. Splunk stays off, the health check says why, and the Hunter searches the stored logs instead and says so on the page. The demo then runs without the Splunk part.
