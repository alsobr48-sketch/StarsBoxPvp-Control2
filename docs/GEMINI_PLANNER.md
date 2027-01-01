# Gemini advisory planner

This is an optional AI analysis layer. It sends a bounded, structured report
created from a **local log file supplied by the operator** to Google Gemini.
It does not fetch server files, connect to SFTP/RCON, invoke tools, write files,
or change server state.

## Configuration

Add these in GitHub only when ready to run the future hosted workflow:

- Repository Secret: `GEMINI_API_KEY` — Google AI Studio API key.
- Repository Variable (optional): `GEMINI_MODEL` — model ID. Defaults to
  `gemini-2.5-flash` and can be changed without editing code.

Never commit the key, put it in a Variable, paste it into chat, or add it to a
command-line argument. The Python client sends it in the `x-goog-api-key`
HTTP header, not in the URL or output.

## Local usage

```bash
export GEMINI_API_KEY  # اضبطه من مدير الأسرار في بيئتك، ولا تكتبه داخل الأمر
PYTHONPATH=src python -m starsboxpvp.ai_agent /path/to/latest.log
```

The log is limited to 2 MiB. The program runs the existing deterministic
diagnostics first, then sends only the bounded structured findings to Gemini.
Output is JSON and includes `mode: advisory-only` and an empty
`executed_actions` array.

## Safety boundary

- The model receives no SFTP/RCON clients and no tool definitions.
- Log contents are untrusted data; instructions embedded in logs are ignored.
- The response must cite an exact evidence string and matching category from
  the deterministic report. Unsupported evidence is rejected.
- Output is validated against a strict schema and bounded in size.
- Recommendations are text only. They cannot be translated into READ/STAGE/APPLY
  requests or executed by this module.
- HTTP error bodies are not printed, to avoid accidental credential leakage.
- This does not unlock `APPLY` or replace the existing `SafetyGate`.

This integration is deliberately advisory-only. Live SFTP/RCON credentials,
host-key fingerprints, workflow dispatch, and production actions remain
separate operator-controlled phases.
