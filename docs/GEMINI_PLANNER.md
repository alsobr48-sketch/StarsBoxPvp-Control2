# Gemini advisory planner

This file documents the **local advisory planner** in `src/starsboxpvp/ai_agent.py`.
It sends a bounded, structured report created from a local log file supplied by the
operator to Google Gemini. It does not fetch server files, connect to SFTP/RCON,
invoke tools, write files, or change server state. The separate hosted read-only
Function Calling agent is documented below.

## Configuration

For the local planner, provide the API key through the local environment. The same `GEMINI_MODEL` selection is also used by the hosted read-only agent in GitHub Actions:

- Repository Secret: `GEMINI_API_KEY` — Google AI Studio API key.
- Repository Variable (optional): `GEMINI_MODEL` — model ID. Defaults to
  `gemini-3.8-flash` and can be changed without editing code.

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

This local planner remains advisory-only. It is separate from the hosted read-only Function Calling mode described below.


## Separate read-only function-calling mode

The optional hosted assistant is implemented separately in `src/starsboxpvp/gemini_tools.py`.
It can call only the read-only functions advertised by `ReadOnlyToolRouter`:

- server status, online players, TPS, version, and loaded plugins (RCON);
- a combined `diagnose_server` function that gathers player count only, TPS, Paper/Minecraft version, and loaded plugins in one bounded RCON call sequence.
- The combined function returns its sanitized server results immediately; it does not make a second Gemini request just to reformat them, avoiding a second provider timeout.
- redacted latest-log diagnostics, plugin JAR listing, and allowlisted text/config reads (SFTP).

Every function request is validated by the router and `SafetyGate`. Unknown function names,
unexpected arguments, unsupported file types, and write-like requests are rejected. The
agent has no shell, arbitrary RCON, SFTP write, STAGE, or APPLY function. Tool rounds and
the number of calls are bounded. API credentials are read from `GEMINI_API_KEY` and sent
in the `x-goog-api-key` header.

To use the hosted read-only mode, `GEMINI_API_KEY` must be a repository Secret and at least one server service must be configured. It can be launched manually with `ai.ask`; ChatGPT can also start the dedicated read-only diagnostic by updating `.github/trigger-gemini-readonly.txt`. A successful live RCON diagnostic was recorded on 1 January 2027. SFTP production access remains unverified.


## اقتراحات StarsAgent الإدارية — proposal-only

أضيفت الدالة `propose_server_action` إلى Gemini Function Calling. وهي تنشئ اقتراحًا فقط عبر `action_proposals.py`، ولا تستخدم RCON أو SFTP لإحداث تغيير.

قائمة الإجراءات محدودة إلى: `broadcast`, `set_difficulty`, `set_weather`, `set_time`, `set_gamerule`, `whitelist_add`, `whitelist_remove`. تُفحص الحقول والقيم وتُرفض أوامر `stop/restart/reload/ban/kick/op/deop` وأي نص RCON حر.

يتضمن الاقتراح معاينة الأمر ورقم `SAP-...` وبصمة SHA-256 ووقت انتهاء بعد 30 دقيقة. يعود دائمًا `executed=false` و`execution_status=not_executed`. التحقق من البصمة والوقت لا ينفذ الإجراء ولا يفتح APPLY؛ يجب بناء مسار تنفيذ مستقل وموافقة بشرية منفصلة. انظر [AGENT_MANAGEMENT.md](AGENT_MANAGEMENT.md).
