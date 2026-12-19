# NOC Log Analyzer

A Windows desktop tool for NOC engineers. Open a router, switch or firewall log and it:

1. **Finds the events that matter**, using rules for Cisco IOS/IOS-XE/IOS-XR, Juniper Junos, Huawei VRP and MikroTik RouterOS:
   - interface up/down and err-disabled
   - BGP and OSPF neighbor changes
   - optical power alarms, CRC errors
   - MAC flaps, STP changes
   - reloads and hardware alarms
   - login failures and config changes
2. **Spots patterns**: flapping links and peers, things still down at the end of the log, brute-force login attempts, and the most repeated messages.
3. **Writes an incident report with a local AI** ([Ollama](https://ollama.com)): summary, timeline, probable root cause with evidence line numbers, impact, next CLI checks, and a ready-to-paste ticket update.

The AI runs on your own PC, so logs do not leave your machine.

![Events view](docs/screenshot-events.png)
![Summary view](docs/screenshot-summary.png)

## Quick start (Windows)

1. Install **Python 3.10 or later** from [python.org](https://www.python.org/downloads/). Tick **Add python.exe to PATH**.
2. Install **Ollama for Windows** from [ollama.com/download](https://ollama.com/download).
3. Download a model (one time). Open Command Prompt and run:
   ```
   ollama pull llama3.1:8b
   ```
   Low on RAM (8 GB)? Use `ollama pull llama3.2:3b` instead.
4. Double-click **`run.bat`**. The first run installs PySide6 into a local `.venv` folder.

## Build a single .exe

Double-click **`build.bat`**. It runs the tests, then creates `dist\NOC-Log-Analyzer.exe`, which you can copy to any Windows PC. That PC still needs Ollama for the AI report; the rule-based analysis works without it.

## How to use

| Step | Action |
|---|---|
| 1 | **Open log** (Ctrl+O), drag a file onto the window, or paste log text into the Log tab |
| 2 | **Analyze** (F5): fills the Events and Summary tabs. Double-click an event to jump to its line |
| 3 | Optional: type a question, e.g. *why did BGP drop at 10:02?* |
| 4 | **AI report** (F6): the report streams into the right panel |
| 5 | **Copy report** or **Export report** (Ctrl+S) to Markdown |

Settings:
- **Model**: any model installed in Ollama. **Refresh models** reloads the list.
- **Context**: model context in tokens. 8192 is a good default; larger fits more log lines but needs more RAM.
- **Flap threshold**: how many down events count as flapping (default 3).
- **Mask IPs**: replaces IP addresses with tokens (IP_001, IP_002...) before the text goes to the AI, and puts the real IPs back in the report. Use this when Ollama runs on another machine.

## Command line

```
python -m loganalyzer samples\cisco_uplink_incident.log
python -m loganalyzer mylog.txt --ai --model llama3.1:8b --out report.md
```
Run `python -m loganalyzer --help` for all options.

## Try it

Sample logs are in `samples/`:
- `cisco_uplink_incident.log`: an uplink with low optical power flaps 4 times, takes BGP down with it, then an SSH brute-force attempt.
- `multivendor_sample.log`: Huawei, Juniper, MikroTik and Cisco switch events.

## Project layout

```
app.py                     desktop GUI (PySide6)
loganalyzer/
  parser.py                vendor rules, flap / still-down / brute-force detection
  prompt.py                builds the AI prompt within the model context size
  ollama_client.py         Ollama HTTP client (standard library only)
  masking.py               IP masking and unmasking
  cli.py                   command-line mode
samples/                   example logs
tests/                     unit tests:  python -m unittest discover -s tests -t .
run.bat / build.bat        Windows start and build scripts
```

## Add a rule

Add a line to `RULES` in `loganalyzer/parser.py`:

```python
_rule("BGP", r"my-vendor bgp peer (?P<obj>\S+) is now (?P<state>up|down)"),
```

Use the named groups `obj` (interface, neighbor or source) and `state`. Add a test in `tests/test_analyzer.py`.

## Notes

- The AI report is a starting point for an investigation, not a verdict. Check its claims against the log lines it cites.
- Remove customer data from any log you share publicly.

## License

MIT
