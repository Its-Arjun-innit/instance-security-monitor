# Instance security monitor

A small version of what Oracle Cloud Guard Instance Security does: watch machines for suspicious activity and raise alerts.

```
agent ──report──▶ API ──▶ PostgreSQL ◀── detector
                   ▲       (reports table is the queue)
               dashboard
```

| Part | What it does |
|---|---|
| `agent/` | Runs on each machine. Every 60 seconds it reports listening TCP ports, processes and recent failed logins. Windows and Linux. |
| `api/` | Spring Boot. Authenticates agents, validates and stores reports, and serves the dashboard. Owns the database schema. |
| `detector/` | Separate Spring Boot service. Takes new reports from the queue and applies the rules. |
| `dashboard/` | React. Lists alerts by severity, resolves them and manages machines. |

## Rules

| Rule | Fires when | Severity |
|---|---|---|
| Unexpected open port | A port reachable from outside isn't on the machine's expected list | High, or Low from 49152 up |
| Failed logins | 5 or more within any 60 seconds | High |
| Suspicious process | A process name is on the list in `detector/src/main/resources/application.yml` | Critical |

- **A machine's first report sets its expected ports.** Check the list in the dashboard: anything already open at that moment, good or bad, is accepted.
- **A resolved alert stays resolved while the same thing continues.** If a port closes and opens again, that is a new alert.

## Setup

You need Java 25, Node 22.12 or newer, and PostgreSQL. Maven is downloaded by the wrapper.

**1. Create the database.** This asks for your `postgres` password, and for a new password for the `monitor` user.

```powershell
& "C:\Program Files\PostgreSQL\17\bin\psql.exe" -U postgres -f db/setup.sql
```

**2. Build.** The dashboard goes first because the API's jar includes it.

```powershell
npm --prefix dashboard ci
```

```powershell
npm --prefix dashboard run build
```

```powershell
.\mvnw.cmd verify
```

**3. Start the API.** It won't start without both passwords.

```powershell
$env:MONITOR_DB_PASSWORD = "the monitor user's password"
$env:MONITOR_ADMIN_PASSWORD = "a password you choose for the dashboard"
java -jar api/target/api.jar
```

**4. Start the detector** in a second terminal. The API must have started once first, because it creates the tables.

```powershell
$env:MONITOR_DB_PASSWORD = "the monitor user's password"
java -jar detector/target/detector.jar
```

**5. Add a machine.** Open <http://localhost:8080>, sign in as `admin`, add a machine and copy its token.

**6. Start the agent** in a third terminal. Run that terminal as administrator, or failed logins can't be read.

```powershell
$env:MONITOR_TOKEN = "the token you copied"
java -jar agent/target/agent.jar
```

## Try it

**Unexpected port.** Wait for the first report, then open a port. An alert appears within a minute. Windows may ask about firewall access; the alert appears whatever you answer.

```powershell
$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 4444); $l.Start(); Read-Host "Port 4444 is open. Press Enter to close it"; $l.Stop()
```

**Failed logins.** Run this five times within a minute and type any password. The account doesn't exist, so nothing gets locked out.

```powershell
runas /user:nosuchuser cmd
```

If no alert appears, check in an administrator terminal that Windows records failed logons. The Logon line should include "Failure".

```powershell
auditpol /get /subcategory:"Logon"
```

## Settings

All are environment variables.

| Variable | Used by | Default |
|---|---|---|
| `MONITOR_DB_URL` | API, detector | `jdbc:postgresql://localhost:5432/monitor` |
| `MONITOR_DB_USER` | API, detector | `monitor` |
| `MONITOR_DB_PASSWORD` | API, detector | none, required |
| `MONITOR_ADMIN_USER` | API | `admin` |
| `MONITOR_ADMIN_PASSWORD` | API | none, required |
| `MONITOR_BIND` | API | `127.0.0.1` |
| `MONITOR_URL` | agent | `http://localhost:8080` |
| `MONITOR_TOKEN` | agent | none, required |
| `MONITOR_INTERVAL_SECONDS` | agent | `60` |

## Watching other machines

By default the API only answers on its own machine. To accept agents from others it needs HTTPS: an agent refuses to send its token over plain HTTP to another machine. Set these before starting the API:

```powershell
$env:MONITOR_BIND = "0.0.0.0"
$env:SERVER_SSL_CERTIFICATE = "file:C:/path/to/certificate.pem"
$env:SERVER_SSL_CERTIFICATEPRIVATEKEY = "file:C:/path/to/key.pem"
$env:SERVER_SERVLET_SESSION_COOKIE_SECURE = "true"
```

Then set `MONITOR_URL` to the `https://` address on each machine. On Linux, run the agent as root, or as a user in the `systemd-journal` group.

## Security choices

- Agent tokens are 256 random bits. Only a SHA-256 hash is stored, and a token can be replaced from the dashboard.
- An agent token can't open the dashboard, and a dashboard login can't submit reports.
- Process command lines are never sent, because they often contain passwords.
- Login names are chosen by attackers. The agent cleans them, and its SSH log parser isn't fooled by names written to look like another address.
- What an agent can't read is shown in the dashboard instead of looking like "nothing found".

## Known limits

- An attacker with administrator rights on a machine can stop or fake its agent. The dashboard shows when a machine stops reporting, but raises no alert.
- TCP only, no UDP.
- Each report covers the last 10 minutes of failed logins, so events from a longer API outage are lost.
- The dashboard login has no limit on password attempts. Add one before exposing it to a network.
- The suspicious process rule matches names only, so a renamed program gets past it.
- Handled reports and login events are deleted after 7 days. Alerts are kept.

## Development

`npm --prefix dashboard run dev` serves the dashboard with live reload and passes API calls to port 8080. `.\mvnw.cmd verify` runs all Java tests; they start their own PostgreSQL, so none has to be running.
