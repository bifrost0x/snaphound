# Notifications

Channels are set up in the guided setup or under *Protection → Messages to you*. Adding one sends a test message right
away. "Accepted" means that the service took the message; only you can see whether it arrived, so Snaphound asks. Until
somebody has confirmed it, *Messages to you* does not count as on. A channel whose address or credentials change has to be
confirmed again.

While backups are connected and no channel is set up, or messages do not get through, every page says so to administrators.

A message about a machine leads to its page when Snaphound knows its own address. The setup offers the one you use at that
moment; *Where a tap on a message leads* changes it, and `SNAPHOUND_PUBLIC_URL` sets it for good. Times are in the time
zone of the server. If that has none, as a container without `TZ`, they are in the one of the browser that set up the
channel.

| Event | Severity |
| --- | --- |
| Malware or an indicator from a hash list | critical |
| Signs of encryption | high |
| A canary file changed or is gone | critical |
| Many files disappeared | high, critical from 90 % |
| The last clean backup of a machine with a finding will soon be deleted | critical |
| No new backup when one was due | high |
| A machine on the list of those that should have a backup has none | high |
| Source cannot be read | high |
| Snapshot could not be scanned completely | high |
| Snapshot is incomplete because files in it could not be read | high |
| Read test found files that are damaged or cannot be read | high |
| The backup server's own check found damaged data in a backup | high |
| A backup has another owner or key than the one before it, or lost its encryption | high |
| Backups wait for the check of the backup server for more than two weeks | high |
| A task failed on the backup server | high |
| A database dump or database file in a backup was cut short or is damaged | high |
| The storage of a source is nearly full or will be within two weeks | high |
| The newest backup of a machine is less than half the usual size | high |
| The newest backup of a machine is more than twice the usual size | medium |
| Regular report, on Monday or the first of the month at 08:00 server time | sent whatever the severity |

A message that is refused is tried again with growing pauses. The overview shows when a channel does not get through.

## If Snaphound itself stops

A Snaphound that does not run sends no messages, and that looks like a quiet week. Under *Protection → Snaphound itself*
enter the address of a monitor that expects a regular signal: a monitor of the type *Push* in Uptime Kuma, or a check at
a service such as Healthchecks. Set it to 5 minutes with some grace time, and run it on another machine.

Snaphound calls this address every 5 minutes with an empty GET request. It stops when the search for backups hangs, a
configured signature engine cannot be used, messages have not been getting through for more than an hour, a backup has waited
for its scan for more than a day although the schedule allows scans, a pause without an end has lasted for seven days, or
its database cannot be written. The address is stored encrypted and not shown
again. Without an address nothing is sent.

## ntfy

Enter the address of the topic, for example `https://ntfy.example.com/backups`, and an access token if the topic is
protected. Subscribe to the same topic in the app. On the public server anyone who knows the name of a topic can read it;
**Make up a topic on ntfy.sh** fills in one that nobody can guess.

## Gotify

Create an application under Apps and enter the server's address and the token of the application. Critical alerts have
priority 10, high ones 8.

## Telegram

1. Write to [@BotFather](https://t.me/BotFather), send `/newbot` and copy the token.
2. Open the new bot and send it a message, or add it to a group and write there. A bot cannot write first.
3. Enter the token in Snaphound, press **Find my chat** and pick the chat.

The lookup does not work while another program receives the bot's messages. Use a bot of its own for Snaphound.

## WhatsApp

WhatsApp has no simple way to send a message to yourself. There are two options.

**Meta Cloud API** is the official one. It needs an app at [developers.facebook.com](https://developers.facebook.com)
with WhatsApp, a permanent access token and an approved template, because WhatsApp allows nothing else outside a
conversation. Create a template of the category Utility with this body:

```
Snaphound reports: {{1}}. Details: {{2}}. Check your backups.
```

Enter its name and language in Snaphound. Meta may charge for messages. If the name `graph.facebook.com` cannot be
resolved, a DNS filter such as Pi-hole or AdGuard Home probably blocks it.

**WAHA** is a gateway you run yourself and link to a WhatsApp account with a QR code. It is not made by WhatsApp, and
WhatsApp may block accounts that are used this way. Do not link your main number. Enter the address of the server, its
API key and the recipient.

## Webhook and e-mail

A webhook receives the event as JSON; [configuration.md](configuration.md#api) describes the signature. E-mail needs
an SMTP server with STARTTLS or TLS if it asks for a password.

## Syslog

For a SIEM or a log server. Add a channel of the kind *Syslog* with the server, the port and the protocol: `udp`
(port 514 unless you say otherwise), `tcp` (514) or `tls` (6514, the certificate of the server has to be valid). Each
event is one message of RFC 5424 from the program `snaphound` in the facility `local0`, with the kind of the event as
message ID and the event as JSON in the text, the same JSON a webhook receives:

```
<130>1 2026-01-31T22:00:00.000Z backup01 snaphound - verdict - {"type":"verdict","severity":"critical","title":"Malware found in a backup of web01", …}
```

The severities critical, high, medium, low and info arrive as critical, error, warning, notice and informational. Set
the lowest severity of the channel to what the SIEM should see. UDP and TCP are not encrypted, and UDP does not tell
whether a message arrived, so a failed delivery shows only with TCP or TLS. Over UDP an event that would not fit into
one datagram goes without its list of reasons.
