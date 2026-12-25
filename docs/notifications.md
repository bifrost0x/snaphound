# Notifications

Channels are set up under *Protection → Messages to you*. Adding one sends a test message right away. "Accepted" means that
the service took the message; only your phone can tell whether it arrived.

| Event | Severity |
| --- | --- |
| Malware or an indicator from a hash list | critical |
| Signs of encryption | high |
| No new backup when one was due | high |
| Source cannot be read | high |
| Snapshot could not be scanned completely | high |
| Snapshot is incomplete because files in it could not be read | high |
| Read test found files that are damaged or cannot be read | high |
| Regular report, on Monday or the first of the month at 08:00 server time | sent whatever the severity |

A message that is refused is tried again with growing pauses. The overview shows when a channel does not get through.

## ntfy

Enter the address of the topic, for example `https://ntfy.example.com/backups`, and an access token if the topic is
protected. On the public server anyone who knows the name of a topic can read it.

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
