cvebot
=========

[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/akerl/cvebot/build.yml?branch=main)](https://github.com/akerl/cvebot/actions)
[![GitHub release](https://img.shields.io/github/release/akerl/cvebot.svg)](https://github.com/akerl/cvebot/releases)
[![License](https://img.shields.io/github/license/akerl/cvebot)](https://github.com/akerl/cvebot/blob/main/LICENSE)

cvebot posts CVE changes from the [NVD change history API](https://nvd.nist.gov/developers/vulnerabilities) to a Slack channel

## Usage

### Setup

You'll need to:

* Create a [Slack App](https://api.slack.com/apps?new_app=1), grant it the `chat:write` bot scope, install it to your workspace, and invite it to the channel.
* Optionally, [request an NVD API key](https://nvd.nist.gov/developers/request-an-api-key) for higher rate limits.
* Create a configuration file, `~/.config/cvebot/config.yml`, as below.

```yaml
slack:
  bot_token: xoxb-BLAH
  channel: C04GDJLJASD
nvd:
  api_key: KEY # optional
```

### Running

Create a cronjob (`crontab -e`) to call `cvebot` every 5 mins (or longer):

```
*/5 * * * * /usr/local/bin/cvebot update >/dev/null 2>&1
```
(this assumes you've copied `cvebot` to `/usr/local/bin/cvebot`)

Use `cvebot update --noop --verbose` to print new changes without posting them or updating the stamp.

Each change is posted as its own message. NVD can publish well over a thousand changes per day, so use a dedicated channel. If an update is still posting when the next one starts, the new one exits with an error and leaves the first to finish.

### State

The timestamp of the last change posted is stored in `~/.config/cvebot/stamp.yml`, along with the IDs of the changes posted from that exact timestamp. The next update starts from there.

The first run only records the current time, so that it doesn't post old changes. To start from an earlier point, create the stamp file yourself:

```yaml
last_change: "2026-12-18T00:00:00Z"
```

## Installation

```
go install github.com/akerl/cvebot@latest
```

## License

cvebot is released under the MIT License. See the bundled LICENSE file for details.
