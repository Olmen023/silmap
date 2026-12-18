# Security policy

silmap parses traffic that an attacker on the segment controls, and it is
used during authorized security engagements, so security reports are
welcome.

## Supported versions

silmap is pre-1.0. Only the latest minor release gets security fixes; an
older release is fixed by upgrading.

| Version | Supported |
| ------- | --------- |
| 0.2.x   | yes       |
| < 0.2   | no        |

## Reporting a vulnerability

Report it privately through GitHub's **private vulnerability reporting**:
open the repository's **Security** tab and choose **Report a vulnerability**.
The report stays private between you and the maintainers unless they
publish an advisory for it.

Please do not open a public issue, pull request or discussion for a
vulnerability, and do not include real capture data from networks you are
not authorized to share. A minimal synthetic pcap or a byte string that
reproduces the problem is the most useful attachment.

A useful report says:

- the silmap version (`silmap -version`) and the platform;
- what an attacker on the segment can do (for example, crash the sensor,
  attribute traffic to the wrong host, get data outside the ROE into the
  report, or make silmap send packets);
- the smallest input that shows it, and the command line used.

You will get an acknowledgement, and you are credited in the published
advisory unless you prefer otherwise.

## Scope

In scope, among others:

- a crafted frame that crashes or hangs the sensor, or exhausts its memory;
- data from outside the Rules of Engagement (another network, an
  unauthorized interface) that reaches the report, the database or the
  graph export;
- any packet sent while the optional active sweep is off, or outside what
  the ROE allows when it is on;
- a way to skip or weaken the ROE check or the audit log;
- injection into any report format (terminal escapes in the text output,
  Markdown, CSV, JSON, GraphML).

## Authorized use

silmap is for authorized engagements only. It refuses to capture without a
valid, unexpired Rules of Engagement file that pins it to specific
interfaces and in-scope networks, and it records every capture session in an
append-only audit log. Test against your own lab or synthetic captures; a
report must not require capturing traffic you are not authorized to capture.
