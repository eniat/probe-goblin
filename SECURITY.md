# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade with `pipx upgrade probegoblin` before reporting.

## Reporting a vulnerability in ProbeGoblin

- Please report privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**. Do not open a public issue for a vulnerability.
- Include the version (`probegoblin --version`), what you ran, what happened and what you expected.
- Examples of what counts: ProbeGoblin sending something other than `GET`, `HEAD` or `OPTIONS`, requesting another host than the documented exceptions, an unescaped value in the HTML report, a supplied cookie or header value appearing unmasked in any output, or a command in a reproduce step that is not safe to run as is.
- You will get an acknowledgement within 7 days and a fix or a decision within 30 days.

## Findings about other systems

ProbeGoblin reports on the targets you scan. Those findings belong to the owner of the target, not to this project: report them to that owner, under the terms of your authorisation.

## Authorised use

Run ProbeGoblin only against systems you own or have written permission to test.
