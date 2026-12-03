# Email Alignment Checker

[![Mail alignment](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/jackson-asmith/email-alignment-checker/main/status.json)](https://github.com/jackson-asmith/email-alignment-checker/actions/workflows/check-mail-alignment.yml)

A scheduled GitHub Actions workflow that checks the mail authentication records for `jacksonasmith.com` (MX, SPF, DMARC, and common DKIM selectors) every six hours, and publishes the result only when something actually changes.

The design decisions, and the three iterations it took to make it quiet and honest, are in the [case study](https://jacksonasmith.com/projects/email-alignment-checker/).

## Current status

<!-- DNS_STATUS_START -->
| Record | Status | Value |
|--------|--------|-------|
| MX | ✅ | `aspmx.l.google.com.` |
| SPF | ✅ | `~all` |
| DMARC | ✅ | `p=reject` |
| DKIM | ✅ | `google` |

*Last changed: 2026-06-12 15:13 UTC • Score: 3/3 (DKIM informational).*
<!-- DNS_STATUS_END -->

## How it works

The checks live in [`scripts/check_mail_auth.py`](scripts/check_mail_auth.py), which uses only Python's standard library and `dig`. The workflow runs it and handles publishing.

1. **Query.** Each record is looked up with a timeout and bounded retries. Only `NOERROR` and `NXDOMAIN` count as answers. A timeout, `SERVFAIL` or other resolver failure is recorded as an error, not as a missing record, and that includes DKIM lookups.
2. **Score.** MX, SPF, and DMARC each count toward a score out of 3:
   - **MX** passes when there's a mail server; a null MX (`0 .`) fails.
   - **SPF** passes with `-all`, `~all` or a `redirect=`. `?all` and `+all` fail, because they let anyone send, and so do two or more SPF records. The check follows every `include:` and `redirect=` and counts DNS lookups. More than 10 fails, as receivers treat that as a permanent error, and so does an include loop or an include of a domain without an SPF record.
   - **DMARC** passes only at `p=reject` covering all mail and all subdomains. `pct` below 100, a weaker policy for subdomains (`sp=`) or for subdomains that don't exist (`np=`), or `p=quarantine`/`p=none` is a warning, and two or more records fail.
   - **DKIM** is informational, because selectors can't be discovered from DNS alone.
3. **Compare.** Only the record rows are compared with what's already published, so a new timestamp alone never causes a commit.
4. **Publish.** When records change, the workflow updates the table above and `status.json`, which drives the badge. If any query failed, it publishes nothing that run.
5. **Fail loudly.** If the score drops below the published one, the run publishes the new status and then fails, so GitHub emails the repository owner.
6. **Stay alive.** GitHub disables scheduled workflows after 60 days without repository activity. Because this one is designed to go quiet, each run re-enables its own schedule through the Actions API instead of making keepalive commits.

## Use it for your own domain

1. Fork this repository.
2. In the fork, go to **Settings → Secrets and variables → Actions → Variables** and add `MAIL_DOMAIN` with your domain, for example `example.com`. Optionally add `DKIM_SELECTORS` as a comma-separated list. If it's not set, the defaults are `default, google, google2, k1, dkim, mail, selector1, selector2`.
3. GitHub turns off scheduled workflows in new forks. Enable them in the **Actions** tab.
4. Run **Check Mail Alignment** once from the Actions tab. The first run replaces the table and `status.json` with your domain's results. If your score is lower than the one it replaces, that first run reports a regression and fails; later runs compare against your own results.
5. Point the badge URL below at your fork.

To run the check locally:

```bash
python3 scripts/check_mail_auth.py --domain example.com --out-dir /tmp
```

Tests: `python3 -m unittest discover -s tests`.

## The badge

`status.json` follows the [shields.io endpoint badge](https://shields.io/badges/endpoint-badge) format. Any page can show the current status with:

```markdown
[![Mail alignment](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/jackson-asmith/email-alignment-checker/main/status.json)](https://github.com/jackson-asmith/email-alignment-checker)
```

This is how the status appears on my GitHub profile without this workflow needing write access to any other repository. See [ADR 0001](docs/adr/0001-publish-status-as-a-badge.md).

## History

This workflow started in my profile repository, where it wrote the table straight into the profile README. It moved here in September 2026; the commit history for the workflow file came with it.

## License

MIT
