# ADR 0001: Publish status as a badge, not cross-repository commits

- **Status:** Accepted
- **Date:** 2026-09-29

## Context

The workflow started in my GitHub profile repository (`jackson-asmith/jackson-asmith`), where it rewrote a status table inside the profile README. Living there made it look like a configuration file rather than a project, and it mixed a scheduled job's history with profile content.

Moving it into its own repository raised one question: how does the status still reach the profile README?

A workflow's default `GITHUB_TOKEN` can only write to the repository it runs in. Writing to another repository needs a separate credential.

## Options considered

1. **Commit to the profile repository.** Store a fine-grained personal access token or a GitHub App key as a secret, and have the workflow commit the table into the profile README, as it did before the move.
2. **Publish status here and display a badge there.** The workflow writes `status.json` in this repository. The profile README shows a shields.io endpoint badge that reads it.
3. **Drop the status from the profile.** Link to this repository and show nothing live.

## Decision

Option 2: publish `status.json` here and display it as a badge.

## Consequences

- **No cross-repository credential.** Option 1 would mean a long-lived secret that can write to another repository, used by a job that runs unattended four times a day. A leaked or misused token could rewrite my profile. The job's permissions stay limited to this repository: `contents: write` for its own files and `actions: write` for the schedule keepalive.
- **Less detail on the profile.** The badge shows the score and DMARC policy (`3/3 · p=reject`), not the full table. The full table lives in this README, one click away.
- **Badge freshness depends on caching.** shields.io and raw.githubusercontent.com both cache responses for a few minutes. That's fine for records that change rarely and are checked every six hours.
- **Same change detection.** `status.json` has no timestamp, so it changes only when the records do, and it follows the same rules as the table: a run with any resolver error publishes nothing.
