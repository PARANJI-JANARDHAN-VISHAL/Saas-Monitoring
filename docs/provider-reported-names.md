# Provider-reported names

Live Activity displays a provider name with a `reported` label when an event has an attributable provider actor. An explicit monitoring identity mapping remains available when no provider name is present. A reported name alone does not verify the person's monitoring account or authorize actions.

## Slack

Set `SLACK_BOT_TOKEN` in the backend environment to a bot token for the monitored workspace with the `users:read` scope. Install or reauthorize the Slack app after adding the scope. Store the token in Render's secret environment settings. The incoming webhook URL and signing secret cannot substitute for this token. The lookup is bounded and falls back to an unverified actor if Slack cannot return a matching workspace member.

## Google Drive

Enable the Google People API in the OAuth client's Google Cloud project. The collector uses its existing delegated access token to request public profile names for Drive Activity `knownUser` identifiers. Google may withhold names according to visibility and authorization. Workspace directory access requires separate administrative authorization and is not requested by this application.

## Microsoft OneDrive and SharePoint

The Graph delta collector uses `lastModifiedBy.user.displayName` when Graph returns it alongside a user ID. Delta records can omit the actor or represent the latest state of a file. Such records remain unverified when the actor or name is absent. Existing records are not retroactively populated with names.

After configuration, make a new test edit in the provider and wait for the next collection cycle. Check Live Activity for the provider label and the resource. Use an explicit provider identity mapping if a verified monitoring user is required.
