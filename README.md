# ANY.RUN Sandbox for Microsoft Defender for Office 365

The connector analyzes emails, attachments, and links from Microsoft Defender for Office 365 (MDO) alerts in ANY.RUN Sandbox.

## Installation

Use a fresh deployment for version **0.7.40**. Create a new connector instance with its own storage. This build does not migrate state from earlier pilots. Avoid running two instances against the same alerts because they cannot share their task history.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2FcreateUiDefinition.json)

The button loads the [deployment wizard](azure-app/createUiDefinition.json), [ARM template](azure-app/azuredeploy.json) and [Function package](azure-app/artifacts/ANYRUN-Sandbox-MDO-FA.zip) from the public `main` branch of `yaestkit/Sandbox-MDO`. Azure creates the storage account, Function App and settings Logic App together. [Installation steps](azure-app/README.md)

Check the connector version on **Connections** before entering credentials. By default, **Alerts (automatic)** submits complete messages from matching alerts. For a manual test, choose **Comment (manual)** and **Do not import IOCs**.

- **Base domain** defaults to `any.run`. Enter the bare domain supplied by ANY.RUN, such as `anyrun.us`, without a scheme, port, or path. The SDK sends the API key and samples to the API host on this domain. Format validation cannot verify domain ownership.
- **Analysis visibility** defaults to **Bylink** in the wizard. Anyone with the link can view the analysis. Emails, attachments, and links may contain sensitive information. Choose **Owner** or **Byteam** to limit access. A direct ARM deployment that omits `analysis_opt_privacy_type` uses `owner`.
- **Comment mode** accepts commands from every author with a nonempty display name. Check who can post comments. Commands can use paid Sandbox capacity and trigger indicator blocking when **Block** is selected.

### Before deploying

- Choose a region that supports [Azure Functions Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- Use an Azure account that can deploy resources to the target resource group. [Azure deployment permissions](https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/deploy-to-azure-button#required-permissions)
- Use a Microsoft Entra app registration in the subscription's tenant. Have its application (client) ID, client secret **Value**, and your ANY.RUN Sandbox API key ready.

#### Application permissions

In the Entra app registration, open **API permissions → Add a permission**. Select **Application permissions** for the features you use and grant admin consent. In Comment mode, include all commands analysts can run, even if the default target is email only.

| API | Application permission | Used for |
| --- | --- | --- |
| Microsoft Graph | `SecurityAlert.ReadWrite.All` | Read MDO alerts, evidence, and analyst comments. Post results to alerts and reopen resolved alerts based on the Sandbox verdict. [Create alert comment](https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0) · [Update alert](https://learn.microsoft.com/en-us/graph/api/security-alert-update?view=graph-rest-1.0) |
| Microsoft Graph | `Mail.Read` | Find the message in the recipient's Exchange Online mailbox and download its full `.eml` or individual file attachments. [Get message MIME](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) · [Get attachment](https://learn.microsoft.com/en-us/graph/api/attachment-get?view=graph-rest-1.0) |
| Microsoft Graph | `SecurityAnalyzedMessage.Read.All` | Find the Defender analyzed email record and retrieve its URLs. [List analyzed emails](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0) · [Get analyzed email URLs](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-get?view=graph-rest-1.0) |
| Microsoft Graph | `SecurityIncident.ReadWrite.All` | Required only when incident comments or tags are enabled. Read the related incident, post an analysis comment, or update its verdict tag. [Create incident comment](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0) · [Update incident](https://learn.microsoft.com/en-us/graph/api/security-incident-update?view=graph-rest-1.0) |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Required for Audit or Block. Import IOCs into Defender for Endpoint. [Import indicators](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) |

An unrestricted `Mail.Read` grant covers all mailboxes. To limit access to selected recipients, use [Exchange Online Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac) with a scoped `Application Mail.Read` role. Remove any overlapping organization-wide grant. Test access to both an included and an excluded mailbox before enabling submission.

### Licensing and scope

This connector uses the Microsoft public cloud endpoints. It needs access to MDO alerts through Graph `alerts_v2` and processes email evidence and eligible alert URLs. It does not retrieve Teams messages or their attachments.

For additional URLs from `analyzedEmails`, Microsoft lists Defender for Office 365 Plan 2 or Microsoft 365 A5/E5/F5/G5 Security and [global service availability](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0). See [Microsoft Graph security API licensing for email and collaboration](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview?view=graph-rest-beta#email-and-collaboration-protection). URLs already in the alert can still be processed if this lookup fails. Plan 1 support for the complete workflow has not been verified.

## How it works

- **Alerts (automatic)** checks for new MDO alerts and analyzes the selected objects when the alert matches your filters.
- **Comment (manual)** checks MDO alert comments for analysis commands.

Post a command as the entire **alert comment**. Incident comments do not trigger analysis. Matching ignores case and surrounding whitespace. Commands apply to MDO alerts, including resolved alerts. The connector ignores commands posted before Comment mode was activated.

| Comment | Objects |
| --- | --- |
| `ANYRUN EMAIL` | Original messages retrieved as .eml from the recipient mailbox |
| `ANYRUN FILE` | Supported file attachments, excluding images |
| `ANYRUN URL` | Eligible URLs from evidence and analyzed email records |
| `ANYRUN ANALYZE` | Objects selected by `analysis_targets` |

The same object and effective analysis options reuse one Sandbox task within the connector instance. A new command returns the saved analysis tags and report link when available, or the existing job ID if the link is pending. Separate alerts can share the same task. The identity uses the mailbox item for email, file content for attachments, and the URL including its query but without the fragment for links. Changing the effective Sandbox options can start a new paid task.

The primary Comment scan uses alert update time. An additional scan starts about every 30 minutes after the previous scan finishes and checks alerts created within `lookback_hours`. If a comment does not change the alert's update time, detection can take longer than 30 minutes. Older alerts outside that window can be missed. The connector treats an empty comments list as complete.

In Comment mode the connector retries missing evidence after 5 minutes and then 10 more minutes. In Alerts mode it waits 1, 2, 4, 8 and then 10 minutes between checks within a 30-minute window. Graph throttling and queue delays can affect these times.

For email and attachment requests, the connector checks the recipient mailbox even if Defender reports quarantine, blocked delivery, a delivery failure, or a dropped message. If the copy is missing, the connector skips that recipient without waiting for the evidence retry window and reports the reason in the alert when comments are enabled. Other eligible recipients and requested URLs remain in scope. The connector does not export or release quarantined mail. If the message becomes available after a skip, an analyst in Comment mode can request it again.

Direct attachment analysis accepts file attachments and skips all `image/*` types, including SVG. It skips nested Outlook items and cloud references. Full email analysis submits the original MIME with its embedded content.

When an alert list entry omits its comments, the connector reads the alert by ID. Both Comment scans respect Graph's Retry-After delay. A transient failure on one ID allows other IDs to proceed after the pause. After three failed checks the connector logs the ID and ends that retry series. A later scan can rediscover the alert. HTTP 401 keeps the work queued until authorization is restored.

If the result of a paid submission is unknown, the connector stops automatic resubmission. An operator can supply the confirmed task UUID through the protected recovery endpoint. Short `[AR:…]` markers help detect an already posted reply after a lost response. Keep these markers intact.

## Analysis results

For explicit alert dispatch, the protected `GET /api/runs/{run_id}` endpoint returns the alert’s evidence retry count in `attempts`. It starts at zero and increases when the connector schedules another evidence check. Sandbox submissions are tracked separately.

- **MDO alert.** Comments include the ANY.RUN verdict, threat score and Sandbox tags when available, a link to the interactive report, and any suspicious or malicious indicators of compromise (IOCs). If a **Resolved** alert receives a **Malicious activity** or **Suspicious activity** verdict, the connector moves it to **In progress** and records the reason in a comment.
- **Defender incident.** The connector can post the analysis summary and add an ANY.RUN verdict tag to the linked incident. It stores the highest verdict per incident so that a later result cannot lower it, even when Graph returns stale tags. The order is Malicious, Suspicious, Clean, then Analyzed. If the confirmed ANY.RUN tag disappears, an equal or weaker result leaves it absent. A higher verdict can add a tag again.
- **Defender for Endpoint.** Select **Audit** or **Block** during setup to import suspicious and malicious SHA-256 hashes, IP addresses, domains, and URLs into **Settings → Endpoints → Indicators**.

An incident verdict reflects the objects analyzed so far. A Clean tag does not establish that skipped or uncollected objects are safe. The connector rechecks existing tags before writing. Simultaneous updates from another editor can still conflict.

The same indicator action applies to both suspicious and malicious results. The connector deduplicates entries within each report, requests alerts for imported indicators, and sets no expiration date. It does not check existing tenant indicators before import. Monitor usage against [Microsoft's import limits](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) of 500 entries per batch, 30 calls per minute and 15,000 active indicators per tenant.

With alert comments enabled, the connector reports failed analyses and uncertain submissions in the alert. Retrying a comment does not resubmit the sample. In the alert status API, `comment_delivery` tracks the messages for that alert separately from the outcome of the analysis. Changing the indicator action stops pending imports from the previous action. The connector reports the number of cancelled indicators and leaves previously accepted indicators in place.

Alert and incident summaries omit URL credentials, query strings, and fragments. URLs with embedded credentials are skipped for direct URL analysis and URL indicator import. Eligible URLs can still be submitted with their query strings. The full email may contain any of these links. The result comment lists Sandbox analysis tags under **Tags** between the threat score and the report link. The connector reads them from the completed report, removes duplicates and omits tags marked as user-supplied. Plain string tags have no author flag. If no tags remain, the section is omitted. Long lists may be shortened to keep the report link intact. Incident verdict tags are managed separately.

![ANY.RUN verdict and report link in an MDO alert](images/defender-alert-results.png)

![ANY.RUN analysis summary and verdict tag in a Defender incident](images/defender-incident-results.png)

## Change your settings

Open the connector's Logic App in Azure Portal. In **Designer**, edit **MDO source and object settings** or **MDO alert filters**, select **Save**, then **Run**. In the latest run, check that **Save configuration** succeeded. The connector uses the updated settings on its next polling pass. If you switch trigger modes in Designer, set the polling interval separately.

The deployment includes a settings workflow that runs on request. The standalone Logic App template is an alternative that applies its settings hourly. Use only one settings workflow per connector to avoid overwriting changes.

For direct API updates, call the protected `GET /api/configuration` endpoint. Edit the returned `configuration` object and send that entire object as the body of `POST /api/configuration`, including every field in `analysis_options`. Partial updates return HTTP 400 and leave the stored profile unchanged. For Linux, use `env_os=linux` and set `env_version` to `ubuntu` or `debian`. Both profiles are checked for valid field values. Windows version, bitness and VM type must be compatible when Windows is selected. Tor requires a network connection. Separate `user_tags` with commas. Spaces around each tag are ignored.

![Trigger mode and analysis targets in the Logic App Designer](images/logic-app-settings.png)

## MDO settings

The four alert filters apply to automatic analysis. Leave a filter as `[]` to skip filtering on that field. Title, severity, direction, and reporter matching ignore case.

| Parameter | What it does | Values and examples | Default |
| --- | --- | --- | --- |
| `trigger_mode` | Selects how analysis starts. | `alerts` for automatic analysis or `comment` for manual commands. | `alerts` |
| `analysis_targets` | Selects what automatic analysis and `ANYRUN ANALYZE` submit. | `["email"]` for the full email (.eml), `["urls"]`, `["attachments"]`, or `["urls", "attachments"]` for separate analyses. | `["email"]` |
| `max_objects_per_alert` | Caps the total number of objects per analysis request. | Whole number from `1` to `100`. The limit is shared by URLs and attachments when both are selected. | `5` |
| `url_exclusion_regex` | Skips matching URL submissions in either mode. | JSON array of case-insensitive regular expressions. `["^https?://example\\.com/downloads/"]` skips links under that path. | `[]` |
| `poll_interval_minutes` | Sets how often to check for alerts or commands. | Whole number from `1` to `60`. | `5` in Alerts, `1` in Comment at setup. |
| `lookback_hours` | Sets how far back the additional Comment-mode scan looks for alerts with commands. | Whole number from `1` to `168` hours. | `24` |
| `incident_comments` | Posts an analysis summary to the related incident. | `true` or `false`. | `true` |
| `incident_tags` | Adds ANY.RUN verdict tags to the related incident. | `true` or `false`. | `true` |
| `alert_titles` | Allows alerts with matching full titles. | Array of exact titles, for example `["Email reported by user as malware or phish"]`. | `[]` |
| `alert_severities` | Allows alerts with selected severities. | `unknown`, `informational`, `low`, `medium`, `high`, `unknownfuturevalue`. Example `["medium", "high"]`. | `[]` |
| `mail_directions` | Limits analysis to messages with a matching direction. When the direction is missing, the connector rechecks within the evidence window as long as capacity remains. Standalone URLs without a matching message are excluded. | `inbound`, `outbound`, `intraorg` (internal). Example `["inbound", "intraorg"]`. | `[]` |
| `excluded_reporters` | Skips an alert when every linked report has a reporter on this list. | Reporter email addresses, for example `["employee@contoso.com", "soc@contoso.com"]`. | `[]` |

## Graph collection limits

The Function App setting `MDO_MAX_PAGES` limits pages per Graph collection lookup. The default is 20 and the allowed range is 1–100. Larger limits can increase request volume. If the search for an analyzed email reaches the page limit, the connector retries with both the network message ID and recipient. It reads URLs only from a unique verified match. A failed lookup can leave the URL list incomplete. Links already present in matching alert evidence remain eligible.

Mailbox and attachment searches that reach this limit report `graph_page_limit`. A partial mailbox match cannot establish a unique message.

## Function API

Use HTTPS and the appropriate Azure Functions key in the `x-functions-key` header. Protect keys and responses, which can include report links and message metadata.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/configuration` and `POST /api/configuration` | Read the profile or replace its full configuration as described above. |
| `POST /api/dispatch` | In Alerts mode with processing enabled, queue `{"operation":"alert","alert_id":"<id>"}`. This can start paid analysis. The response includes `run_id`. |
| `GET /api/runs/{run_id}` | Follow an explicit dispatch through evidence discovery. |
| `GET /api/alerts/{alert_id}` | Inspect recent requests, selection notices, linked jobs and comment delivery. |
| `GET /api/jobs?limit=50&cursor=` | List jobs. Pass `next_cursor` as the next cursor until empty. The page size is 1–100. Offset pagination is also available without a cursor. |
| `GET /api/jobs/{job_id}` | Inspect one job and its saved messages. |
| `POST /api/jobs/{job_id}/recover` | After verifying the existing task, send `{"task_uuid":"<confirmed UUID>"}` for an uncertain submission or `{}` for a failed job with a saved UUID. Recovery resumes report retrieval without submitting another sample. |

Use dedicated storage for each installation. The seven-day cleanup applies to orphaned staged files. Job, alert, run and profile records have no automatic expiry. Deleting these records can cause repeat submissions or duplicate comments.
