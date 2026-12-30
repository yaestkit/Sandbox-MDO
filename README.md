<p align="center">
    <a href="#readme">
        <img alt="ANY.RUN logo" src="https://raw.githubusercontent.com/anyrun/anyrun-sdk/b3dfde1d3aa018d0a1c3b5d0fa8aaa652e80d883/static/logo.svg">
    </a>
</p>

______________________________________________________________________

# ANY.RUN Malware Sandbox Integration with Microsoft Defender for Office 365

## Overview

The connector integrates Microsoft Defender for Office 365 (MDO) with the [ANY.RUN Sandbox](https://any.run/features/). You can automatically analyze emails, attachments, and links from new MDO alerts or request an analysis directly from an alert comment.

ANY.RUN posts the verdict, threat score, and a link to the interactive report in the same alert. You can also add a summary and a verdict tag to the related incident and import indicators of compromise (IOCs) into Microsoft Defender for Endpoint.

[Requirements](#requirements) · [Installation](#installation) · [Change your settings](#change-your-settings) · [MDO settings](#mdo-settings)

## How it works

Choose a launch mode during [installation](#installation).

| Launch mode | How analysis starts |
| --- | --- |
| **Automatic (new alerts)** | The connector checks for new MDO alerts every 5 minutes by default. When an alert matches your filters, ANY.RUN analyzes the objects you selected during setup. |
| **Comment (alert commands)** | The connector checks for analyst commands every minute by default. You choose what to analyze in each alert. |

### Request an analysis from an alert comment

In **Comment** mode, open an MDO alert in the [Microsoft Defender portal](https://security.microsoft.com/). Under **Comments & history**, enter one command as the entire comment and select **Save**. Commands also work on resolved alerts.

**Only alert comments trigger analysis.** The connector ignores commands posted on the incident or before you enabled Comment mode.

| Comment | What ANY.RUN analyzes |
| --- | --- |
| `ANYRUN EMAIL` | The complete email (`.eml`), including its embedded content and attachments. |
| `ANYRUN FILE` | Supported file attachments individually. The connector skips images, attached Outlook items, and cloud references. |
| `ANYRUN URL` | Eligible links from the alert and, when available, the email record analyzed by Defender. |

To check both links and attachments, post `ANYRUN URL` and `ANYRUN FILE` as two separate comments.

**Example of a phishing investigation**

A user reports a suspicious email. Open the **Email reported by user as malware or phish** alert and add `ANYRUN URL` to investigate its links without submitting the entire message. When analysis starts, follow the link in the alert to watch the live session. ANY.RUN posts the results in the same alert when the analysis finishes.

If the same connector has already analyzed an object with the same settings, it reuses the task and returns the report link when available. Changing the analysis settings can start a new paid task.

> **Quarantined emails**
>
> To analyze an email or its attachments, the connector needs a copy in the recipient’s mailbox. If the copy is unavailable, the connector reports this in the alert. It cannot release messages from quarantine. You can still use `ANYRUN URL` to check available links.

## Analysis results

**Microsoft Defender for Office 365 alert**

Open **Comments & history** to see the verdict and the interactive report link. When available, ANY.RUN also shows the threat score, analysis tags, and suspicious or malicious IOCs.

If a resolved alert receives a **Suspicious activity** or **Malicious activity** verdict, the connector changes its status to **In progress** and adds a comment explaining why.

![ANY.RUN verdict, threat score, and interactive report in the alert’s Comments & history](images/defender-alert-results.png)

**Microsoft Defender incident**

By default, the connector posts a summary and adds a verdict tag to the related incident. A later clean result cannot replace an existing `ANY.RUN: Malicious` tag. The verdict applies only to the objects analyzed so far.

![ANY.RUN analysis summary and Malicious tag on the related incident](images/defender-incident-results.png)

**Microsoft Defender for Endpoint (optional)**

If you enable IOC import, open **Settings** > **Endpoints** > **Indicators** to review the imported SHA-256 hashes, IP addresses, domains, and URLs. The same action applies to suspicious and malicious indicators. The connector sets no expiration date.

## Requirements

- Microsoft Defender for Office 365 with access to MDO alerts through Microsoft Graph.
- An ANY.RUN Sandbox API key. Contact your [ANY.RUN account manager](https://app.any.run/contact-us/) or [request access](https://any.run/demo/).
- An Azure subscription with permission to deploy a Function App, a Logic App, and a storage account in a [region that supports Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- A Microsoft Entra administrator who can grant consent for the [application permissions](#application-permissions).
- Microsoft Defender for Endpoint if you want to import IOCs.

To retrieve additional links from Defender’s analyzed email records, you need [Defender for Office 365 Plan 2 or Microsoft 365 A5/E5/F5/G5 Security](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview?view=graph-rest-beta#email-and-collaboration-protection). Links already present in an alert can be analyzed without this lookup.

## Installation

The Azure wizard deploys the connector and its settings together. If you already have a connector processing these alerts, stop it before starting a new instance to avoid duplicate submissions.

### Register an application in Microsoft Entra ID

1. In the [Azure portal](https://portal.azure.com/), open **Microsoft Entra ID** in the tenant where you will deploy the connector.

   ![Find Microsoft Entra ID in the Azure portal](images/azure-entra-id.png)

2. Select **Add** > **App registration**.

   ![Open App registration from the Add menu](images/entra-app-registration.png)

3. Enter a name such as `ANYRUN-Sandbox-MDO`, choose **Accounts in this organizational directory only**, and select **Register**.
4. On the application’s **Overview** page, copy the **Application (client) ID**.

### Create a client secret

1. Go to **Certificates & secrets** > **Client secrets** > **New client secret**.
2. Enter a description, choose an expiration date, and select **Add**.
3. Copy the **Value** and store it securely. Azure displays it only once. The **Secret ID** cannot be used as the client secret.

### Application permissions

In the app registration, open **API permissions** > **Add a permission**. Select **Microsoft Graph** > **Application permissions** and add the permissions for the features you use.

| Permission | When you need it |
| --- | --- |
| [`SecurityAlert.ReadWrite.All`](https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0) | Both modes. Read alerts and comments, post results, and reopen resolved alerts. |
| [`Mail.Read`](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) | Analyze complete emails or file attachments from Exchange Online mailboxes. |
| [`SecurityAnalyzedMessage.Read.All`](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0) | Retrieve additional links from Defender’s analyzed email records. |
| [`SecurityIncident.ReadWrite.All`](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0) | Post incident summaries or update incident tags. Both are enabled by default. |

For **Audit** or **Block**, select **Add a permission** > **APIs my organization uses** > **WindowsDefenderATP** > **Application permissions** and add [`Ti.ReadWrite.All`](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators).

Select **Grant admin consent** for your organization. In **Comment** mode, include permissions for each command your analysts will use.

> **Mailbox access**
>
> Granting `Mail.Read` in Microsoft Graph allows access to all mailboxes. To restrict access to selected mailboxes, use [Exchange Online role-based access control for applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac) and remove any overlapping organization-wide grant.

### Deploy the connector to Azure

> **For your first test**
>
> Choose **Comment (alert commands)**, **Owner**, and **Do not import IOCs**. The default **Automatic (new alerts)** mode can submit complete emails as soon as the connector starts. In Comment mode, anyone who can post an alert comment under a display name can request paid analysis and trigger the selected indicator action.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2FcreateUiDefinition.json)

1. Select **Deploy to Azure**. On **Basics**, select your subscription, create a resource group, choose a region, and enter an instance name.
2. On **Launch mode**, choose **Automatic (new alerts)** or **Comment (alert commands)**.
   - **Automatic** checks for new alerts every 5 minutes by default. Under **Analysis targets**, clear **Complete email (.eml)** to select **URLs**, **Attachments**, or both. If you leave all targets unchecked, the connector submits the complete email. Adjust **Alert polling interval (minutes)** if needed.
   - **Comment** checks for [analyst commands](#request-an-analysis-from-an-alert-comment) every minute by default. Adjust **Comment polling interval (minutes)** if needed.
3. On **Defender for Office 365 access**, enter the **Application (client) ID** and **Client secret** from the subscription’s tenant. Choose an **Indicator action**. **Audit (alert on match)** is selected by default. Choose **Block** to block matching indicators or **Do not import IOCs** to skip import. Check the [application permissions](#application-permissions) for your selections and grant admin consent.
4. On **ANY.RUN Sandbox**, enter the **ANY.RUN Sandbox API key**. Keep **ANY.RUN Base domain** set to `any.run` unless ANY.RUN provided another domain. Under **Analysis visibility**, choose who can view the analysis. **Bylink** (default) lets anyone with the link view the analysis, including sensitive email content. Select **Owner** for private analysis or **Byteam** for team access.
5. On **Monitoring**, leave **Enable monitoring** unchecked (default) or select it to create Application Insights and a Log Analytics workspace for Function App diagnostics. Azure monitoring charges may apply.
6. Select **Review + create** > **Create**.

### Verify the installation

After deployment, wait for the first polling cycle in **Comment** mode. Open a recent MDO alert containing a link approved for testing. Add `ANYRUN URL` as a new alert comment. Check **Comments & history** for the [analysis results](#analysis-results). A new analysis uses Sandbox credits. If you chose **Automatic (new alerts)**, check the next matching alert created after setup instead.

## Change your settings

In the Azure portal, open the connector’s Logic App and go to **Development Tools** > **Logic app designer**.

| Action | What you can change |
| --- | --- |
| **MDO source and object settings** | Launch mode, automatic analysis targets, polling interval, maximum number of objects per request, URL exclusions, incident comments, and incident tags. |
| **MDO alert filters** | Alert titles, severity, mail direction, and excluded reporters for automatic analysis. |
| **ANY.RUN general analysis options** | Analysis duration, visibility, network settings, and operating system. |
| **ANY.RUN Windows analysis options** and **ANY.RUN Linux analysis options** | Operating system version and launch settings. |

![Launch mode and analysis targets in MDO source and object settings](images/logic-app-settings.png)

### Sandbox analysis settings

In **ANY.RUN general analysis options**, `opt_timeout` defaults to 240 seconds. Set `opt_privacy_type` to `owner`, `byteam`, or `bylink` (the deployment default). To use Linux, select `linux` for `env_os` and set `linux_env_os` under **ANY.RUN Linux analysis options** to `ubuntu` (default) or `debian`.

Earlier saved profiles using `env_version` for the Linux distribution are still supported. If your ARM parameter file specifies `analysis_env_version`, rename it to `analysis_linux_env_os`. Review your settings before saving a redeployed Logic App.

### MDO settings

Open **MDO source and object settings** for the first eight variables and **MDO alert filters** for the last four. The defaults below apply to a new installation.

| Variable | What it controls | Values and examples | Default |
| --- | --- | --- | --- |
| `trigger_mode` | How analysis starts. | `alerts` for new alerts or `comment` for analyst commands. | `alerts` |
| `analysis_targets` | What to submit in **Automatic** mode. In **Comment** mode, each command selects its own target. | `["email"]` for the complete message, `["urls"]`, `["attachments"]`, or `["urls", "attachments"]`. | `["email"]` |
| `max_objects_per_alert` | Maximum number of objects per request. Links and attachments share the limit when selected together. Each valid command has its own limit. | `1`–`100` | `5` |
| `url_exclusion_regex` | Skips matching links when analyzing URLs in either mode. The full email still contains its original links. | Up to 30 case-insensitive patterns, each up to 256 characters. Example `["^https?://example[.]com/"]` | `[]` |
| `poll_interval_minutes` | How often the connector checks for new alerts or commands. | `1`–`60` minutes | `5` in **Automatic**, `1` in **Comment** |
| `lookback_hours` | In **Comment** mode, the connector rechecks alerts created within this time window for missed commands. | `1`–`168` hours | `24` |
| `incident_comments` | Posts an analysis summary to the linked Defender incident. Alert comments are independent. | `true` or `false` | `true` |
| `incident_tags` | Adds a verdict tag such as `ANY.RUN: Malicious` to the linked incident. | `true` or `false` | `true` |
| `alert_titles` | Processes alerts whose full title matches a listed title. | `["Email reported by user as malware or phish"]` | `[]` |
| `alert_severities` | Processes alerts with a listed severity. | `unknown`, `informational`, `low`, `medium`, `high`, `unknownfuturevalue`. Example `["medium", "high"]` | `[]` |
| `mail_directions` | Selects messages by mail direction. | `inbound`, `outbound`, or `intraorg` (internal). Example `["inbound", "intraorg"]` | `[]` |
| `excluded_reporters` | Skips an alert only when all users who reported the message are on this list. | Reporter email addresses, for example `["soc@contoso.com"]`. | `[]` |

The four alert filters apply only in **Automatic** mode. Matching ignores case. Leave a filter set to `[]` to disable it.

### Switch from manual to automatic analysis

Under **MDO source and object settings**, change `trigger_mode` from `comment` to `alerts`. To check for alerts every five minutes, set `poll_interval_minutes` to `5`. Changing the mode in Designer keeps the existing polling interval.

For automatic analysis of links and attachments, set `analysis_targets` to `["urls", "attachments"]`. To submit the complete message instead, use `["email"]`.

### Filter alerts for automatic analysis

To analyze only inbound messages from user-reported phishing alerts, open **MDO alert filters** and set the following values.

| Variable | Value |
| --- | --- |
| `alert_titles` | `["Email reported by user as malware or phish"]` |
| `mail_directions` | `["inbound"]` |

Use the exact alert title shown in your tenant.

### Apply your changes

Select **Save**, then **Run**. Open the latest run and verify that **Save configuration** succeeded.
