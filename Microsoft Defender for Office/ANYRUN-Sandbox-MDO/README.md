<p align="center">
    <a href="#readme">
        <img alt="ANY.RUN logo" src="https://raw.githubusercontent.com/anyrun/anyrun-sdk/b3dfde1d3aa018d0a1c3b5d0fa8aaa652e80d883/static/logo.svg">
    </a>
</p>

______________________________________________________________________

# ANY.RUN Malware Sandbox Integration with Microsoft Defender for Office 365

## Overview

This connector integrates Microsoft Defender for Office 365 (MDO) with the [ANY.RUN Sandbox](https://any.run/features/) to analyze suspicious emails, attachments, and links. You can run analyses automatically for new MDO alerts or request an analysis directly from an alert comment.

The connector posts the ANY.RUN verdict, threat score, and a link to the interactive report in the alert. It can also enrich related incidents with ANY.RUN findings and help protect endpoints by sharing indicators of compromise (IOCs) with Microsoft Defender for Endpoint.

This connector empowers SOC teams with deeper insights into potential threats, accelerating triage, reducing false positives, and enabling proactive hunting — all while leveraging ANY.RUN's interactive sandbox capabilities for real-time behavioral analysis.

<a name="how-it-works"></a>

Choose a launch mode during deployment.

| Mode | How analysis starts |
|---|---|
| **Automatic** | A new MDO alert triggers analysis of the associated email, attachments, or URLs. |
| **Comment** | An analyst requests analysis of an email, attachments, or URLs by adding a command to an alert. |

<a name="request-an-analysis-from-an-alert-comment"></a>

**Analyze emails, attachments, and links from alert comments**

In **Comment** mode, open an MDO alert in the [Microsoft Defender portal](https://security.microsoft.com/). Under **Comments & history**, enter one of the following commands as a separate comment and select **Save**.

| Example comment | What it does |
|---|---|
| `ANYRUN EMAIL` | Analyzes the complete email (`.eml`). |
| `ANYRUN FILE` | Analyzes each supported file attachment separately. |
| `ANYRUN URL` | Analyzes URLs associated with the alert. |

<a name="analysis-results"></a>

**Example of an email analysis in Microsoft Defender**

Suppose a user reports a suspicious email. In **Automatic** mode, the resulting MDO alert triggers analysis of the email in ANY.RUN Sandbox. The connector posts a link to the live analysis in the alert. Once the analysis is complete, the verdict, threat score, and report link appear in the same alert.

<a href="images/defender-alert-results.png"><img src="images/defender-alert-results.png" alt="MDO alert showing the live analysis link, Malicious activity verdict, threat score of 100, and report link" width="600"></a>

The related incident also shows the analysis summary and the `ANY.RUN: Malicious` tag.

<a href="images/defender-incident-results.png"><img src="images/defender-incident-results.png" alt="Related Microsoft Defender incident showing the ANY.RUN summary, source alert ID, and ANY.RUN: Malicious tag" width="800"></a>

## Requirements

- Microsoft Defender for Office 365
- An ANY.RUN Sandbox API key. Contact your [ANY.RUN account manager](https://app.any.run/contact-us/) or [request access](https://any.run/demo/).
- Admin consent for the required [application permissions](#application-permissions) in Microsoft Entra ID
- An Azure subscription with permission to deploy the following resources
  - Logic App (Consumption)
  - Function App ([Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions))
  - Storage account
  - Application Insights and a Log Analytics workspace

## Installation

The Azure wizard deploys the connector and its settings together. If you already have a connector processing these alerts, stop it before starting a new instance to avoid duplicate submissions.

<a name="register-an-application-in-microsoft-entra-id"></a>

#### App Registration

- You need to create a new application for your connector. To do this, go to **Microsoft Entra ID**.

![entra_id](images/azure-entra-id.png)

- Click **Add** > **App registration**.

![app_registration](images/entra-app-registration.png)

- Name your new application and click **Register**.

![register_app](images/register-app.png)

- On the app’s **Overview** page, copy the **Application (client) ID** for deployment.

<a name="create-a-client-secret"></a>

#### Secret Value of created App

- Open **Certificates & secrets** > **Client secrets** and click **New client secret**.

![New client secret in the Certificates & secrets tab](images/042.png)

- Enter a description, choose an expiration date, and click **Add**.

![Client secret description and expiration date](images/043.png)

- Copy the secret’s **Value** and store it securely for deployment. Azure displays it only once. The **Secret ID** cannot be used as the client secret.

![Client secret Value to copy for deployment](images/044.png)

#### Application permissions

- In your app registration, go to **Manage** > **API permissions** and click **Add a permission**.

![Add a permission on the API permissions page](images/add-api-permission.png)

- Select **Microsoft Graph** > **Application permissions**. Search for `SecurityAlert.ReadWrite.All` and select the checkbox next to it.

![Microsoft Graph application permissions with SecurityAlert.ReadWrite.All selected](images/graph-application-permissions.png)

- Select the permissions you need for each API and click **Add permissions**. In **Comment** mode, include the permissions for each command your analysts will use.

| Category | Permission Name | Description |
|---|---|---|
| SecurityAlert | [`SecurityAlert.ReadWrite.All`](https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0) | Reads alerts and comments, posts analysis results, and reopens resolved alerts. Required in both launch modes. |
| Mail | [`Mail.Read`](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) | Retrieves complete emails and file attachments from Exchange Online mailboxes. |
| SecurityAnalyzedMessage | [`SecurityAnalyzedMessage.Read.All`](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0) | Retrieves additional URLs from emails analyzed by Defender. |
| SecurityIncident | [`SecurityIncident.ReadWrite.All`](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0) | Posts incident summaries and updates verdict tags. Both features are enabled by default. |
| WindowsDefenderATP | [`Ti.ReadWrite.All`](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) | Required for IOC import in **Audit** or **Block** mode. Go to **Add a permission** > **APIs my organization uses** > **WindowsDefenderATP** > **Application permissions**. Select `Ti.ReadWrite.All` and click **Add permissions**. |

- On the **API permissions** page, click **Grant admin consent** for your organization and confirm.

### Deployment

Click **Deploy to Azure** to open the setup wizard.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2FMicrosoft%2520Defender%2520for%2520Office%2FANYRUN-Sandbox-MDO%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2FMicrosoft%2520Defender%2520for%2520Office%2FANYRUN-Sandbox-MDO%2Fazure-app%2FcreateUiDefinition.json)

Select your subscription, resource group, and region. Enter the parameters below, then click **Review + create** > **Create**.

| Parameter Name | Description |
|---|---|
| Instance name | Name used for the connector’s Azure resources. The default is `mdo`. |
| Launch mode | **Automatic** (default) for new alerts or **Comment** for analyst commands. |
| Analysis targets | In **Automatic** mode, analyze the complete email (default) or select URLs, attachments, or both. |
| Alert polling interval (minutes) | How often to check for new alerts. The default is 5 minutes. |
| Comment polling interval (minutes) | How often to check for commands. The default is 1 minute. |
| Application (client) ID | Client ID of the app you registered in Microsoft Entra ID. |
| Client secret | The secret **Value** you saved during app registration. |
| Indicator action | **Audit** (default) alerts on matches. **Block** blocks matches. **Do not import IOCs** skips import. |
| ANY.RUN Sandbox API key | API key for your ANY.RUN Sandbox account. |
| ANY.RUN Base domain | Base domain for the ANY.RUN connection. Using an alternative domain requires special access. The default is `any.run`. |
| Analysis visibility | Specify the visibility of analysis results. Choose **Bylink** (default), **Owner**, or **Byteam**. |

## Logic App Configuration (Optional)

In the Azure portal, open the connector’s Logic App and go to **Development Tools** > **Logic app designer**.

| Action | What you can change |
| --- | --- |
| **MDO source and object settings** | Launch mode, automatic analysis targets, polling interval, maximum number of objects per request, URL exclusions, incident comments, and incident tags. |
| **MDO alert filters** | Alert titles, severity, mail direction, and excluded reporters for automatic analysis. |
| **ANY.RUN analysis options** | Analysis duration, visibility, network settings, operating system and version, and launch settings. |

### Customization of Analysis Parameters in the ANY.RUN Sandbox

- In the Logic App designer, use the following three actions to configure how ANY.RUN analyzes emails, attachments, and URLs.

  - `ANY.RUN general analysis options`
  - `ANY.RUN Windows analysis options`
  - `ANY.RUN Linux analysis options`

![The three ANY.RUN analysis options highlighted in the MDE Logic App designer](images/020.png)

- In **ANY.RUN general analysis options**, you can change the analysis duration, network settings, and visibility. For example, to **increase the initial analysis time** from 4 to 6 minutes, select `opt_timeout` and change its value from `240` to `360` seconds.

![The opt_timeout variable set to 240 seconds](images/021.png)

- In **ANY.RUN Windows analysis options** and **ANY.RUN Linux analysis options**, you can configure the virtual machine, the initial file location, and the launch parameters. For example, to run an analysis on **Windows 11**, open **ANY.RUN Windows analysis options** and change `windows_env_version` from `10` to `11`.

![The windows_env_version variable set to Windows 10](images/022.png)

- To use **Linux**, set `env_os` to `linux` in **ANY.RUN general analysis options**. In **ANY.RUN Linux analysis options**, set `linux_env_os` to `ubuntu` (default) or `debian`.

For more information about Sandbox parameters and their values, see the [ANY.RUN API documentation](https://any.run/api-documentation/).

### MDO settings

![Launch mode and analysis targets in MDO source and object settings](images/logic-app-settings.png)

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
| `alert_severities` | Processes alerts with a listed severity. | `unknown`, `informational`, `low`, `medium`, `high`. Example `["medium", "high"]` | `[]` |
| `mail_directions` | Selects messages by mail direction. | `inbound`, `outbound`, or `intraorg` (internal). Example `["inbound", "intraorg"]` | `[]` |
| `excluded_reporters` | Skips an alert only when all users who reported the message are on this list. | Reporter email addresses, for example `["soc@contoso.com"]`. | `[]` |

The four alert filters apply only in **Automatic** mode. Matching ignores case. Leave a filter set to `[]` to disable it.

### Apply your changes

1. Edit the settings in **Logic app designer**. For example, to switch from **Comment** to **Automatic**, open **MDO source and object settings** and change `trigger_mode` from `comment` to `alerts`. The polling interval stays the same unless you change `poll_interval_minutes`.
2. Click **Save** to save the Logic App, then **Run** to apply the settings to the connector.
3. In **Run history**, open the latest run and check that **Save configuration** succeeded.
