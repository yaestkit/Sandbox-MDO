# ANY.RUN Sandbox integration with Microsoft Defender for Office 365

The connector analyzes URLs, attachments, or complete emails associated with Microsoft Defender for Office 365 alerts. It posts the ANY.RUN verdict, threat score, and report link to Defender. You can also enable comments and verdict tags on the linked incident.

## Requirements

- Microsoft Defender for Office 365 and an ANY.RUN Sandbox API key.
- Azure Functions Flex Consumption on Linux with Python 3.12.
- An Azure Storage account with Blob index tags and Queue Storage support.
- A Microsoft Entra application with a client secret and admin consent for the Microsoft Graph application permissions used by your configuration.

| Permission | Use |
|---|---|
| `SecurityAlert.ReadWrite.All` | Read MDO alerts and publish alert comments. |
| `Mail.Read` | Read the original message and attachments. The app must have access to the relevant recipient mailboxes. |
| `SecurityAnalyzedMessage.Read.All` | Read URLs from analyzed email. Alert evidence remains available if Graph denies access to analyzed email. |
| `SecurityIncident.ReadWrite.All` | Publish incident comments or add verdict tags. Required when either feature is enabled. |

## Deploy and configure

1. Create a Flex Consumption Function App and its storage account. In **Function App → Environment variables**, set `AzureTenantID`, `AzureClientID`, `AzureClientSecret`, and `ANYRUN_API_KEY`. Verify that `AzureWebJobsStorage` contains the storage connection string.
2. Deploy [the Function package](Function%20App/ANYRUN-Sandbox-MDO-FA.zip) with a remote build, or publish the [`src`](src) directory using Azure Functions Core Tools. To deploy the included ZIP to an existing Function App with Azure CLI:

   ```bash
   az functionapp deployment source config-zip --resource-group "<resource-group>" --name "<function-app>" --src "Function App/ANYRUN-Sandbox-MDO-FA.zip" --build-remote true
   ```

3. Use **Deploy a custom template** in Azure Portal and upload [the Logic App ARM template](Logic%20App/ANYRUN-Sandbox-MDO-LA.json). Set `functionBaseUrl` to the HTTPS URL of the Function App without a trailing slash. Set `functionKey` to a key for the `configuration` function. Set `pollWorkflowName`, `instanceName`, and `location`. Set `incidentComments` and `incidentTags` to `false` if you are omitting incident enrichment.
4. Open the Logic App Designer, review the settings, and select **Save → Run Trigger**. Verify that **Save configuration** succeeded. Then set `MDO_ENABLE_POLLING`, `MDO_ENABLE_SUBMISSION`, and `MDO_ENABLE_COMMENTS` to `true` in the Function App environment variables.

The Logic App applies settings. The Function App polls Defender and processes analyses. A Logic App run is available on demand after saving a setting, and the settings workflow also runs hourly.

## Analysis options

In the Logic App Designer, open **MDO source and object settings**.

| Setting | Values |
|---|---|
| `trigger_mode` | `alerts` for automatic analysis of new alerts, or `comment` for analyst commands. |
| `analysis_targets` | `["email"]` for the complete original message, `["urls"]`, `["attachments"]`, or `["urls", "attachments"]`. |
| `max_objects_per_alert` | Shared limit for links and files in each request. The default is 5. |

Use **MDO alert filters** to restrict automatic processing by alert title, severity, or mail direction. An empty filter array accepts all values for that criterion. Use the **ANY.RUN analysis options** blocks to configure Sandbox settings.

In `comment` mode, add an exact command in **Comments & history** on a Defender alert:

- `ANYRUN EMAIL` — analyze the original message as an `.eml` file.
- `ANYRUN URL` — analyze links from alert evidence and the associated analyzed email.
- `ANYRUN FILE` — analyze available attachments.
- `ANYRUN ANALYZE` — use the configured `analysis_targets`.

To check discovery, analysis, or comment delivery for a specific alert, call `GET /api/alerts/{alert_id}` on the Function App with `x-functions-key` set to an authorized function key.
