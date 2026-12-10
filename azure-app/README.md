# Deploy ANY.RUN Sandbox for Microsoft Defender for Office 365

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fazure-app-v0.7.32%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fazure-app-v0.7.32%2Fazure-app%2FcreateUiDefinition.json)

The button opens the same [deployment wizard](createUiDefinition.json) as the Marketplace package. The form, ARM template and Function ZIP are pinned to the same Git tag. Use [Advanced ARM deployment](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fazure-app-v0.7.32%2Fazure-app%2Fazuredeploy.json) if you need to supply overrides such as the ANY.RUN service domain or Application Insights.

## Before deploying

- Choose a region that supports [Azure Functions Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- Use an existing Microsoft Entra app registration in the subscription's tenant. Grant admin consent for the Microsoft Graph application permissions you need. Use `SecurityAlert.ReadWrite.All` for alerts and alert comments, `Mail.Read` for messages and attachments, `SecurityAnalyzedMessage.Read.All` for URLs from analyzed emails, and `SecurityIncident.ReadWrite.All` for incident comments or tags.
- Prepare the Entra application client ID, the client secret **Value** and your ANY.RUN Sandbox API key. Enter these in Azure Portal during deployment.

## Deploy and verify

1. Select **Deploy to Azure** and choose a new resource group on **Basics**. On **Connections**, enter the Entra application client ID, the client secret value and the ANY.RUN Sandbox API key.
2. On **MDO settings**, choose **Alerts** for automatic analysis or **Comment** for analyst commands. **Complete email (.eml)** is selected by default. Clear it to select **URLs**, **Attachments**, or both. Enter a poll interval between 1 and 60 minutes, or leave it blank for the mode's default (5 minutes for Alerts, 1 minute for Comment).
3. Select **Review + create**. When deployment succeeds, confirm that Functions **discover**, **configuration** and **alert_status** are present. Open the Logic App Designer, change a setting, save the workflow and run **Apply settings** manually. Look for a successful **Save configuration** action in the Logic App run history.
4. In `comment` mode, add `ANYRUN URL` to a Defender for Office 365 alert for a test message with a known URL. In `alerts` mode, create a fresh alert for a test message after activation. Verify that ANY.RUN received the expected object and that the result appears in Defender.
5. To verify alert reopening, resolve a test alert before ANY.RUN returns a **Malicious activity** or **Suspicious activity** verdict. The alert should move to **In progress** and show a verdict-based comment in **Comments & history**.

In **Alerts** mode, set `excluded_reporters` in the Logic App Designer's **MDO alert filters** to the email addresses to skip, then run **Apply settings**. The connector skips an alert when every reporter listed in its Microsoft Graph submission evidence is excluded. [Microsoft Graph submission evidence](https://learn.microsoft.com/en-us/graph/api/resources/security-submissionmailevidence?view=graph-rest-1.0)

The wizard uses the default ANY.RUN analysis profile. To preview it, paste the contents of [createUiDefinition.json](createUiDefinition.json) into the [Create UI Definition Sandbox](https://portal.azure.com/#blade/Microsoft_Azure_CreateUIDef/SandboxBlade) and select **Preview**.
