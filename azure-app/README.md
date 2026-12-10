# Deploy ANY.RUN Sandbox for Microsoft Defender for Office 365

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fazure-app-v0.7.26%2Fazure-app%2Fazuredeploy.json)

The button opens Azure Portal's custom ARM deployment. The ARM template and the Azure Functions ZIP are pinned to the same Git tag. To preview the Marketplace wizard, load [createUiDefinition.json](createUiDefinition.json) in the [Create UI Definition Sandbox](https://portal.azure.com/#blade/Microsoft_Azure_CreateUIDef/SandboxBlade).

## Before deploying

- Choose a region that supports [Azure Functions Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- Use an existing Microsoft Entra app registration in the subscription's tenant. Grant admin consent for the Microsoft Graph application permissions you need. Use `SecurityAlert.ReadWrite.All` for alerts and alert comments, `Mail.Read` for messages and attachments, `SecurityAnalyzedMessage.Read.All` for URLs from analyzed emails, and `SecurityIncident.ReadWrite.All` for incident comments or tags.
- Prepare the Entra application client ID, the client secret **Value** and your ANY.RUN Sandbox API key. Enter these in Azure Portal during deployment.

## Deploy and verify

1. Select **Deploy to Azure**, choose a new resource group and enter `clientId`, `clientSecret` and `anyrunApiKey`. Set `anyrunBaseDomain` to `anyrun.us` if you use the US service.
2. Select `alerts` for automatic analysis or `comment` for manual commands. Choose `email`, `urls`, `attachments` or `urlsAndAttachments`. With `enableMonitoring` enabled, Azure creates Application Insights and a Log Analytics workspace. For this option, the subscription also needs the `Microsoft.Insights` and `Microsoft.OperationalInsights` resource providers.
3. Select **Review + create**. When deployment succeeds, confirm that Functions **discover**, **configuration** and **alert_status** are present. Open the Logic App Designer, change a setting, save the workflow and run **Apply settings** manually. Look for a successful **Save configuration** action in the Logic App run history.
4. In `comment` mode, add `ANYRUN URL` to a Defender for Office 365 alert for a test message with a known URL. In `alerts` mode, create a fresh alert for a test message after activation. Verify that ANY.RUN received the expected object and that the result appears in Defender.
