# Install ANY.RUN Sandbox for MDO 0.7.41

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fyaestkit%2FSandbox-MDO%2Fmain%2Fazure-app%2FcreateUiDefinition.json)

Use a new resource group and a unique instance name for this installation. Stop the previous connector before processing the same alerts. The installations have separate histories, so the same sample can incur a second charge.

1. Review the [application permissions](../README.md#application-permissions) and prepare the Entra application client ID, client secret **Value** and ANY.RUN API key.
2. Select **Deploy to Azure**. On **Basics**, choose your subscription, resource group and a region that supports Azure Functions Flex Consumption.
3. On **Connections**, check that the form shows **0.7.41**. Enter the credentials and confirm the ANY.RUN base domain. Choose **Owner** to restrict report access to the owner. The default **Bylink** allows anyone with the link to view the analysis. Select **Do not import IOCs** for a test without Defender for Endpoint imports.
4. On **MDO settings**, choose **Comment (manual)** for a controlled test. The default **Alerts (automatic)** can submit new matching messages for paid analysis as soon as the connector starts.
5. Select **Review + create**, then **Create**. After deployment, check the Function App for the `discover`, `configuration` and `alert_status` functions. The settings Logic App is included.
6. In Comment mode, wait for the first polling cycle. On a recent MDO test alert, add `ANYRUN URL` as the entire alert comment. Use a message containing a test link approved for submission. This command can use paid Sandbox capacity. Check the alert for the analysis summary and report link.

The [wizard](createUiDefinition.json), [template](azuredeploy.json) and [Function ZIP](artifacts/ANYRUN-Sandbox-MDO-FA.zip) load from the public `main` branch. Publish all files together. No storage upload, SAS URL or separate Git tag is required.

[Commands and results](../README.md#how-it-works) · [Change settings](../README.md#change-your-settings)
