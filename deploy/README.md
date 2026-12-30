# Azure Container Apps Express

The [Bicep template](main.bicep) deploys the GHCR container with a user-assigned
managed identity, Blob Storage, an enforced Network Security Perimeter, and
an optional Key Vault for IMAP credentials. Configure an Entra application and
mailbox provider before deployment; see the [deployment reference](../REFERENCE.md#azure-container-apps-express)
for authentication, configuration, and approval setup.

```sh
az bicep build --file deploy/main.bicep --stdout > /dev/null
az bicep lint --file deploy/main.bicep
az deployment group create --resource-group "$GROUP" --template-file deploy/main.bicep \
  --parameters name="$NAME" backend="$BACKEND" entraAudience="$AUDIENCE" \
  callerObjectIds="$CALLER_OBJECT_IDS"
```

Set the provider-specific parameters described in the template. The image
includes the verified Horizon Labs detector and contained attachment reader.
For local Docker deployment see [Local IMAP](../REFERENCE.md#local-imap).
