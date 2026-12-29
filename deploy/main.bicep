@description('Globally unique lower-case Function App name. Deploy once per mailbox.')
@minLength(2)
@maxLength(40)
param name string
param location string = resourceGroup().location
@description('Bare client ID GUID of the single-tenant API registration. Require v2 access tokens with this audience.')
param apiClientId string
@description('Application/client ID of the calling workload.')
param callerClientId string
@description('Service principal object ID of the calling workload in this tenant.')
param callerObjectId string
@allowed(['gmail', 'imap'])
param backend string
@description('For Gmail: HTTPS MCP URL of the preauthorized Connector Gateway. For IMAP: Key Vault URI.')
param endpoint string
param imapHost string = 'imap.seznam.cz'
param attachmentPreviews bool = false
param attachmentOriginals bool = false
@description('Requires a --native-reader package. Leave both gateway parameters empty. Does not enable file access.')
param nativeReader bool = false
@description('Full HTTPS /convert URL of the separately isolated, identity-protected converter.')
param converterUrl string = ''
@description('Entra resource URI accepted by the converter gateway.')
param converterResource string = ''
@description('Empty keeps the package default. Use embedded only with a private --horizon build.')
@allowed(['', 'off', 'embedded'])
param detector string = ''
@minValue(0)
param dailyOperations int = 0
@minValue(0)
param dailyMessages int = 0
@minValue(0)
param dailyBytes int = 0
@minValue(0)
@maxValue(36500)
param maxAgeDays int = 0
@description('Dedicated HTTPS origin of Agent Approval Kit, without a trailing slash.')
param approvalOrigin string = ''
@description('Application, audience and owner aliases must match the Kit configuration.')
param approvalAppId string = ''
param approvalAudience string = ''
param approvalOwner string = ''
@description('Dedicated Kit API registration GUID or api://GUID for Guard managed identity tokens. Not needed for enrollment.')
param approvalApiResource string = ''
@description('OAuth client ID of the Kit Google sign-in.')
param approvalGoogleClientId string = ''
@description('The only Google account that can enroll the owner passkey. Required with approvalOrigin.')
param approvalOwnerEmail string = ''
@description('Object ID of the separate Kit managed identity. Never a mail caller.')
param approvalSiteObjectId string = ''
@description('Client ID of the separate Kit managed identity.')
param approvalSiteClientId string = ''
@description('Leave off during enrollment. Requires approvalOrigin and a nonzero maxAgeDays.')
param historicalAccess bool = false
@minValue(1)
@maxValue(36500)
param exceptionMaxDays int = 36500
@minValue(1)
@maxValue(60)
param exceptionMaxMinutes int = 60
@minValue(1)
@maxValue(25)
param exceptionMaxSearches int = 25
@minValue(1)
@maxValue(15)
param exceptionMaxReads int = 15
@minValue(0)
@maxValue(10)
param exceptionMaxPreviews int = 10

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'mg${uniqueString(resourceGroup().id, name)}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${storage.name}/default/releases'
  properties: { publicAccess: 'None' }
}

resource counters 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${storage.name}/default/mail-guard-quotas'
  properties: { publicAccess: 'None' }
}

// Guard-only anchors and single-use state. No Kit access.
resource trust 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${storage.name}/default/mail-guard-trust'
  properties: { publicAccess: 'None' }
}

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${name}-plan'
  location: location
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}

var providerSettings = backend == 'gmail' ? [
  { name: 'GMAIL_GATEWAY_MCP_URL', value: endpoint }
] : [
  { name: 'IMAP_HOST', value: imapHost }
  { name: 'KEY_VAULT_URI', value: endpoint }
  { name: 'IMAP_USER_SECRET', value: 'imap-user' }
  { name: 'IMAP_PASSWORD_SECRET', value: 'imap-password' }
]

var site = !empty(approvalOrigin) && !empty(approvalSiteClientId) && !empty(approvalSiteObjectId)
var owner = !empty(approvalGoogleClientId) && !empty(approvalOwnerEmail) && !empty(approvalOwner)
var enrollment = site && owner && !empty(approvalAppId) && !empty(approvalAudience)
var approvals = enrollment && !empty(approvalApiResource)

resource app 'Microsoft.Web/sites@2024-04-01' = {
  name: name
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    functionAppConfig: {
      runtime: { name: 'python', version: '3.12' }
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}releases'
          authentication: { type: 'SystemAssignedIdentity' }
        }
      }
      scaleAndConcurrency: { maximumInstanceCount: 40, instanceMemoryMB: 2048 }
    }
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: concat([
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'ALLOWED_CALLER_OBJECT_IDS', value: callerObjectId }
        { name: 'MAIL_BACKEND', value: backend }
        { name: 'MAIL_MAILBOX_ID', value: name }
        { name: 'MAIL_MAX_AGE_DAYS', value: string(maxAgeDays) }
        { name: 'MAIL_QUOTA_BLOB_URL', value: '${storage.properties.primaryEndpoints.blob}mail-guard-quotas' }
      ], providerSettings,
        empty(detector) ? [] : [{ name: 'MAIL_DETECTOR', value: detector }],
        nativeReader ? [{ name: 'MAIL_CONVERTER_NATIVE', value: 'true' }] : [],
        empty(converterUrl) && empty(converterResource) ? [] : [
          { name: 'MAIL_CONVERTER_URL', value: converterUrl }
          { name: 'MAIL_CONVERTER_RESOURCE', value: converterResource }
        ],
        !nativeReader && (empty(converterUrl) || empty(converterResource)) ? [] : [
          { name: 'MAIL_ATTACHMENT_PREVIEWS', value: string(attachmentPreviews) }
          { name: 'MAIL_ATTACHMENT_ORIGINALS', value: string(attachmentOriginals && approvals) }
        ],
        !enrollment ? [] : [
          { name: 'MAIL_APPROVAL_ORIGIN', value: approvalOrigin }
          { name: 'MAIL_APPROVAL_APP_ID', value: approvalAppId }
          { name: 'MAIL_APPROVAL_AUDIENCE', value: approvalAudience }
          { name: 'MAIL_APPROVAL_OWNER', value: approvalOwner }
          { name: 'MAIL_APPROVAL_TRUST_BLOB_URL', value: '${storage.properties.primaryEndpoints.blob}mail-guard-trust' }
          { name: 'MAIL_APPROVAL_GOOGLE_CLIENT_ID', value: approvalGoogleClientId }
          { name: 'MAIL_APPROVAL_OWNER_EMAIL', value: approvalOwnerEmail }
          { name: 'MAIL_APPROVAL_SITE_OBJECT_ID', value: approvalSiteObjectId }
        ],
        !approvals ? [] : [{ name: 'MAIL_APPROVAL_API_RESOURCE', value: approvalApiResource }],
        !historicalAccess || !approvals || maxAgeDays == 0 ? [] : [
          { name: 'MAIL_EXCEPTIONS', value: 'true' }
          { name: 'MAIL_EXCEPTION_MAX_DAYS', value: string(exceptionMaxDays) }
          { name: 'MAIL_EXCEPTION_MAX_MINUTES', value: string(exceptionMaxMinutes) }
          { name: 'MAIL_EXCEPTION_MAX_SEARCHES', value: string(exceptionMaxSearches) }
          { name: 'MAIL_EXCEPTION_MAX_READS', value: string(exceptionMaxReads) }
          { name: 'MAIL_EXCEPTION_MAX_PREVIEWS', value: string(exceptionMaxPreviews) }
        ],
        dailyOperations > 0 ? [{ name: 'MAIL_DAILY_OPERATIONS', value: string(dailyOperations) }] : [],
        dailyMessages > 0 ? [{ name: 'MAIL_DAILY_MESSAGES', value: string(dailyMessages) }] : [],
        dailyBytes > 0 ? [{ name: 'MAIL_DAILY_BYTES', value: string(dailyBytes) }] : [])
    }
  }
  dependsOn: [container, counters, trust]
}

resource storageAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, app.id, 'blob-owner')
  scope: storage
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
  }
}

resource auth 'Microsoft.Web/sites/config@2024-04-01' = {
  parent: app
  name: 'authsettingsV2'
  properties: {
    platform: { enabled: true }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'Return401'
    }
    httpSettings: { requireHttps: true }
    login: { tokenStore: { enabled: false } }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: apiClientId
          openIdIssuer: '${environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'
        }
        validation: {
          allowedAudiences: [apiClientId]
          defaultAuthorizationPolicy: {
            allowedApplications: enrollment ? [callerClientId, approvalSiteClientId] : [callerClientId]
            allowedPrincipals: { identities: enrollment ? [callerObjectId, approvalSiteObjectId] : [callerObjectId] }
          }
        }
      }
    }
  }
}

output guardPrincipalId string = app.identity.principalId
output guardUrl string = 'https://${app.properties.defaultHostName}'
output guardStorageName string = storage.name
