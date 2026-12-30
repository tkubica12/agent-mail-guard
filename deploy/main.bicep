@description('Lower-case prefix for the Container App, Express environment, identity, NSP and private storage. Deploy once per mailbox.')
@minLength(2)
@maxLength(32)
param name string
param location string = resourceGroup().location
@description('Unified GHCR monolith image reference, e.g. ghcr.io/tkubica12/agent-mail-guard:v0.12.0.')
param image string = 'ghcr.io/tkubica12/agent-mail-guard:latest'
@description('Microsoft Entra ID tenant GUID for in-app v2 JWT validation.')
param entraTenantId string = tenant().tenantId
@description('Entra API registration client ID GUID or api://<GUID> URI accepted as JWT audience.')
param entraAudience string
@description('Comma-separated Entra service principal object IDs permitted to call mail operations.')
param callerObjectIds string
@description('Entra app role required for mail callers. Leave default MailGuard.Read or set empty string to authorize by OID only.')
param callerRole string = 'MailGuard.Read'
@description('Entra app role required exclusively for POST /api/owner_enrollment. Must differ from callerRole.')
param enrollmentRole string = 'MailGuard.OwnerEnrollment'
@allowed(['gmail', 'imap'])
param backend string
@description('For Gmail: HTTPS MCP URL of the preauthorized Azure Connector Gateway.')
param gmailGatewayMcpUrl string = ''
@description('For IMAP: TLS IMAP host.')
param imapHost string = 'imap.seznam.cz'
@minValue(1)
@maxValue(65535)
param imapPort int = 993
@description('Provision a dedicated private Key Vault behind the Enforced NSP for IMAP secrets.')
param deployKeyVault bool = false
@description('Existing Key Vault URI (e.g. https://<vault>.vault.azure.net/) used when backend is imap and deployKeyVault is false.')
param imapVaultUrl string = ''
param imapUserSecretName string = 'imap-user'
param imapPasswordSecretName string = 'imap-password'
@description('Prompt injection detector mode. The unified GHCR image bundles Horizon Labs ONNX for embedded mode.')
@allowed(['embedded', 'off'])
param detector string = 'embedded'
param attachmentPreviews bool = false
param attachmentOriginals bool = false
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
param approvalAppId string = ''
param approvalAudience string = ''
param approvalOwner string = ''
@description('Dedicated Kit API registration GUID or api://GUID for Guard UAMI tokens. Not needed for enrollment.')
param approvalApiResource string = ''
@description('OAuth client ID of the Kit Google sign-in.')
param approvalGoogleClientId string = ''
@description('The only Google account that can enroll the owner passkey. Required with approvalOrigin.')
param approvalOwnerEmail string = ''
@description('Entra object ID of the separate Kit managed identity. Strictly disjoint from callerObjectIds.')
param approvalSiteObjectId string = ''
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

var blobDataContributorRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var keyVaultSecretsUserRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var keyVaultName = 'kv-${take(uniqueString(resourceGroup().id, name), 12)}'

var effectiveImapVaultUrl = deployKeyVault ? 'https://${keyVaultName}${az.environment().suffixes.keyvaultDns}/' : imapVaultUrl
var providerEnv = backend == 'gmail' ? [
  { name: 'GMAIL_GATEWAY_MCP_URL', value: gmailGatewayMcpUrl }
] : concat([
  { name: 'IMAP_HOST', value: imapHost }
  { name: 'IMAP_PORT', value: string(imapPort) }
], empty(effectiveImapVaultUrl) ? [] : [
  { name: 'IMAP_VAULT_URL', value: effectiveImapVaultUrl }
  { name: 'IMAP_USER_SECRET_NAME', value: imapUserSecretName }
  { name: 'IMAP_PASSWORD_SECRET_NAME', value: imapPasswordSecretName }
])

var site = !empty(approvalOrigin) && !empty(approvalSiteObjectId)
var owner = !empty(approvalGoogleClientId) && !empty(approvalOwnerEmail) && !empty(approvalOwner)
var enrollment = site && owner && !empty(approvalAppId) && !empty(approvalAudience)
var approvals = enrollment && !empty(approvalApiResource)

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id'
  location: location
}

// Private Storage Account without a customer VNet: public access is gated exclusively
// by the Enforced Network Security Perimeter (subscription identities) and Entra RBAC.
resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'mg${uniqueString(resourceGroup().id, name)}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    publicNetworkAccess: 'Disabled'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowCrossTenantReplication: false
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

resource quotasContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: 'mail-guard-quotas'
  properties: { publicAccess: 'None' }
}

// Guard-only anchors, leases and single-use approval state. No Kit access.
resource trustContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: 'mail-guard-trust'
  properties: { publicAccess: 'None' }
}

resource storageAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, identity.id, blobDataContributorRole)
  scope: storage
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobDataContributorRole
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2024-11-01' = if (deployKeyVault) {
  name: keyVaultName
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource keyVaultAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (deployKeyVault) {
  name: guid(resourceGroup().id, name, 'kv-secrets-user')
  scope: keyVault
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultSecretsUserRole
  }
}

resource perimeter 'Microsoft.Network/networkSecurityPerimeters@2024-07-01' = {
  name: '${name}-nsp'
  location: location
  properties: {}
}

resource nspProfile 'Microsoft.Network/networkSecurityPerimeters/profiles@2024-07-01' = {
  parent: perimeter
  name: 'guard-data'
  properties: {}
}

resource subscriptionRule 'Microsoft.Network/networkSecurityPerimeters/profiles/accessRules@2024-07-01' = {
  parent: nspProfile
  name: 'subscription-identities'
  properties: {
    direction: 'Inbound'
    subscriptions: [
      {
        id: subscription().id
      }
    ]
  }
}

resource storageAssociation 'Microsoft.Network/networkSecurityPerimeters/resourceAssociations@2024-07-01' = {
  parent: perimeter
  name: 'storage'
  properties: {
    accessMode: 'Enforced'
    privateLinkResource: {
      id: storage.id
    }
    profile: {
      id: nspProfile.id
    }
  }
  dependsOn: [subscriptionRule]
}

resource keyVaultAssociation 'Microsoft.Network/networkSecurityPerimeters/resourceAssociations@2024-07-01' = if (deployKeyVault) {
  parent: perimeter
  name: 'keyvault'
  properties: {
    accessMode: 'Enforced'
    privateLinkResource: {
      id: keyVault.id
    }
    profile: {
      id: nspProfile.id
    }
  }
  dependsOn: [subscriptionRule]
}

// Stateless Azure Container Apps Express environment without a customer VNet.
resource environment 'Microsoft.App/managedEnvironments@2026-03-02-preview' = {
  name: '${name}-env'
  location: location
  properties: {
    environmentMode: 'Express'
    publicNetworkAccess: 'Enabled'
  }
}

resource app 'Microsoft.App/containerApps@2026-03-02-preview' = {
  name: name
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    environmentId: environment.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
      }
    }
    template: {
      containers: [
        {
          name: 'mail-guard'
          image: image
          resources: {
            cpu: json('1.0')
            memory: '2Gi'
          }
          env: concat([
            { name: 'MAIL_GUARD_MODE', value: 'azure' }
            { name: 'MAIL_DETECTOR', value: detector }
            { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
            { name: 'ENTRA_TENANT_ID', value: entraTenantId }
            { name: 'ENTRA_AUDIENCE', value: entraAudience }
            { name: 'ALLOWED_CALLER_OBJECT_IDS', value: callerObjectIds }
            { name: 'ENTRA_CALLER_ROLE', value: callerRole }
            { name: 'ENTRA_ENROLLMENT_ROLE', value: enrollmentRole }
            { name: 'MAIL_BACKEND', value: backend }
            { name: 'MAIL_MAILBOX_ID', value: name }
            { name: 'MAIL_MAX_AGE_DAYS', value: string(maxAgeDays) }
            { name: 'MAIL_QUOTA_BLOB_URL', value: '${storage.properties.primaryEndpoints.blob}mail-guard-quotas' }
            { name: 'MAIL_CONVERTER_PACKAGES', value: '/opt/reader-packages' }
            { name: 'MAIL_CONVERTER_MODE', value: 'contained' }
            { name: 'MAIL_ATTACHMENT_PREVIEWS', value: string(attachmentPreviews) }
            { name: 'MAIL_ATTACHMENT_ORIGINALS', value: string(attachmentOriginals && approvals) }
          ], providerEnv,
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
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
              initialDelaySeconds: 2
              periodSeconds: 10
              timeoutSeconds: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
              initialDelaySeconds: 10
              periodSeconds: 30
              timeoutSeconds: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 4
        rules: [
          {
            name: 'http'
            http: {
              metadata: {
                concurrentRequests: '20'
              }
            }
          }
        ]
      }
    }
  }
  dependsOn: [
    quotasContainer
    trustContainer
    storageAccess
    storageAssociation
    keyVaultAccess
    keyVaultAssociation
  ]
}

output guardUrl string = 'https://${app.properties.configuration.ingress.fqdn}'
output guardIdentityId string = identity.id
output guardIdentityClientId string = identity.properties.clientId
output guardIdentityPrincipalId string = identity.properties.principalId
output guardStorageName string = storage.name
output perimeterId string = perimeter.id
output keyVaultUri string = effectiveImapVaultUrl
