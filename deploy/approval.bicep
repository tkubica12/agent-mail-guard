@description('Distinct owner Function App, never the API app. Deploy into the same resource group.')
@minLength(2)
@maxLength(40)
param ownerName string
param location string = resourceGroup().location
param guardStorageName string
@description('Fixed HTTPS guard origin, without /api or trailing slash.')
param guardUrl string
@description('Guard resource for managed identity: client ID GUID or a registered application ID URI. Token must use v2 aud = apiClientId.')
param guardResource string
@description('Match MAIL_MAILBOX_ID on the guard.')
param mailboxId string
@description('Exact HTTPS origin without trailing slash.')
param approvalOrigin string
@description('Match approvalGoogleClientId on the guard.')
param googleClientId string
@secure()
param googleClientSecret string
@description('Match approvalOwnerEmail on the guard. The only Google account that can sign in and enroll.')
param ownerEmail string

resource guardStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: guardStorageName
}
resource decisions 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${guardStorage.name}/default/mail-guard-approvals'
  properties: { publicAccess: 'None' }
}
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'mo${uniqueString(resourceGroup().id, ownerName)}'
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
resource releases 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${storage.name}/default/releases'
  properties: { publicAccess: 'None' }
}
resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${ownerName}-plan'
  location: location
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}
resource owner 'Microsoft.Web/sites@2024-04-01' = {
  name: ownerName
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
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AzureWebJobsDisableHomepage', value: 'true' }
        { name: 'MAIL_APPROVAL_BLOB_URL', value: '${guardStorage.properties.primaryEndpoints.blob}mail-guard-approvals' }
        { name: 'MAIL_APPROVAL_ORIGIN', value: approvalOrigin }
        { name: 'MAIL_APPROVAL_GUARD_URL', value: guardUrl }
        { name: 'MAIL_APPROVAL_GUARD_RESOURCE', value: guardResource }
        { name: 'MAIL_MAILBOX_ID', value: mailboxId }
        { name: 'MAIL_APPROVAL_GOOGLE_CLIENT_ID', value: googleClientId }
        { name: 'MAIL_APPROVAL_OWNER_EMAIL', value: ownerEmail }
        { name: 'GOOGLE_CLIENT_SECRET', value: googleClientSecret }
      ]
    }
  }
  dependsOn: [releases]
}
resource hostAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, owner.id, 'blob-owner')
  properties: {
    principalId: owner.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
  }
}
resource decisionAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: decisions
  name: guid(decisions.id, owner.id, 'blob-contributor')
  properties: {
    principalId: owner.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
  }
}
output ownerUrl string = 'https://${owner.properties.defaultHostName}'
output approvalSiteObjectId string = owner.identity.principalId
