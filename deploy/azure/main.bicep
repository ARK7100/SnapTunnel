// Snap Tunnel personal relay on one small Ubuntu VM.
//
//   domain blank          -> zero-domain mode: plain HTTP at http://<name>.<VM-IP>.nip.io:8080
//   domain + DuckDNS token -> HTTPS mode: Caddy + one wildcard certificate, https://<name>.<domain>
//
// Deploy:  az deployment group create -g <rg> --template-file main.bicep \
//            --parameters releaseBaseUrl=https://github.com/ARK7100/SnapTunnel/releases/latest/download \
//                         installScriptUrl=https://raw.githubusercontent.com/ARK7100/SnapTunnel/main/deploy/azure/install-relay.sh
// azuredeploy.json is this file compiled:  az bicep build --file main.bicep --outfile azuredeploy.json

targetScope = 'resourceGroup'

@description('Azure region. Free-tier eligible VM sizes are not offered in every region: if the deployment says the size is unavailable, pick another region or size. If it fails with RequestDisallowedByAzure (common on Azure for Students), replace the default with an allowed region name in lowercase, e.g. indiasouthcentral.')
param location string = resourceGroup().location

@minLength(3)
@maxLength(15)
@description('Prefix for the names of all resources.')
param namePrefix string = 'mytunnel'

@description('VM size. Standard_B1s is the default. Standard_B2ats_v2 (AMD, x64) and Standard_B2pts_v2 (Arm: also set imageArch=arm64) are the sizes of the Azure free offer for new accounts; which size is free, and where it is available, varies by region and account.')
param vmSize string = 'Standard_B1s'

@allowed([
  'x64'
  'arm64'
])
@description('CPU architecture of the VM size: arm64 only for Arm sizes such as Standard_B2pts_v2.')
param imageArch string = 'x64'

@description('Optional. Leave BLANK for instant zero-domain mode (plain HTTP through nip.io). For trusted HTTPS enter your DuckDNS name, e.g. yourname.duckdns.org, and the DuckDNS token below.')
param domain string = ''

@secure()
@description('Optional. DuckDNS account token; only used when "domain" is set. Passed to the VM through protectedSettings, never stored in the template.')
param duckdnsToken string = ''

@description('URL of the GitHub Release that holds relay-linux-amd64, relay-linux-arm64 and SHA256SUMS.txt. Replace ARK7100/SnapTunnel with your repository (it must be public).')
param releaseBaseUrl string = 'https://github.com/ARK7100/SnapTunnel/releases/latest/download'

@description('Raw URL of install-relay.sh (public repository). Replace ARK7100/SnapTunnel.')
param installScriptUrl string = 'https://raw.githubusercontent.com/ARK7100/SnapTunnel/main/deploy/azure/install-relay.sh'

@minValue(1)
@maxValue(65535)
@description('Port of the relay\'s dormant raw TCP edge. Snap Tunnel serves HTTP(S) only: the installer binds it to 127.0.0.1 and no firewall rule opens it.')
param tcpPort int = 8081

@minValue(0)
@description('Public requests per second allowed per client IP (0 = off).')
param rateLimit int = 100

@description('Open SSH (TCP 22) in the firewall. Default false: manage the VM with "az vm run-command" instead.')
param enableSsh bool = false

@description('Source address prefix allowed to reach SSH when enableSsh is true. Use your own IP (x.x.x.x/32); * means the whole internet.')
param sshSourcePrefix string = '*'

@description('Optional SSH public key (ssh-ed25519 ... or ssh-rsa ...). Without one, password sign-in is used with a random password nobody knows, i.e. the VM is managed only through Azure.')
param sshPublicKey string = ''

@description('Administrator user name of the VM.')
param adminUsername string = 'azureuser'

@secure()
@description('Random by default. Only used when no sshPublicKey is given.')
param adminPassword string = newGuid()

var httpsMode = !empty(domain)
var useKey = !empty(sshPublicKey)
var vmName = '${namePrefix}-relay'
var imageSku = imageArch == 'arm64' ? '22_04-lts-arm64' : '22_04-lts-gen2'

// Only single quotes could break out of the quoting in the command line below (the token is cleaned inline
// so a secret never sits in a variable).
var cmdDomain = replace(domain, '\'', '')
var cmdRelease = replace(releaseBaseUrl, '\'', '')

var controlRules = [
  {
    name: 'allow-control-9000'
    properties: {
      priority: 100
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourcePortRange: '*'
      destinationPortRange: '9000'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: '*'
    }
  }
]
var zeroDomainRules = [
  {
    name: 'allow-http-edge-8080'
    properties: {
      priority: 110
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourcePortRange: '*'
      destinationPortRange: '8080'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: '*'
    }
  }
]
var httpsRules = [
  {
    name: 'allow-http-80'
    properties: {
      priority: 130
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourcePortRange: '*'
      destinationPortRange: '80'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: '*'
    }
  }
  {
    name: 'allow-https-443'
    properties: {
      priority: 140
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourcePortRange: '*'
      destinationPortRange: '443'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: '*'
    }
  }
]
var sshRules = [
  {
    name: 'allow-ssh-22'
    properties: {
      priority: 150
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourcePortRange: '*'
      destinationPortRange: '22'
      sourceAddressPrefix: sshSourcePrefix
      destinationAddressPrefix: '*'
    }
  }
]

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-09-01' = {
  name: '${namePrefix}-nsg'
  location: location
  properties: {
    securityRules: concat(controlRules, httpsMode ? httpsRules : zeroDomainRules, enableSsh ? sshRules : [])
  }
}

resource pip 'Microsoft.Network/publicIPAddresses@2023-09-01' = {
  name: '${namePrefix}-ip'
  location: location
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${namePrefix}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.42.0.0/24'
      ]
    }
    subnets: [
      {
        name: 'relay'
        properties: {
          addressPrefix: '10.42.0.0/26'
        }
      }
    ]
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2023-09-01' = {
  name: '${namePrefix}-nic'
  location: location
  properties: {
    networkSecurityGroup: {
      id: nsg.id
    }
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: '${vnet.id}/subnets/relay'
          }
          publicIPAddress: {
            id: pip.id
          }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2023-09-01' = {
  name: vmName
  location: location
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: '0001-com-ubuntu-server-jammy'
        sku: imageSku
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      adminPassword: adminPassword
      linuxConfiguration: {
        disablePasswordAuthentication: useKey
        ssh: useKey ? {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        } : null
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
        }
      ]
    }
  }
}

resource install 'Microsoft.Compute/virtualMachines/extensions@2023-09-01' = {
  parent: vm
  name: 'install-relay'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Extensions'
    type: 'CustomScript'
    typeHandlerVersion: '2.1'
    autoUpgradeMinorVersion: true
    settings: {
      fileUris: [
        installScriptUrl
      ]
    }
    // The whole command line (it carries the DuckDNS token) is a protected setting: encrypted, and
    // not shown in the deployment, the portal or the extension's status.
    protectedSettings: {
      commandToExecute: 'DOMAIN=\'${cmdDomain}\' DUCKDNS_API_TOKEN=\'${replace(duckdnsToken, '\'', '')}\' RELEASE_BASE_URL=\'${cmdRelease}\' TCP_PORT=\'${tcpPort}\' RATE_LIMIT=\'${rateLimit}\' bash install-relay.sh'
    }
  }
}

@description('The VM\'s public IPv4 address.')
output publicIP string = pip.properties.ipAddress

@description('Shape of the public URLs; replace <subdomain> with the name you choose in Snap Tunnel.')
output publicUrlPattern string = httpsMode ? 'https://<subdomain>.${domain}' : 'http://<subdomain>.${pip.properties.ipAddress}.nip.io:8080'

// The install script ends with @@PAIRLINK@@<link>@@END@@. The extension's status is searched for it as
// text, so a deployment can never fail just because that status has an unexpected shape.
// ARM deployment outputs persist in the deployment history, and the link contains the relay's token:
// fine for a single-user personal relay; a shared platform would use Key Vault or one-time enrollment.
@description('Snap Tunnel pairing link (mytunnel://...): paste it into the Pairing link box. If it was not captured, the value says how to read it from the VM.')
output pairingLink string = contains(string(install.properties), '@@PAIRLINK@@') ? split(split(string(install.properties), '@@PAIRLINK@@')[1], '@@END@@')[0] : 'not captured: run  az vm run-command invoke -g <resource-group> -n ${vmName} --command-id RunShellScript --scripts "cat /etc/mytunnel/pairing.txt"'
