# deploy/azure/

`main.bicep` (source) and `azuredeploy.json` (compiled, used by the **Deploy to Azure** button) create one small Ubuntu
VM. `install-relay.sh` sets the relay up on it. The button and the VM download these files from this path, so keep
them where they are.

Guide: [`docs/deploy-azure.md`](../../docs/deploy-azure.md).
