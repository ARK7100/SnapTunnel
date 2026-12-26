# Deploy a Snap Tunnel relay on Azure

The template in [`deploy/azure/`](../deploy/azure/) deploys a small Ubuntu VM that runs the Snap Tunnel relay, so that a site on **your** PC gets a public
address anyone can open, with no router setup and no third-party tunnel service.

> Forked this repository? See the forking note under [Development](../README.md#development).

**Optional, only for wildcard HTTPS:** before you deploy, create your own free account at
[DuckDNS](https://www.duckdns.org/), add a subdomain, and copy your API token. Each user needs their own account,
subdomain and token. Never commit or share the token. You do not need to set the subdomain's IP: the installer does.

**Want zero extra accounts (HTTP only)?** Leave **domain** and **duckdnsToken** both blank and you get a `nip.io`
address.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FARK7100%2FSnapTunnel%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)

The button opens the Azure portal with `deploy/azure/azuredeploy.json` loaded from
`https://raw.githubusercontent.com/ARK7100/SnapTunnel/main/deploy/azure/azuredeploy.json`. **The repository must be
public**: the portal, and the VM when it downloads `install-relay.sh`, fetch these files anonymously.

## The two modes of the form

| Field | Blank (default) | Filled |
| --- | --- | --- |
| **domain** | **Instant mode.** Plain HTTP through [nip.io](https://nip.io): `http://<name>.<VM-IP>.nip.io:8080`. No domain, no certificate, works in about three minutes. | **Trusted HTTPS.** Your DuckDNS name, e.g. `yourname.duckdns.org`; tunnels become `https://<name>.yourname.duckdns.org` with a real certificate. |
| **duckdnsToken** | not used | your DuckDNS account token (kept in the extension's *protected* settings, never in the template or the portal) |

* **Instant mode** opens TCP `9000` (control, TLS 1.3, pinned certificate, token) and `8080` (public HTTP edge).
  It is plain HTTP: fine for demos and for showing a site to a phone, not for passwords.
* **HTTPS mode** opens `9000`, `80` and `443` only. The relay's HTTP edge listens on `127.0.0.1:8080`, behind Caddy,
  which obtains **one wildcard certificate** (`*.yourname.duckdns.org`) with the DNS-01 challenge through the
  [caddy-dns/duckdns](https://github.com/caddy-dns/duckdns) plugin. The script also points your DuckDNS name at the
  VM's IP. Port `8080` stays closed.

Other fields: `vmSize`, `imageArch`, `releaseBaseUrl`, `installScriptUrl`, `rateLimit`, `enableSsh`
(default **off**), `sshSourcePrefix`, `sshPublicKey`. (`tcpPort` belongs to the relay's dormant raw TCP edge, which
the installer binds to `127.0.0.1`; Snap Tunnel serves HTTP and HTTPS only.)

### Free tier

The default size is `Standard_B1s`. Azure's free offer for new accounts has covered `Standard_B1s`, and newer
accounts get `Standard_B2ats_v2` (AMD/x64) or `Standard_B2pts_v2` (Arm; set `imageArch` to `arm64`) instead.
**Which size is free, and in which region it can be created, varies by region and by account**; if the deployment
says a size is unavailable, choose another region or size. This is the operator's check, not something the template can know.

### Location field and Azure for Students

Below **Region**, the portal form shows the template's own **Location** field, pre-filled with
`[resourceGroup().location]`: it means "the resource group's region". Azure for Students subscriptions only allow
some regions, so a deployment can fail with `RequestDisallowedByAzure`. Replace the text with the exact lowercase
name of an allowed region, for example `indiasouthcentral` (not `India South Central`). To see your allowed regions,
open **Policy → Assignments** in the portal and look for the allowed-regions assignment.

## Releases (maintainer)

1. Push a tag (`v1.0.0`): `.github/workflows/release.yml` builds and attaches `relay-linux-amd64`,
   `relay-linux-arm64`, the Windows programs and `SHA256SUMS.txt` to a GitHub Release.
2. The default `releaseBaseUrl` is `https://github.com/ARK7100/SnapTunnel/releases/latest/download`: it always serves the newest release.
3. Compile `main.bicep` (`az bicep build --file deploy/azure/main.bicep --outfile deploy/azure/azuredeploy.json`)
   and commit the result. CI fails if the two drift apart.

## After the deployment

Open the deployment's **Outputs** (if the tab is blank, see below):

| Output | Meaning |
| --- | --- |
| `publicIP` | the VM's address |
| `publicUrlPattern` | e.g. `http://<subdomain>.<VM-IP>.nip.io:8080` or `https://<subdomain>.yourname.duckdns.org` |
| `pairingLink` | `mytunnel://<host>:9000?token=…&fp=…` (HTTPS mode adds `&domain=…&scheme=https`) |

Paste the `pairingLink` into **Snap Tunnel → Remote relay → Pairing link → Apply**, tick **Remember this relay** so you
never paste it again, and press **Start tunnel**.

If the **Outputs** tab is blank or `pairingLink` says *not captured*, open Azure Cloud Shell and read it from the
VM (SSH is closed by default). Set your resource group and VM name once (the VM is `<namePrefix>-relay`, which is
`mytunnel-relay` with the default prefix):

```sh
RG=<resource-group>; VM=mytunnel-relay
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript --scripts "cat /etc/mytunnel/pairing.txt"
```

The link is the `PAIR_LINK=` line. It contains your relay token, so do not share it publicly.

(`az vm extension show -g <rg> --vm-name <vm> -n install-relay --instance-view` shows the script's output too.)

## Save Azure credits

Stop and deallocate the VM when you are not using it, and start it again later:

```sh
az vm deallocate -g "$RG" -n "$VM"
az vm start -g "$RG" -n "$VM"
```

Deallocating stops compute charges, but the disk and the static public IP are still billed. The IP, certificate and
token are kept, so your pairing link keeps working. Shutting down from inside the VM does not deallocate it.

To remove everything and stop all charges, delete the resource group. This permanently deletes **every** resource in
it, so check first that it holds only this relay:

```sh
az resource list -g "$RG" -o table
az group delete -n "$RG"
```

## What the script does (`install-relay.sh`)

Idempotent; run it again to upgrade. It never replaces an existing certificate or token.

* downloads `relay-linux-<arch>` from `releaseBaseUrl` and verifies it against `SHA256SUMS.txt`;
* creates a persistent ECDSA P-256 certificate (`/etc/mytunnel/cert.pem`, `key.pem`) and a random 32-hex token
  (`/etc/mytunnel/relay.env`, mode 0600) **once**, so the fingerprint in your pairing link survives restarts;
* installs `mytunnel-relay.service` (systemd, `Restart=always`, a dedicated non-root user) with its
  settings in `/etc/mytunnel/`;
* HTTPS mode only: installs Caddy **with the duckdns plugin** from Caddy's download API (`caddyserver.com/api/download`),
  writes a wildcard-only Caddyfile with `resolvers 8.8.8.8 8.8.4.4`, and enables `caddy.service`.
  If that download is unavailable, build the binary anywhere with
  `xcaddy build --with github.com/caddy-dns/duckdns`, host it, and re-run the script with `CADDY_BINARY_URL=<url>`
  (or install it as `/usr/local/bin/caddy`; if `xcaddy` is installed on the VM the script uses it by itself);
* prints `PAIR_LINK=`, `PUBLIC_URL_PATTERN=` and `CERT_FP=` for the Azure extension to capture.

## DuckDNS and the wildcard certificate

DuckDNS keeps **one** TXT record per domain. A certificate for both `yourname.duckdns.org` and `*.yourname.duckdns.org`
needs two different values at `_acme-challenge.yourname.duckdns.org` at the same time, so the two challenges overwrite
each other and one of them fails. The Caddyfile therefore asks for the **wildcard only**; every tunnel is a
subdomain anyway.

## Security notes

* **ARM outputs are stored.** The `pairingLink` output contains the relay's token and stays in the resource group's
  deployment history, readable by anyone with read access to the deployment. That is acceptable for a
  single-user personal relay. A multi-tenant platform would keep the token in Azure Key Vault or hand it over through
  one-time enrollment instead. To rotate the token (and delete the old deployment history), follow
  [`operations.md`](operations.md#rotate-the-relay-token-and-the-duckdns-token).
* The DuckDNS token travels only in `protectedSettings` (encrypted) and in `/etc/caddy/caddy.env` (0600, root).
* The control port is protected by TLS 1.3, a pinned certificate and the token; the NSG opens it to the internet on purpose.
* Instant mode is unencrypted HTTP on `8080`. Use HTTPS mode for anything sensitive.
* SSH is closed unless you set `enableSsh`; then limit `sshSourcePrefix` to your own address.
* No VM password is ever shown: without `sshPublicKey` a random one is generated that nobody knows, and the VM is
  managed through `az vm run-command`.
* To stop or remove the relay, see [Save Azure credits](#save-azure-credits).

## What has been checked

The release workflow compiles `main.bicep` and checks that `azuredeploy.json` has the same parameters, outputs and
resource types. It does not compare values, and it does not deploy. HTTPS (DuckDNS) mode should be tried with a test
deployment before you rely on it.
