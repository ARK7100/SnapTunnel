# Operating your relay

Day-2 tasks for a relay deployed with the Azure template. All commands run in **Azure Cloud Shell (Bash)**.
Set these once per Cloud Shell session (the names below are the template defaults):

```sh
RG=<resource-group>
VM=mytunnel-relay      # <namePrefix>-relay
NSG=mytunnel-nsg       # <namePrefix>-nsg
```

Never paste a token or a pairing link into an issue, a chat or a commit.

## Close unused ports

Relays deployed in instant (HTTP) mode open `8080` (`allow-http-edge-8080`). A relay that serves HTTPS through Caddy
needs only `9000`, `80` and `443`; delete any other rule the list shows in the
same way (keep `22` if you enabled SSH).

```sh
az network nsg rule list -g "$RG" --nsg-name "$NSG" -o table
az network nsg rule delete -g "$RG" --nsg-name "$NSG" -n allow-http-edge-8080
az network nsg rule list -g "$RG" --nsg-name "$NSG" -o table   # expect 9000, 80, 443 (and 22 only if you enabled SSH)
```

Check what the VM itself listens on. In HTTPS mode, `8080` should be bound to `127.0.0.1` only:

```sh
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
  --scripts "ss -ltn | awk 'NR==1 || /:(80|443|8080|8081|9000) /'" --query 'value[0].message' -o tsv
```

## Rotate the relay token and the DuckDNS token

Do this after a pairing link or token may have leaked, or as routine hygiene. Every client must re-pair afterwards.

1. **Optional, HTTPS mode:** get a new token at [duckdns.org](https://www.duckdns.org/) first.
2. Fetch the rotation script and run it on the VM through the CustomScript extension. The DuckDNS token is typed at a
   hidden prompt and travels only inside the extension's **encrypted protected settings**. It never appears in your
   shell history, the portal, the deployment or the extension's status.

   ```sh
   curl -fsSLo rotate-secrets.sh https://raw.githubusercontent.com/ARK7100/SnapTunnel/main/deploy/azure/rotate-secrets.sh
   read -rsp 'New DuckDNS token (Enter to keep the current one): ' DUCK; echo
   case "$DUCK" in ''|????????-????-????-????-????????????) ;; *) echo 'That is not a DuckDNS token'; unset DUCK ;; esac
   umask 077
   { [ -n "${DUCK:-}" ] && printf "DUCKDNS_API_TOKEN='%s'\n" "$DUCK"; cat rotate-secrets.sh; } \
     | base64 -w0 | jq -Rn '{script: input}' > protected.json
   unset DUCK
   EXT=$(az vm extension list -g "$RG" --vm-name "$VM" --query "[?publisher=='Microsoft.Azure.Extensions'].name | [0]" -o tsv)
   az vm extension set -g "$RG" --vm-name "$VM" --publisher Microsoft.Azure.Extensions --name CustomScript --version 2.1 \
     --extension-instance-name "${EXT:-install-relay}" --protected-settings protected.json --force-update \
     --query provisioningState -o tsv
   shred -u protected.json
   ```

   `Succeeded` means it ran. The script's log is in
   `az vm extension show -g "$RG" --vm-name "$VM" -n "${EXT:-install-relay}" --instance-view` and contains no secret.

3. Read the new pairing link (the output goes only to your Cloud Shell):

   ```sh
   az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
     --scripts "cat /etc/mytunnel/pairing.txt" --query 'value[0].message' -o tsv
   ```

4. In Snap Tunnel: **Remote relay → Forget**, paste the new link, **Apply**, tick **Remember this relay**, **Start**.

5. Delete the old deployment record. Its `pairingLink` output still shows the **old** token. After the rotation that
   token is useless, but there is no reason to keep it:

   ```sh
   az deployment group list -g "$RG" --query "[].{name:name, time:properties.timestamp}" -o table
   az deployment group delete -g "$RG" -n <deployment-name>
   ```

What the script does: it writes a new random token to `/etc/mytunnel/relay.env` and restarts the relay. If you gave a
DuckDNS token, it replaces it in `/etc/caddy/caddy.env`, checks it against duckdns.org and restarts Caddy. Then it
writes the new link to `/etc/mytunnel/pairing.txt`, removes `/tmp/install-relay.sh`, empties the install log (which
held the old link) and deletes its own copy from the extension's download folder. The certificate is kept, so the
fingerprint does not change.

## Remove leftover installer files

The rotation script already does this. To do it on its own:

```sh
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
  --scripts "rm -fv /tmp/install-relay.sh; ls -la /tmp" --query 'value[0].message' -o tsv
```

## Upgrade the relay

Re-run the installer through the template (redeploy with the same parameters), or on the VM with the same `DOMAIN`.
It is idempotent: it downloads the newest `relay-linux-<arch>` from the latest release, refreshes the unit files and
Caddyfile, and never replaces the certificate or the token.

## Logs

| What | Where |
| --- | --- |
| Relay | `journalctl -u mytunnel-relay` on the VM |
| Caddy and certificates | `journalctl -u caddy` on the VM |
| Snap Tunnel client (Windows) | `%LocalAppData%\snaptunnel\snaptunnel.log` |
| Snap Tunnel client (Linux) | `~/.cache/snaptunnel/snaptunnel.log` |

Run them on the VM through `az vm run-command invoke … --scripts "journalctl -u caddy -n 50 --no-pager"`.
