# Kit de deploiement GCP KVM + alerte telephone DiscoverIA (J1 / J3)

Ce dossier prepare la machine Linux pilote sur Google Cloud (Decision `D1`, credit `100 $/mois` inclus) et le canal d'alerte telephone d'urgence (Decision `D7`).

## Profil materiel retenu

- **Instance** : `n2-standard-2` (2 vCPU Intel Cascade Lake, 8 Go RAM, `europe-west1-b`), estimee a `62–84 $/mois` avec disque `50 Go pd-balanced` (couverte par les `100 $/mois` inclus).
- **KVM imbrique** : `--enable-nested-virtualization` sur Intel `N2` (les series `E2` et AMD `N2D` ne supportent pas KVM imbrique sur GCP).
- **Surface exposee** : `0` port HTTP public. Tout trafic API passe par le tunnel sortant `cloudflared` vers `api.discoveria.ai` ; SSH passe uniquement par GCP IAP (`35.235.240.0/20`).

## Sequence operateur

1. **Provisionner la VM (Windows PowerShell 5.1)** :
   ```powershell
   .\deploy\gcp-kvm\provision_gcp_vm.ps1 -ProjectId "<TON_PROJET_GCP>" -DryRun
   .\deploy\gcp-kvm\provision_gcp_vm.ps1 -ProjectId "<TON_PROJET_GCP>"
   ```
2. **Verifier la porte materielle KVM et lancer le bootstrap (sur la VM via IAP)** :
   ```bash
   gcloud compute ssh discoveria-pilot-kvm-1 --project="<TON_PROJET_GCP>" --zone="europe-west1-b" --tunnel-through-iap
   grep -cw vmx /proc/cpuinfo ; ls -la /dev/kvm
   sudo bash /opt/discoveria-core/deploy/gcp-kvm/bootstrap_vm.sh
   ```
3. **Configurer l'alerte telephone `ntfy` et valider la porte `M13`** :
   - Completer `NTFY_URL` dans `/etc/discoveria/ops.env` (ex. `https://ntfy.sh/<sujet-prive>`).
   - Lancer le test reel :
     ```bash
     sudo -u discoveria bash -c 'set -a; source /etc/discoveria/ops.env; /opt/discoveria-core/.venv/bin/python /opt/discoveria-core/deploy/gcp-kvm/watchdog_ntfy.py --test-alert'
     ```
4. **Valider les portes `M03` (bascule `< 60 s`) et `M06` (sauvegarde + restauration)** :
   ```bash
   sudo -u discoveria /opt/discoveria-core/deploy/gcp-kvm/backup_restore.sh
   sudo -u discoveria bash /opt/discoveria-core/deploy/gcp-kvm/switch_level.sh L2 "test_m03"
   sudo -u discoveria bash /opt/discoveria-core/deploy/gcp-kvm/switch_level.sh L1 "retour_pilote"
   ```
