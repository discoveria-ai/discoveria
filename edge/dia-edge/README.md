# `dia-edge` — Filtre de bord anti-bruit Cloudflare Workers (J4)

Worker Cloudflare sans dependance place devant `api.discoveria.ai` (tunnel sortant `cloudflared` vers la VM GCP KVM).

## Portes couvertes (`DR3-07 §3.2 J4 / §3.7`)

- Rejet avant l'origine des cles inconnues (`403 R-INVITE-REQUIRED`) et des corps `> 4 Mio` (`413 payload_too_large`).
- Limite par sous-reseau IPv6 `/64` (ou IPv4 `/32`) hache en memoire (`429 R-QUOTA` + `Retry-After`) : `0` IP brute journalisee ou stockee.
- Interrupteur global `L0`..`L3` dans Cloudflare KV (`EDGE_STATE/write_level`, defaut `L1`) : bascule mesuree `< 60 s`.
- Routes operateur `/v1/ops/*` reservees aux cles `founder`, accessibles meme lorsque `L2`/`L3` est actif.

## Tests locaux (Node.js >= 20, sans reseau)

```bash
node --test edge/dia-edge/test/dia_edge.test.mjs
```

## Deploiement Cloudflare (apres creation DNS `api.` — Decision D2)

1. Creer le namespace KV :
   ```bash
   npx wrangler kv namespace create EDGE_STATE
   ```
2. Renseigner `id`, `ORIGIN_URL` et `routes` dans `wrangler.toml`.
3. Charger `write_level` (`L1`) et `invites_v1` (liste pseudonyme `invites.json`) dans KV :
   ```bash
   npx wrangler kv key put --namespace-id="<KV_ID>" "write_level" "L1" --remote
   npx wrangler kv key put --namespace-id="<KV_ID>" "invites_v1" --path="/chemin/invites.json" --remote
   ```
4. Deployer :
   ```bash
   npx wrangler deploy --config edge/dia-edge/wrangler.toml
   ```
