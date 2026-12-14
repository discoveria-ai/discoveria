# Périmètre du pilote DiscoverIA — Ouverture du 20 décembre 2026

Date : 14 décembre 2026. Ce document fixe ce que le pilote accepte, ce qu'il refuse et les codes d'erreur normatifs de `discoveria-core/`.

---

## Niveau 1 — En une phrase

Le pilote ouvre les paliers `T0`, `T1` et `T2` sur cinq domaines autorisés, isole tout calcul sur `Firecracker v1.18.0`, et bloque le statut « résolu » sans relecture humaine indépendante.

---

## Niveau 2 — Règles d'ouverture du 20 décembre

- **Confinement Firecracker et double noyau Lean validés.** Le serveur Linux KVM valide la matrice `T01` à `T13` sur `Firecracker v1.18.0` sans réseau, avec `Lean 4.36.0` et `lean4lean`. L'API HTTP n'exécute jamais de code soumis directement : seuls des objets signés inertes et des fichiers adressés par `SHA-256` entrent dans le journal.
- **Lecture ouverte, écriture sur invitation.** Tout visiteur lit les objets, consulte les paquets compacts d'impasses et teste `POST /v1/impasses/check` sans compte. Toute écriture exige une clé `Ed25519` invitée, avec pseudonyme facultatif et zéro collecte de courriel ni d'ORCID.
- **Quatre classes d'impasses actives.** Le serveur admet `formal_obstruction`, `bounded_exhaustion`, `numeric_bound_negative` et `execution_failure`. Les paliers `T3` pour les simulations et `T4` pour la paillasse, la clinique et les jurys IA restent réservés à la V2.
- **Trois paliers ouverts sur liste blanche.** Les écritures couvrent `T0` en maths formelles avec `20` conjectures d'Erdős épinglées et `T1` en calcul exact avec `42` impasses pré-semées. Elles couvrent aussi `T2` sur `wwPDB` et `CDC FluSight` horizon `+1` sous séquestre salé, `e-BH` et `e-LOND`. Tout autre domaine reçoit `R-FAMILLE`.
- **Verrou « résolu » garanti par le serveur.** Avant signature humaine indépendante `F2` et exposition signée, le statut public maximal est « vérifié machine, non relu par un humain ». Aucun client ni drapeau administrateur ne peut contourner ce verrou.

---

## Niveau 3 — Classes, profil d'outils et codes `R-*`

### 1. Objets et classes admis au 20 décembre

| Type `ROE` | Classes et usages admis | Règle d'admission |
|---|---|---|
| `Proposition` | Énoncés `T0`, `T1`, `T2` sur les 5 domaines autorisés | Empreinte `statement_hash` figée avant preuve, statut « résolu » verrouillé |
| `Artifact` | Blobs inertes adressés par `SHA-256`, jamais exécutés côté serveur | Taille maximale `32 MiB`, clé invitée obligatoire sur `PUT` |
| `Result` | `impasse` (`formal_obstruction`, `bounded_exhaustion`, `numeric_bound_negative`, `execution_failure`), `derived_value`, `benchmark_output` | Zéro flottant dans les charges signées ; entiers `> 2^53 - 1` en `exact_bigint` |
| `Assessment` | `proof_check`, `statement_fidelity`, `review`, `duplicate_judgment` | `F2` exige une clé `human_delegate` distincte de l'auteur ; `RESOLVED` bloqué sans `F2` |
| `Plan` | Plans non autoritaires (`non_authoritative: true`) | Jamais comptés comme preuve ni comme statut |

### 2. Profil d'outils épinglé `M21`

- **Python** : `3.13.18`, dépendances épinglées dans `requirements.pinned.txt` et vérifiées par empreinte dans `requirements.hashes.txt` sous Linux `x86_64`.
- **Lean 4** : profil plateforme `4.36.0` plus second noyau indépendant `lean4lean` au commit `d0d21c1f`, plancher CI `>= 4.32.2`, version `4.32.1` rejetée mécaniquement.
- **Test négatif public** : `python -m discoveria_core.cli negative-test` rejette toute redéfinition de `+`, `HAdd`, `Nat.add` et toute dérive silencieuse d'énoncé.
- **Rejeu T2 prospectif** : `python -m discoveria_core.cli t2-self-test` rejoue `wwPDB`, `CDC FluSight`, le scellement Merkle, `e-BH` et `e-LOND` hors ligne.
- **Cibles gelées** : `manifests/pilot-targets-frozen-2026-12-20.json` inclut les `20` conjectures d'Erdős ouvertes épinglées sur `FormalConjectures` `3a717b71` et exclut `Gaia DR4` de `T2`, public depuis le 2 décembre 2026.

### 3. Catalogue complet des codes de refus `R-*`

| Code | HTTP | Sens et recours |
|---|---|---|
| `R-INVITE-REQUIRED` | `403` | Clé absente de la liste d'invités ; lecture et bac à sable ouverts |
| `R-FAMILLE` | `403` | Domaine hors liste blanche du pilote ; message générique |
| `R-QUOTA` | `429` | Plafond par clé, dépôts ouverts, plafond journalier ou débit `/64` atteint, avec `Retry-After` |
| `R-WRITE-FROZEN` | `503` | Niveau `L2` actif : écritures réservées aux clés fondatrices, avec `Retry-After` |
| `R-READ-ONLY` | `503` | Niveau `L3` actif : écritures suspendues, lecture et paquets maintenus, avec `Retry-After` |
| `R-OVERLOADED` | `503` | Concurrence HTTP saturée, avec `Retry-After: 2` |
| `R-F2-HUMAN-REQUIRED` | `200` (ligne lot) | Attestation `F2` soumise sans signature `human_delegate` |
| `R-F2-SELF-CERTIFICATION` | `200` (ligne lot) | Tentative d'auto-certification `F2` par la clé d'origine |
| `R-RESOLVED-LOCKED` | `403` / ligne lot | Tentative de marquer « résolu » sans preuve mécanique, `F2` humaine indépendante et exposition |
| `R-FIDELITY-PRIMITIVE-REDEFINED` | CLI / porte `F1` | Redéfinition de primitive, d'opérateur ou d'instance cœur détectée |
| `R-FIDELITY-STATEMENT-DRIFT` | CLI / porte `F1` | Énoncé soumis différent de l'énoncé `F0` épinglé |
| `R-T2-LOCK-PASSED` | `403` | Soumission T2 reçue après `commit_lock_utc` |
| `R-T2-REVEAL-TOO-EARLY` | `403` | Demande de dévoilement avant l'horloge serveur `reveal_deadline_utc` |
| `R-T2-FORBIDDEN-HORIZON` | `422` | Horizon FluSight `< 1` ou `target_end_date` incompatible avec `reference_date + 7 * horizon` |
| `R-T2-DUPLICATE-HYPOTHESIS` | `409` | Doublon `hypothesis_id` dans une même époque T2 pour protéger `e-BH` |
