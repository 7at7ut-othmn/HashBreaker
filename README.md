# hasher.py

Utilitaire de hachage de mots de passe en ligne de commande.  
Supporte plusieurs algorithmes, le salage aléatoire, la vérification timing-safe et l'export JSON.

---

## Fonctionnalités

- **6 algorithmes** : MD5, SHA1, SHA256, SHA512, PBKDF2-SHA256, PBKDF2-SHA512
- **Salt aléatoire** — 32 octets générés via `os.urandom`, encodés en base64
- **Vérification timing-safe** — utilise `hmac.compare_digest` pour éviter les attaques par timing
- **Saisie masquée** — `getpass` : le mot de passe n'apparaît pas dans le terminal
- **Avertissement legacy** — confirmation requise pour MD5 et SHA1
- **Export JSON** — résultat horodaté (algorithme, salt, hash, timestamp UTC)
- **Double interface** — mode interactif ou CLI avec flags pour les scripts

---

## Prérequis

Python 3.10+ — aucune dépendance externe.

---

## Utilisation

### Mode interactif

```bash
python hasher.py
```

Le programme affiche le menu des algorithmes, demande le mot de passe (masqué),
propose un salt, puis offre la vérification et l'export.

### Mode CLI

```bash
# Hacher avec SHA512 + salt, sortie JSON
python hasher.py -a 4 -p monmotdepasse --salt --json

# Hacher avec PBKDF2-SHA256, saisie masquée
python hasher.py -a 5 --salt

# Vérifier un hash existant
python hasher.py -a 3 -p monmotdepasse --verify <hash>
```

### Options

| Flag | Description |
|---|---|
| `-a N`, `--choice N` | Numéro d'algorithme (1–6) |
| `-p PWD`, `--password PWD` | Mot de passe en clair (omis → saisie masquée) |
| `-s`, `--salt` | Générer et appliquer un salt aléatoire |
| `-v HASH`, `--verify HASH` | Hash à comparer (exit 0 = match, exit 1 = no match) |
| `--json` | Afficher le résultat en JSON |

---

## Algorithmes

| # | Nom | Sécurité | Remarque |
|---|---|---|---|
| 1 | MD5 | ⚠ Legacy | Déprécié — ne pas utiliser pour de nouveaux projets |
| 2 | SHA1 | ⚠ Legacy | Déprécié — ne pas utiliser pour de nouveaux projets |
| 3 | SHA256 | ✓ | Bon usage général |
| 4 | SHA512 | ✓ | Recommandé pour la plupart des cas |
| 5 | PBKDF2-SHA256 | ✓✓ | Key-stretching, 260 000 itérations |
| 6 | PBKDF2-SHA512 | ✓✓ | Key-stretching, 260 000 itérations |

> Pour stocker des mots de passe, préférez toujours **PBKDF2** (choix 5 ou 6).

---

## Exemple de sortie JSON

```json
{
  "algorithm": "PBKDF2-SHA256",
  "salt": "JTEzIY7XOebOI5K7-NdtysWQ-BhzTjXypCNuDeT6-PE=",
  "hash": "3TtLAR_RdOoFOKvp1R-1uh8ANwNdq3urE3XlMs_KXbg=",
  "created_at": "2026-06-09T00:36:22Z"
}
```

---

## Sécurité

- Ne jamais passer un mot de passe sensible via `-p` dans un environnement partagé (visible dans `ps aux`). Préférer la saisie masquée.
- Conserver le **salt** avec le hash — sans lui, la vérification est impossible.
- MD5 et SHA1 sont fournis pour compatibilité uniquement (vérification de checksums, etc.).