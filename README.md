# HashBreaker

Utilitaire en ligne de commande pour hacher et vérifier des mots de passe.
Python 3.10+, aucune dépendance.

## Utilisation

```bash
# Menu interactif
python hasher.py

# Hacher avec scrypt (mot de passe demandé, saisie masquée)
python hasher.py -a 7

# Enregistrer le résultat, puis vérifier un mot de passe
python hasher.py -a 5 -o hash.json
python hasher.py -f hash.json

# Vérifier sans fichier
python hasher.py -a 5 --salt-value=<salt> --verify=<hash>

# Retrouver le mot de passe d'un hash à partir d'une liste
python hasher.py -a 3 --verify=<hash> --crack wordlist.txt
python hasher.py -f hash.json --crack wordlist.txt
```

Le cassage ne sert qu'à tester des hashs que l'on possède. C'est aussi une
démonstration : contre `wordlist.txt`, un hash MD5 ou SHA256 tombe en une
fraction de seconde, alors que PBKDF2 ou scrypt rendent l'essai très lent.

Sous Windows, remplacer `python` par `py` si besoin.

| Option | Description |
|---|---|
| `-a N` | Algorithme (1 à 7) |
| `-p PWD` | Mot de passe en clair ; sans cette option, la saisie est masquée |
| `-s` | Ajouter un salt aléatoire (automatique pour 5, 6 et 7) |
| `--salt-value SALT` | Utiliser un salt existant |
| `-i N` | Nombre d'itérations PBKDF2 |
| `-v HASH` | Hash à vérifier ou à casser |
| `-f FICHIER` | Export JSON à vérifier ou à casser |
| `--crack LISTE` | Essayer chaque ligne de LISTE contre le hash cible |
| `-o FICHIER` | Enregistrer le résultat (n'écrase jamais un fichier) |
| `--json` | Afficher en JSON |

Codes de sortie : `0` succès, `1` mot de passe différent, `2` erreur.

## Algorithmes

| N° | Nom | Pour des mots de passe ? |
|---|---|---|
| 1, 2 | MD5, SHA1 | Non, obsolètes |
| 3, 4 | SHA256, SHA512 | Non, trop rapides même avec un salt |
| 5 | PBKDF2-SHA256 | Oui, 600 000 itérations |
| 6 | PBKDF2-SHA512 | Oui, 210 000 itérations |
| 7 | scrypt | Oui, environ 128 Mo de mémoire par hash |

## Anciens hashs

Les versions précédentes utilisaient 260 000 itérations PBKDF2. Les anciens
exports JSON sont reconnus par `-f`. Avec `--verify`, ajouter `-i 260000`.

## À savoir

- `-p` laisse le mot de passe visible dans l'historique et la liste des processus.
- Sans son salt, un hash ne peut plus être vérifié.

## Tests

```bash
python -m unittest discover tests
```
