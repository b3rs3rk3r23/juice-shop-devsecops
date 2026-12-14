# Journal du projet DevSecOps : pipeline de sécurité sur Juice Shop


## Environnement

| Élément | Valeur |
|---|---|
| Poste | Kali Linux |
| Git | 2.53.0 |
| Docker | 28.5.2+dfsg4 (build 9cc6dea35e9a963f281434761c656fba4ac43aed) |
| Pipeline | GitHub Actions, machine `ubuntu-latest` |
| Droits du pipeline | `permissions: contents: read` (lecture seule, minimum nécessaire) |

---

## Journal des étapes 1 à 4

### Étape 1 : Préparer le poste

- **Fait** : compte GitHub avec authentification à deux facteurs, Git configuré, Docker installé, dossier de travail `~/projects`.


### Étape 2 : Lancer Juice Shop en local

- **Commande** : `docker run -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop`
- **Résultat** : application accessible sur `http://localhost:3000`.
- **Choix de sécurité** : port limité à `127.0.0.1`, car l'application est vulnérable par conception.

### Étape 3 : Créer le dépôt

- **Fait** : fork de `juice-shop/juice-shop`, clonage en local, création de la branche `work`, suppression des workflows d'origine.


### Étape 4 : Pipeline de base

- **Fait** : fichier `.github/workflows/securite.yml`, déclenché par un push sur `work` ou une pull request. Il récupère le code, construit l'image Docker, démarre le conteneur et attend que l'application réponde.


## Étape 5 : Analyses de sécurité (mode rapport seulement)

Principe : un outil à la fois, aucun blocage. On mesure d'abord ce que chaque outil trouve. Les sorties brutes sont en annexe.

### 5.1 Gitleaks (secrets dans le code et l'historique Git)

- **Total : 223 détections**

| Règle | Détections | Part |
|---|---|---|
| generic-api-key | 164 | 74 % |
| jwt | 53 | 24 % |
| private-key | 6 | 3 % |

- **Ce que ça montre** : parmi les 15 fichiers les plus touchés (123 détections, soit 55 % du total), **14 sont des fichiers de test** (`test/...` et `*.spec.ts`), qui contiennent à eux seuls 115 détections, soit **au moins 52 % du total**. Le 15e est `data/static/users.yml` (8 détections), 
- **Priorité de tri** : les **6 `private-key`** sont les plus graves en principe, même si elles sont probablement volontaires. Commence par elles.
- **Classement provisoire** : [À COMPLÉTER] volontaires / [À COMPLÉTER] faux positifs / [À COMPLÉTER] à corriger

### 5.2 Trivy, dépendances (CVE dans les dépendances déclarées)

- **Sécurité de l'outil** : action verrouillée sur l'empreinte `ed142fd0673e97e23eac54620cfb913e5ce36c25` (v0.36.0), à cause de l'incident de mars 2026 sur les étiquettes de `trivy-action`.
- **Total : 48 détections** (10 CRITICAL, 38 HIGH), réparties sur deux fichiers : `package-lock.json` (serveur) et `frontend/package-lock.json` (interface).

| Paquet | Détections |
|---|---|
| tar | 9 |
| jsonwebtoken | 6 |
| undici | 5 |
| lodash | 3 |
| moment, jws, js-yaml, handlebars, crypto-js, brace-expansion | 2 chacun |

- **Ce que ça montre** :
  - les 10 paquets les plus touchés concentrent 35 détections sur 48 (73 %) : corriger quelques paquets réduit beaucoup le total ;
  - certains paquets sont **extrêmement anciens**, dans les 20 lignes de détail que j'ai : `jsonwebtoken` 0.1.0, `express-jwt` 0.1.3, `crypto-js` 3.3.0, `base64url` 0.0.6. Leurs correctifs demandent de **grands sauts de version** (par exemple `jsonwebtoken` vers 4.2.2 ou 9.0.0), qui casseraient probablement l'application : ce sont sans doute des failles **volontaires** [À VÉRIFIER] ;
  - d'autres se corrigent par une **mise à jour mineure** (par exemple `handlebars` 4.7.9 vers 4.7.10, `compression` 1.8.1 vers 1.8.2, `body-parser` 1.20.6 vers 1.20.9) : ce sont les meilleurs candidats pour l'étape de corrections.
- **À vérifier** : compter les détections avec correctif : `jq '[.Results[]?.Vulnerabilities[]? | select((.FixedVersion // "") != "")] | length' trivy-deps.json`


### 5.3 Semgrep (analyse du code source)

- **Jeux de règles** : OWASP Top 10, JavaScript, TypeScript.
- **Total : 37 détections** (7 ERROR, 30 WARNING)

| Règle | Détections |
|---|---|
| github-actions-mutable-action-tag | 9 |
| express-sequelize-injection | 6 |
| insecure-load-balancer-tls-version (Terraform) | 5 |
| aws-subnet-has-public-ip-address (Terraform) | 5 |
| express-check-directory-listing | 5 |
| express-res-sendfile | 4 |
| code-string-concat | 1 |
| hardcoded-jwt-secret | 1 |
| express-open-redirect | 1 |

- **Ce que ça montre** :
  - **9 détections sur 37 (24 %) concernent mon propre pipeline** (`.github/workflows/securite.yml`) : des actions référencées par une étiquette modifiable (`@v4`) au lieu d'une empreinte de commit. C'est exactement le risque de l'incident Trivy. C'est la correction la plus simple et la plus pédagogique du projet ;
  - 10 détections viennent de règles **Terraform**, dans des fichiers d'exemples de Juice Shop (`data/static/codefixes/iacLeakedKeyChallenge_*.tf` et `terraform/networking.tf`) : probablement volontaires [À VÉRIFIER] ;
  - les dossiers `data/static/codefixes/` contiennent des extraits de code pour les défis : les failles qu'ils contiennent sont voulues ;
  - la liste des fichiers que j'ai ne couvre que 27 détections sur 37 (je n'ai que les 10 premiers fichiers) : les 10 autres sont à regarder dans le rapport complet.


### 5.4 Trivy, image Docker

- **Total : 48 détections** (10 CRITICAL, 38 HIGH)

| Origine | Détections |
|---|---|
| Paquets du système (`os-pkgs`, Debian 13.8) | 2 (`libssl3t64`) |
| Bibliothèques de l'application (`lang-pkgs`, Node.js) | 46 |

- **Ce que ça montre** : **96 % des failles de l'image (46 sur 48) viennent des dépendances npm**, pas du système de base. Changer d'image de base ne corrigerait que 2 détections ; l'effort de correction passe par les dépendances (comme en 5.2).
- **Point à vérifier** : les totaux (10 CRITICAL, 38 HIGH) sont **identiques** à ceux de 5.2. C'est possible (46 + 2 = 48), mais vérifie que tu n'as pas copié deux fois le même résultat : la répartition devrait légèrement différer, car l'image contient 2 failles système et probablement pas certains paquets de `frontend/package-lock.json` (par exemple `vite` et `ws`, des outils de construction) [À VÉRIFIER].

### 5.5 OWASP ZAP baseline (application en fonctionnement)

- **Mode** : balayage passif (aucune attaque), avec le spider AJAX (`-j`) car Juice Shop est une application d'une seule page.
- **Image verrouillée** : `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` (obtenue à partir de l'étiquette `stable`).
- **Total : 18 types d'alerte, 61 occurrences** (les chiffres du rapport comptent des **types** d'alerte, pas des occurrences ; la 2e colonne ci-dessous compte les occurrences).

| Niveau | Types d'alerte | Occurrences |
|---|---|---|
| High | 1 | 1 |
| Medium | 4 | 18 |
| Low | 8 | 28 |
| Informational | 5 | 14 |

| Alerte principale | Niveau | Occurrences |
|---|---|---|
| Off-site Redirect | High | 1 |
| Content Security Policy (CSP) Header Not Set | Medium | 5 |
| Session ID in URL Rewrite | Medium | 5 |
| Cross-Domain Misconfiguration | Medium | 5 |
| Missing Anti-clickjacking Header | Medium | 3 |

- **Ce que ça montre** :
  - **6 types d'alerte concernent des en-têtes HTTP de sécurité absents ou invalides** (CSP, anti-clickjacking, COEP, COOP, Permissions Policy, X-Content-Type-Options), soit 26 occurrences sur 61 (43 %). Ce sont des corrections de configuration serveur, souvent simples dans une application normale (certains réglages sont peut-être désactivés volontairement dans Juice Shop [À VÉRIFIER]) ;
  - **Off-site Redirect** (seule alerte High) recoupe la détection Semgrep `express-open-redirect` : **la même faille vue par deux méthodes** (analyse du code et observation de l'application).
- **Limite** : scan non connecté, donc les pages derrière authentification ne sont pas explorées (voir `inventaire-juice-shop.md`).

---

## 5.6 Synthèse de l'état « avant »

- **Commit de référence** : [À COMPLÉTER : `git rev-parse HEAD`]
- **Étiquette Git `baseline-avant`** : [À COMPLÉTER : créée / pas encore]
- **Exécution dans l'onglet Actions** : [À COMPLÉTER : adresse]
- **Rapports archivés dans** : [À COMPLÉTER] (les artefacts GitHub expirent au bout de 14 jours)
- **Durée totale du pipeline** : [À COMPLÉTER]


### Ce que l'ensemble des outils montre

1. **Un thème traverse quatre outils : les jetons JWT.** Gitleaks (53 détections `jwt`), Trivy (`jsonwebtoken`, `jws`, `express-jwt`), Semgrep (`hardcoded-jwt-secret`) : les outils sont **complémentaires** et se confirment entre eux.
2. **Beaucoup de bruit.** Plus de la moitié des détections Gitleaks sont dans des fichiers de test, les failles de Semgrep sont en partie dans des extraits de défis, et plusieurs dépendances sont anciennes volontairement. D'où l'importance des **exceptions documentées** et d'un blocage limité aux **nouveaux** problèmes.
3. **Le plus gros gain rapide est dans mon propre pipeline** (9 détections Semgrep), en verrouillant les actions par empreinte de commit.
4. **Pour réduire les failles de l'image, il faut travailler les dépendances**, pas l'image de base.
5. **Ce que le pipeline ne voit pas** : les pages derrière connexion, la logique métier, la configuration de production, les secrets hors du dépôt.

### Pistes pour l'étape de corrections (à décider)

1. Verrouiller par empreinte de commit les actions de mon pipeline (`actions/checkout`, `actions/upload-artifact`), puis refaire passer Semgrep.
2. Exclure les dossiers de tests de Gitleaks et de Semgrep, avec une justification écrite.
3. Mettre à jour les dépendances qui ne demandent qu'une version mineure (`tar`, `undici`, `handlebars`, `body-parser`, `compression`...) et vérifier que l'application démarre toujours.
4. Mettre à jour l'image de base pour `libssl3t64`.
5. Laisser telles quelles les failles volontaires, en les listant dans un fichier d'exceptions.



## Annexe : sorties brutes des rapports

### Gitleaks : détections par règle

```
223 au total
164 generic-api-key
 53 jwt
  6 private-key
```

### Gitleaks : fichiers les plus touchés

```
14 test/api/2fa.test.ts
12 test/server/verifySpec.js
10 test/api/userApiSpec.js
 9 test/server/currentUserSpec.js
 9 test/api/chatBotSpec.js
 9 frontend/src/app/oauth/oauth.component.spec.ts
 8 test/e2e/forgedJwtSpec.js
 8 test/api/feedbackApiSpec.js
 8 data/static/users.yml
 7 test/api/loginApiSpec.js
 6 test/api-supertest/user.test.ts
 6 test/api-supertest/erasure-request.test.ts
 6 test/api/dataExportApiSpec.js
 6 frontend/src/app/last-login-ip/last-login-ip.component.spec.ts
 5 test/api/userApiSpec.ts
```

### Trivy, dépendances : par gravité et par paquet

```
CRITICAL : 10
HIGH     : 38

9 tar | 6 jsonwebtoken | 5 undici | 3 lodash | 2 moment
2 jws | 2 js-yaml | 2 handlebars | 2 crypto-js | 2 brace-expansion
```

Extrait du détail (fichier, paquet, version installée, gravité, identifiant, versions corrigées) :

```
frontend/package-lock.json  vite             8.3.0   HIGH      CVE-2026-112942   8.3.3, 8.2.4, 8.1.6, 7.3.7, 6.4.4
frontend/package-lock.json  ws               8.18.0  HIGH      CVE-2026-48779    5.2.5, 6.2.4, 7.5.11, 8.21.0
package-lock.json           @fastify/busboy  2.1.1   HIGH      CVE-2026-19481    3.2.1
package-lock.json           base64url        0.0.6   HIGH      NSWG-ECO-428      >=3.0.0
package-lock.json           basic-ftp        5.3.1   HIGH      CVE-2026-102990   6.2.1
package-lock.json           body-parser      1.20.6  HIGH      CVE-2026-111181   2.4.0, 1.20.9
package-lock.json           brace-expansion  1.1.18  HIGH      CVE-2026-102276   5.0.10, 3.0.7, 2.1.5, 1.1.19
package-lock.json           brace-expansion  1.1.18  HIGH      CVE-2026-102278   5.0.11, 3.0.8, 2.1.6, 1.1.20
package-lock.json           compression      1.8.1   HIGH      CVE-2026-87776    1.8.2
package-lock.json           crypto-js        3.3.0   CRITICAL  CVE-2023-46233    4.2.0
package-lock.json           crypto-js        3.3.0   CRITICAL  CVE-2026-71851    4.0.0
package-lock.json           engine.io        6.6.11  HIGH      CVE-2026-137200   6.6.12
package-lock.json           express-jwt      0.1.3   HIGH      CVE-2020-15084    6.0.0
package-lock.json           handlebars       4.7.9   CRITICAL  CVE-2026-106445   4.7.10
package-lock.json           handlebars       4.7.9   CRITICAL  CVE-2026-106446   4.7.10
package-lock.json           js-yaml          3.15.0  HIGH      CVE-2026-84375    4.3.2, 3.15.2
package-lock.json           js-yaml          3.15.0  HIGH      GHSA-5p4m-2wfm-xmqj  4.3.1, 3.15.1
package-lock.json           jsonwebtoken     0.1.0   CRITICAL  CVE-2015-9235     4.2.2
package-lock.json           jsonwebtoken     0.1.0   HIGH      CVE-2022-23539    9.0.0
package-lock.json           jsonwebtoken     0.1.0   HIGH      NSWG-ECO-17       >=4.2.2
```

### Semgrep : gravité, règles et fichiers

```
37 au total | ERROR : 7 | WARNING : 30

Règles :
9 github-actions-mutable-action-tag
6 express-sequelize-injection
5 insecure-load-balancer-tls-version (terraform)
5 aws-subnet-has-public-ip-address (terraform)
5 express-check-directory-listing
4 express-res-sendfile
1 code-string-concat
1 hardcoded-jwt-secret
1 express-open-redirect

Fichiers (les 10 premiers, 27 détections sur 37) :
9 .github/workflows/securite.yml
5 server.ts
2 terraform/networking.tf
2 infrastructure/terraform/networking.tf
2 data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf
2 data/static/codefixes/iacLeakedKeyChallenge_2.tf
2 data/static/codefixes/iacLeakedKeyChallenge_1.tf
1 routes/userProfile.ts
1 routes/search.ts
1 routes/redirect.ts
```

Lignes concernées dans mon pipeline (actions à étiquette modifiable) : 17, 44, 88, 109, 126, 138, 162, 174, 191.

### Trivy, image Docker

```
CRITICAL : 10
HIGH     : 38
os-pkgs  juice-shop:763ba702a545a0e4308a42af2dd04b994febcb86 (debian 13.8) : 2
lang-pkgs Node.js : 46

9 tar | 6 jsonwebtoken | 5 undici | 3 lodash | 2 moment
2 libssl3t64 | 2 jws | 2 js-yaml | 2 handlebars | 2 crypto-js
```

### ZAP baseline

```
Informational : 5 types | Low : 8 | Medium : 4 | High : 1

High (Medium)            Off-site Redirect                                         1
Medium (High)            Content Security Policy (CSP) Header Not Set              5
Medium (High)            Session ID in URL Rewrite                                 5
Medium (Medium)          Cross-Domain Misconfiguration                             5
Medium (Medium)          Missing Anti-clickjacking Header                          3
Low (Low)                Dangerous JS Functions                                    3
Low (Low)                Timestamp Disclosure - Unix                               4
Low (Medium)             Application Error Disclosure                              1
Low (Medium)             Cross-Origin-Embedder-Policy Header Missing or Invalid    5
Low (Medium)             Cross-Origin-Opener-Policy Header Missing or Invalid      5
Low (Medium)             Permissions Policy Header Not Set                         3
Low (Medium)             Private IP Disclosure                                     2
Low (Medium)             X-Content-Type-Options Header Missing                     5
Informational (High)     Information Disclosure - Information in Browser sessionStorage  1
Informational (Medium)   Information Disclosure - Sensitive Information in URL     1
Informational (Medium)   Modern Web Application                                   5
Informational (Medium)   Storable and Cacheable Content                            2
Informational (Medium)   Storable but Non-Cacheable Content                        5
```
 
### Méthode de classement Gitleaks

Commandes utilisées pour l'analyse :
```bash
# Lister les clés privées détectées
jq -r '.[] | select(.RuleID=="private-key") | [.File,.StartLine,.RuleID] | @tsv' gitleaks.json

# Compter les détections hors fichiers de test
jq '[.[] | select(.File | test("^test/|\\.spec\\.|\\.test\\.") | not)] | length' gitleaks.json

# Répartition par règle (hors test)
jq -r '[.[] | select(.File | test("^test/|\\.spec\\.|\\.test\\.") | not)] | group_by(.RuleID) | .[] | "\(length)\t\(.[0].RuleID)"' gitleaks.json | sort -rn
```

**Résultat** : 223 détections — 100 % volontaires (application intentionnellement vulnérable).
- 195 dans les fichiers de test
- 23 generic-api-key dans le code source (données de démo, routes d'auth, config)
- 5 private-key (clés JWT/SSH de démo dans lib/insecurity.js et terraform/) 


# Total par rapport
jq '[.Results[]?.Vulnerabilities[]?] | length' trivy-deps.json   # → 48
jq '[.Results[]?.Vulnerabilities[]?] | length' trivy-image.json   # → 48

# Répartition par type de source
jq -r '[.Results[] | {type: .Type, count: ([.Vulnerabilities[]?] | length)}] | .[] | "\(.count)\t\(.type)"' trivy-image.json

# Détail des CRITICAL
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL")] | .[] | [.PkgName, .InstalledVersion, .FixedVersion // "pas de fix", .VulnerabilityID] | @tsv' trivy-deps.json

Trivy dépendances : 48 vulnérabilités (10 CRITICAL, 38 HIGH) — toutes dans des paquets npm.
Trivy image : 48 vulnérabilités (10 CRITICAL, 38 HIGH) — 46 node-pkg + 2 Debian.

Classement : 100 % volontaires. Juice Shop maintient volontairement des dépendances anciennes et vulnérables pour ses défis. 9 CRITICAL sur 10 ont un fix disponible ; marsdb n'en a pas.






37 détections : 9 à corriger, 28 volontaires.

9 à corriger : toutes dans .github/workflows/securite.yml — les actions GitHub sont épinglées par tag mutable (@v4) au lieu d'un SHA de commit. C'est la première correction prévue à l'étape 7.
28 volontaires : injections SQL, JWT en dur, redirections ouvertes, config Terraform faible — tout le catalogue des défis Juice Shop.





18 types d'alertes, 61 occurrences : 1 HIGH, 4 MEDIUM, 8 LOW, 5 Informational.

Classement : 100 % volontaires ou informatifs. Tous les headers de sécurité sont absents volontairement. La redirection ouverte (HIGH) est aussi détectée par Semgrep.

Recoupement : Off-site Redirect vu par ZAP = Open Redirect vu par Semgrep. Le secret JWT est vu par Gitleaks + Semgrep.







## Étape 5.6 — Tableau de référence « avant corrections »

Tag git : `baseline-avant`
Date : 2026-12-14
Artefacts archivés dans : `~/baseline-avant/`

### Tableau récapitulatif

| Outil | Total | Volontaire | Faux positif | À corriger | Informatif |
|---|---|---|---|---|---|
| Gitleaks | 223 | 223 | 0 | 0 | — |
| Trivy dépendances | 48 | 48 | 0 | 0 | — |
| Trivy image | 48 | 48 | 0 | 0 | — |
| Semgrep | 37 | 28 | 0 | 9 | — |
| ZAP | 61 | 47 | 0 | 0 | 14 |
| **Total** | **417** | **394** | **0** | **9** | **14** |

Les 9 « à corriger » sont les actions GitHub épinglées par tag mutable (@v4)
dans .github/workflows/securite.yml (règle Semgrep github-actions-mutable-action-tag).

### Classement détaillé par outil

#### Gitleaks (223 détections — 100 % volontaires)
- 195 dans les fichiers de test (secrets factices)
- 23 generic-api-key dans le code source (données de démo, routes d'auth, config)
- 5 private-key (clés JWT/SSH dans lib/insecurity.js et terraform/)

Commandes d'analyse :
```bash
jq -r '.[] | select(.RuleID=="private-key") | [.File,.StartLine,.RuleID] | @tsv' gitleaks.json
jq '[.[] | select(.File | test("^test/|\\.spec\\.|\\.test\\.") | not)] | length' gitleaks.json
jq -r '[.[] | select(.File | test("^test/|\\.spec\\.|\\.test\\.") | not)] | group_by(.RuleID) | .[] | "\(length)\t\(.[0].RuleID)"' gitleaks.json | sort -rn
```

#### Trivy dépendances (48 : 10 CRITICAL, 38 HIGH — 100 % volontaires)
- 48 vulnérabilités npm, 0 OS
- 9 CRITICAL avec fix disponible, 1 sans fix (marsdb)
- Paquets clés : jsonwebtoken 0.1.0/0.4.0, crypto-js 3.3.0, lodash 2.4.2

#### Trivy image (48 : 10 CRITICAL, 38 HIGH — 100 % volontaires)
- 46 node-pkg + 2 debian
- Totaux identiques au scan dépendances par coïncidence (sources différentes)

Commandes d'analyse :
```bash
jq '[.Results[]?.Vulnerabilities[]?] | length' trivy-deps.json
jq '[.Results[]?.Vulnerabilities[]?] | length' trivy-image.json
jq -r '[.Results[] | {type: .Type, count: ([.Vulnerabilities[]?] | length)}] | .[] | "\(.count)\t\(.type)"' trivy-image.json
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL")] | .[] | [.PkgName, .InstalledVersion, .FixedVersion // "pas de fix", .VulnerabilityID] | @tsv' trivy-deps.json
```

#### Semgrep (37 détections — 28 volontaires, 9 à corriger)
- 9 github-actions-mutable-action-tag → à corriger (étape 7)
- 6 express-sequelize-injection → volontaire
- 5+5 règles Terraform → volontaire
- 5 express-check-directory-listing → volontaire
- 4 express-res-sendfile → volontaire
- 1 hardcoded-jwt-secret → volontaire (recoupement Gitleaks)
- 1 express-open-redirect → volontaire (recoupement ZAP)
- 1 code-string-concat → volontaire

#### ZAP (18 types, 61 occurrences — 100 % volontaires ou informatifs)
- 1 HIGH : Off-site Redirect (recoupement Semgrep)
- 4 MEDIUM : headers de sécurité manquants (CSP, clickjacking, CORS, session)
- 8 LOW : headers manquants, IP privées, timestamps, fonctions JS dangereuses
- 5 Informational : cache, sessionStorage, modern web app

### Recoupements entre outils
- **Secret JWT** : Gitleaks (private-key dans lib/insecurity.js) + Semgrep (hardcoded-jwt-secret)
- **Redirection ouverte** : Semgrep (express-open-redirect) + ZAP (Off-site Redirect)
