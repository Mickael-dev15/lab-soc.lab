# Write-up : énumération et force brute SSH sur SRV01, compromission du compte marie

> **Lab personnel.** Attaque simulée par moi-même dans mon lab isolé soc.lab, contre des comptes de test aux mots de passe volontairement faibles. Les adresses sont internes au lab.

## Contexte

Mardi 03/11/2026. Deuxième scénario de mon lab, cette fois côté Linux : une force brute SSH depuis la zone Attaquant contre le serveur SRV01, et sa détection à partir des journaux.

| Machine | Rôle dans le scénario | Adresse |
|---|---|---|
| KALI01 (Kali Linux) | Attaquant | 10.10.99.10 |
| SRV01 (Ubuntu Server 24.04) | Cible SSH, comptes de test | 10.10.10.20 |
| FW01 (OPNsense 26.7) | Flux SSH ouvert de la zone Attaquant vers SRV01 uniquement, règle journalisée | 10.10.x.254 |

**Outils :** hydra côté attaquant ; `auth.log`, grep/awk et mes scripts Python côté défense.

**Angle mort important :** au moment de l'attaque, SRV01 n'avait pas encore d'agent Wazuh. L'attaque n'existait que dans `auth.log`. Angle mort corrigé le 05/11 (agent Wazuh alimenté par journald).

## Préparation : un port « closed » à expliquer

nmap affichait 22/tcp « closed » : OpenSSH n'était pas installé sur SRV01. « Closed » veut dire que la machine a répondu par un RST. Le réseau et le pare-feu fonctionnent, c'est le service qui manque. Après installation et activation du service, le scénario a pu commencer.

## Attaque

- **hydra** depuis 10.10.99.10, avec une liste de **6 comptes** et **5 mots de passe**.

## Analyse de auth.log

| Constat | Détail |
|---|---|
| Échecs depuis 10.10.99.10 | **29** |
| Comptes inexistants visés (« invalid user ») | admin, test, oracle : énumération |
| Comptes existants visés | root, ubuntu, marie : force brute |
| Connexion réussie | **marie**, le 03/11/2026 à **19:58:36 (+01:00)** |

- Le compte **ubuntu** a résisté parce que son mot de passe n'était pas dans la liste. Avec un mot de passe faible, l'attaquant aurait obtenu les droits sudo, donc un accès root.

## Détection par script Python

J'ai écrit trois versions d'un script d'analyse d'`auth.log` (dossier `scripts/`) :

- **v1** : échecs SSH par IP source, triés.
- **v2** : séparation des comptes inexistants (énumération) et existants (force brute).
- **v3** : connexions réussies, avec une alerte quand une IP qui a échoué finit par se connecter. C'est elle qui a signalé la compromission de marie.

**Faux positifs corrigés en route :** mes propres commandes sudo apparaissaient comme des échecs SSH, parce que sudo enregistre le texte des commandes, qui contenait « Failed password ». Correction : double condition (sshd et Failed password). L'enquête laisse ses propres traces dans les journaux, il faut les filtrer.

**Limites de la v3, découvertes ensuite :**

- Elle relie échecs et succès **par l'IP**. Un attaquant qui devine le mot de passe depuis une IP et se connecte depuis une autre lui échappe.
- Bug silencieux : `mots[-4]` renvoie le port au lieu de l'IP sur une connexion par clé (`Accepted publickey … ssh2: ED25519 SHA256:…`).

**Correction (S7, `detecteur.py`) :** extraction par expression régulière et règle R3, qui relie échec et succès **par le compte**, quelle que soit l'IP. Rejoué sur la copie de cette attaque : R1 retrouve les mêmes 29 échecs que la v3 (validation croisée) et R3 retrouve la compromission de marie.

## Chronologie et MITRE ATT&CK

| Étape | Observation | Technique |
|---|---|---|
| Reconnaissance | Scan nmap du port 22 de SRV01 | T1595 Active Scanning |
| Accès initial (tentatives) | 29 échecs depuis 10.10.99.10 sur 6 comptes, dont 3 inexistants | T1110.001 Password Guessing |
| Accès initial (réussite) | Accepted password pour marie à 19:58:36 (+01:00) | T1078.003 Valid Accounts: Local Accounts, via T1021.004 Remote Services: SSH |

**Correction apportée en S4 :** mon README ne citait que T1110.001, mais c'est T1078 qui décrit la compromission elle-même. Et une session SSH ouverte avec un mot de passe volé n'est pas du C2 : si l'on change le mot de passe, l'attaquant perd tout.

## Verdict

- **Vrai positif, compte marie compromis.**
- Détection uniquement a posteriori, dans `auth.log` et par script : aucune alerte en temps réel, faute d'agent Wazuh sur SRV01 à ce moment-là.

## Réponse recommandée

1. Réinitialiser le mot de passe de marie et fermer ses sessions.
2. Rechercher l'activité de marie après 19:58:36, et vérifier ses `authorized_keys` (persistance T1098.004).
3. Désactiver l'authentification SSH par mot de passe au profit des clés, et limiter les tentatives.
4. Déployer l'agent Wazuh sur SRV01 (fait le 05/11) et surveiller `~/.ssh` en temps réel (fait le 24/11, alerte 550).

## Limites de la détection (carte de couverture S5)

- **T1110.001 côté Linux** : pas encore prouvé par une alerte Wazuh, seulement par `auth.log` et le script.
- **T1021.004** : les connexions SSH remontent, sans distinguer un administrateur d'un attaquant.
- Un scan SYN nmap n'apparaît pas dans `auth.log` (la connexion n'est jamais établie) : seule une capture réseau ou les journaux de FW01 le voient.

## Ce que j'en retiens

- **Un SIEM ne voit que ce qu'il collecte.** Sans agent sur SRV01, l'attaque n'existait que dans un fichier local.
- **Un bug peut produire un résultat plausible mais faux, sans message d'erreur.** Je vérifie chaque résultat avec un calcul attendu, et je fais extraire les valeurs par le script plutôt que de les écrire en dur.
- **Relier par le compte, pas par l'IP.** C'est le compte qui est compromis, quelle que soit l'adresse qui l'utilise.
