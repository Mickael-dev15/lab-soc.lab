# Write-up : force brute RDP sur WS01, compromission du compte j.dupont

> **Lab personnel.** Attaque simulée par moi-même dans mon lab isolé soc.lab, contre un compte de test au mot de passe volontairement faible. Les adresses sont internes au lab.

## Contexte

Vendredi 30/10/2026, vers 13h20 (WAT, UTC+1). Premier scénario d'attaque de mon lab : tester si une force brute RDP depuis la zone Attaquant contre un poste du domaine est visible dans Wazuh, et jusqu'où.

| Machine | Rôle dans le scénario | Adresse |
|---|---|---|
| KALI01 (Kali Linux) | Attaquant | 10.10.99.10 |
| WS01 (Windows 11 Entreprise, domaine soc.lab) | Cible, Sysmon + agent Wazuh | 10.10.20.10 |
| FW01 (OPNsense 26.7) | Un seul flux ouvert : RDP de KALI01 vers WS01, journalisé | 10.10.x.254 |
| SIEM01 (Wazuh 4.14) | Collecte et alertes | 10.10.10.10 |

**Outils :** nmap et NetExec côté attaquant ; Wazuh (événements de sécurité Windows) et journal en direct d'OPNsense côté défense.

## Préparation : un port « filtered » à expliquer

Avant l'attaque, nmap depuis KALI01 voyait le port 3389 de WS01 « filtered ». Le service RDP écoutait bien sur WS01, et le journal en direct d'OPNsense montrait le paquet bloqué par la règle par défaut : la règle et l'alias WS01 n'étaient pas encore appliqués, et l'alias contenait par erreur le réseau attaquant. Après correction, le port est passé « open ».

Ce que j'en retiens : « filtered » veut dire qu'un pare-feu jette le paquet. On prouve lequel avec ses journaux avant de modifier quoi que ce soit.

## Attaque

- Liste de mots de passe testée avec **NetExec** contre le compte de domaine **j.dupont**, depuis 10.10.99.10.
- Le mot de passe, volontairement faible, faisait partie de la liste.
- Facteur aggravant : seuil de verrouillage des comptes à 0, donc essais illimités.

## Détection dans Wazuh

| Ordre | Événement Windows | Règle Wazuh | Ce qu'elle dit |
|---|---|---|---|
| 1 | Série de 4625 (échec d'ouverture de session) | 60122 | subStatus `0xC000006A` : le compte existe, le mot de passe est faux |
| 2 | Corrélation des échecs | 60204 (niveau 10) | Plusieurs échecs en peu de temps : force brute |
| 3 | 4624 (ouverture de session réussie) | 92652 | Connexion réussie après la série d'échecs |

**Deux points d'interprétation :**

- **Logon Type 3 et non 10.** Avec le NLA (Network Level Authentication), le mot de passe est vérifié au niveau réseau avant l'ouverture de la session graphique. Une force brute RDP sort donc en type 3.
- **La règle 92652 évoque un possible pass-the-hash**, à cause de l'authentification NTLM. Ici, le mot de passe a été deviné : l'analyste doit requalifier l'alerte.

## Chronologie et MITRE ATT&CK

| Étape | Observation | Technique |
|---|---|---|
| Reconnaissance | Scan nmap du port 3389 de WS01 depuis KALI01 | T1595 Active Scanning |
| Accès initial (tentatives) | Série de 4625 sur j.dupont, règles 60122 puis 60204 | T1110.001 Password Guessing |
| Accès initial (réussite) | 4624 sur j.dupont, règle 92652 | T1078.002 Valid Accounts: Domain Accounts, via T1021.001 Remote Desktop Protocol |

**Correction apportée en S4 :** mon premier mapping citait Discovery (T1046) et Lateral Movement. C'était faux : l'attaquant n'était pas encore à l'intérieur du réseau. Le même RDP relève de l'Initial Access depuis l'extérieur, et du Lateral Movement seulement entre deux machines internes.

## Verdict

- **Vrai positif, compte j.dupont compromis.**
- La chaîne T1110.001 → T1078.002 est complète : c'est T1078 qui décrit la compromission elle-même, T1110 seulement la tentative.

## Mon erreur d'analyse

Dans mon premier rapport, j'ai conclu que l'attaque avait échoué, alors que la connexion réussie (4624, règle 92652) était visible. Un faux négatif de l'analyste laisse un compte compromis en service. Depuis, je cherche systématiquement l'événement de succès avant de conclure.

## Réponse recommandée

1. Réinitialiser le mot de passe de j.dupont et fermer ses sessions.
2. Rechercher l'activité du compte après la compromission (sur WS01 et dans le domaine).
3. Activer le verrouillage des comptes (seuil actuellement à 0).
4. Placer le RDP derrière un VPN avec MFA.

## Limites de la détection (carte de couverture S5)

- **T1595** n'est visible que dans les journaux de FW01, qui ne remontent pas dans Wazuh.
- **T1078.002 reste fragile** : le succès est alerté par une heuristique NTLM (règle 92652). Une connexion valide sans échecs préalables passerait inaperçue.

## Ce que j'en retiens

- **Chercher le succès avant de conclure.** Une série de 4625 n'est grave que si un 4624 la suit, et c'est ce 4624 qui fait la compromission.
- **Lire la règle, pas seulement son titre.** 92652 parle de pass-the-hash ; les faits disent mot de passe deviné.
- **Avant de choisir un ID ATT&CK, se demander si l'attaquant est déjà à l'intérieur.**
