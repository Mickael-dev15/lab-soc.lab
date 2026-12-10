#!/usr/bin/env python3
# fonctions.py - fonctions d'analyse des lignes sshd (IP, compte, regex)
# Auteur : Patrick Kassi - Parcours Analyste SOC
import re

MOTIF_SSH = re.compile(
    r"sshd\[\d+\]: (Failed|Accepted) (password|publickey) for "
    r"(invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)"
)

def extraire_ip(ligne):
    """Renvoie l'adresse IP source d'une ligne sshd, ou None si absente."""
    mots = ligne.split()
    if "from" in mots:
        return mots[mots.index("from") + 1]
    return None

def extraire_compte(ligne):
    """Renvoie le compte visé par une ligne sshd, ou None si absent."""
    mots = ligne.split()
    if "invalid user" in ligne:
        return mots[mots.index("user") + 1]
    if "for" in mots:
        return mots[mots.index("for") + 1]
    return None

def analyser(ligne):
    """Renvoie un dictionnaire décrivant une ligne sshd, ou None."""
    m = MOTIF_SSH.search(ligne)
    if m is None:
        return None
    return {
        "resultat": m.group(1),
        "methode": m.group(2),
        "inexistant": m.group(3) is not None,
        "compte": m.group(4),
        "ip": m.group(5),
        "port": m.group(6),
    }

# --- Tests ---
l1 = "2026-11-20T02:13:07+01:00 srv01 sshd[2211]: Failed password for marie from 10.10.99.23 port 51022 ssh2"
l2 = "2026-11-20T02:22:15+01:00 srv01 sshd[2259]: Failed password for invalid user rh from 10.10.99.23 port 51702 ssh2"
l3 = "2026-11-20T02:36:05+01:00 srv01 sshd[2330]: Accepted publickey for compta from 10.10.99.23 port 52611 ssh2: ED25519 SHA256:k3XqR8vN2mT0bYwZ"
l4 = "2026-11-20T09:05:51+01:00 srv01 sudo:  ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/grep Failed password /var/log/auth.log"

if __name__ == "__main__":
    for l in (l1, l2, l3, l4):
        print(analyser(l))
