#!/usr/bin/env python3
# detecteur.py - détection multi-angles des attaques SSH (par IP, par compte, dans le temps)
# Auteur : Patrick Kassi - Parcours Analyste SOC
# Usage : python3 detecteur.py <fichier auth.log>
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from fonctions import analyser

SEUIL_ECHECS_IP = 5                 # R1 : échecs depuis une même IP
SEUIL_COMPTES = 5                   # R2 : comptes différents visés par une même IP...
FENETRE_SPRAY = timedelta(minutes=10)   # ... dans cette fenêtre
SEUIL_ECHECS_COMPTE = 3             # R3 : échecs sur un compte avant son succès...
FENETRE_COMPTE = timedelta(minutes=30)  # ... dans cette fenêtre

# 1. Lecture : chaque ligne sshd devient un dictionnaire daté
evenements = []
for ligne in open(sys.argv[1]):
    e = analyser(ligne)
    if e:
        e["date"] = datetime.fromisoformat(ligne.split()[0])
        evenements.append(e)

echecs = [e for e in evenements if e["resultat"] == "Failed"]
succes = [e for e in evenements if e["resultat"] == "Accepted"]

par_ip = defaultdict(list)
for e in echecs:
    par_ip[e["ip"]].append(e)

# R1 : force brute classique (T1110.001), beaucoup d'échecs depuis une IP
for ip, liste in par_ip.items():
    if len(liste) >= SEUIL_ECHECS_IP:
        print(f"[R1 force brute]   {ip} : {len(liste)} échecs")

# R2 : password spraying (T1110.003), beaucoup de comptes différents en peu de temps
for ip, liste in par_ip.items():
    for e in liste:
        comptes = {x["compte"] for x in liste if e["date"] <= x["date"] <= e["date"] + FENETRE_SPRAY}
        if len(comptes) >= SEUIL_COMPTES:
            print(f"[R2 spraying]      {ip} : {len(comptes)} comptes en moins de 10 min dès {e['date']:%H:%M:%S}")
            break

# R3 : compromission probable, un succès précédé d'échecs SUR LE MÊME COMPTE, quelle que soit l'IP
for s in succes:
    avant = [e for e in echecs
             if e["compte"] == s["compte"]
             and s["date"] - FENETRE_COMPTE <= e["date"] < s["date"]]
    if len(avant) >= SEUIL_ECHECS_COMPTE:
        ips = sorted({e["ip"] for e in avant})
        print(f"[R3 COMPROMISSION] {s['compte']} connecté depuis {s['ip']} à {s['date']:%H:%M:%S}"
              f" après {len(avant)} échec(s) depuis {', '.join(ips)}")
