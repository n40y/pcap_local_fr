# PcapLocal FR

Analyse locale de captures réseau `.pcap` avec des règles de détection en Python et des rapports en français.

## Principe

PcapLocal FR analyse un fichier `.pcap` sans envoyer les paquets bruts à une IA. Les détections reposent sur des règles locales explicites et chaque résultat indique les paquets sources.

## Fonctionnalités du MVP

- lecture d'une capture avec `tshark` ;
- détection d'un balayage de ports potentiel à partir de paquets SYN sans ACK ;
- détection d'authentifications HTTP Basic en clair, sans enregistrer leur contenu ;
- détection de retransmissions TCP fréquentes ;
- rapport texte ou JSON en français.

Ces détections sont des heuristiques et doivent être vérifiées manuellement.

## Prérequis

- Python 3.10 ou plus récent ;
- `tshark` dans le `PATH` pour analyser une capture réelle.

Les tests n'ont pas besoin de `tshark`.

## Utilisation

```bash
python3 -m pcap_local_fr analyze capture.pcap
python3 -m pcap_local_fr analyze capture.pcap --json --output rapport.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Confidentialité

Le fichier de capture et son contenu brut restent sur la machine d'analyse. Toute future intégration d'une IA recevra uniquement des constats structurés et minimisés, avec l'accord de l'utilisateur.
