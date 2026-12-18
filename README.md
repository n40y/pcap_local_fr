# PcapLocal FR

Analyse locale de captures réseau `.pcap` avec des règles de détection en Python et des rapports en français.

## Principe

PcapLocal FR doit permettre de :

- analyser un fichier `.pcap` sans envoyer les paquets bruts à une IA ;
- détecter des événements avec des règles locales explicites ;
- produire un rapport en français avec les références aux paquets sources ;
- ajouter plus tard une rédaction assistée par IA à partir de constats minimisés.

## Confidentialité

Le fichier de capture et son contenu brut restent sur la machine d'analyse. Toute future intégration d'une IA devra recevoir uniquement des constats structurés et minimisés, avec l'accord de l'utilisateur.

## Développement

Le MVP utilise Python et s'appuiera sur `tshark` pour le parsing des captures. Les règles de détection seront testées séparément afin de pouvoir fonctionner sans IA.
